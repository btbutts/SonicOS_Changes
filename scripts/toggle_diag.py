"""
    Adjust a diag setting on SonicWall FWs using a
    TOML config file containing IPs, usernames, and passwords.

    The config file also supplies the exact commands
    to execute, in the `commands` list.

    By default the script looks for `config/settings.toml`
    relative to this script's location; override with `--config`.

    Requires Python 3.11 or newer (for the stdlib `tomllib` module).
"""
import argparse
import concurrent.futures
import errno
import itertools
import os
import queue
import re
import sys
import textwrap
import threading
import time
from collections import deque
from collections.abc import Callable
from functools import partial
from pathlib import Path
from typing import NamedTuple

import paramiko
from paramiko.ssh_exception import NoValidConnectionsError
from rich.console import Console, Group
from rich.live import Live
from rich.text import Text

MIN_PYTHON_VERSION = (3, 11)

try:
    import tomllib
except ModuleNotFoundError:
    raise SystemExit(
        f"ERROR: This script requires Python {MIN_PYTHON_VERSION[0]}."
        f"{MIN_PYTHON_VERSION[1]} or newer "
        f"(you are running {sys.version.split()[0]}), "
        "because it relies on the stdlib 'tomllib' module."
    ) from None

# Default config path, relative to this script's location
DEFAULT_CONFIG_PATH = Path(__file__).resolve().parent / "config" / "settings.toml"

# Where the full session logs are written, relative to this script
OUTPUT_LOG_PATH = Path(__file__).resolve().parent / "results.txt"

# SonicOS CLI prompts end in '>' at the base CLI
# (e.g. 'admin@MyFirewall> ') or in '#' inside config contexts
# (e.g. 'config(MyFirewall)# ', '(config-diag-adv-firewall)# ',
# '(edit-ipv4-address-group[MyGroup])# '). The hostname and context
# text are not predictable, so only the trailing character is matched.
PROMPT_PATTERN = re.compile(r"[>#]\s*$")

# Some firmware presents an additional 'Password:' prompt inside the
# shell channel even after SSH authentication already succeeded.
PASSWORD_PROMPT_PATTERN = re.compile(r"password:\s*$", re.IGNORECASE)

# Preemption prompt text shown when another admin holds the config lock
PREEMPT_PROMPT_PATTERN = re.compile(r"preempt|editing", re.IGNORECASE)

# Async notice when another admin takes the config lock from us
SESSION_PREEMPTED_PATTERN = re.compile(r"session preempted by (\S+) via .* from (\S+)")

# Error an HA standby unit returns when entering a config context
HA_STANDBY_PATTERN = re.compile(r"Error: HA standby", re.IGNORECASE)

# Commands that enter config mode and may trigger a preemption prompt
CONFIGURE_COMMANDS = frozenset({"conf", "configure", "configure terminal"})

# How long to wait for the initial SSH session to establish. Deliberately
# not configurable: if a FW cannot be reached this quickly, making config
# changes to it would be too dangerous anyway.
CONNECT_TIMEOUT = 15

# Upper bound on 'exit' commands sent while logging out
MAX_EXIT_ATTEMPTS = 10

# TrueColor hex styles for the CLI output
IP_STYLE = "#a8abe8"
LABEL_STYLE = "bold #99ff9f"
ERROR_STYLE = "#9b4c38"
PREEMPT_STYLE = "#2d93d6"


# Define exceptions for error handling
class SonicWallError(Exception):
    """Base exception for all errors raised by this script."""


class ConfigError(SonicWallError):
    """Raised when the TOML config file is missing, unreadable, or invalid."""


class FirewallConnectionError(SonicWallError):
    """Raised when an SSH session to a firewall cannot be established."""


class FirewallCommandError(SonicWallError):
    """Raised when the firewall closes the session in the middle of a command."""

    def __init__(self, cmd=""):
        super().__init__(f"The firewall closed the session while running '{cmd}'.")


class FirewallPreemptError(SonicWallError):
    """Raised when another admin holds (or takes) the configuration lock."""

    def __init__(
        self,
        message="Another user has configuration mode! "
        "Pass '--preempt yes' to assume config mode.",
    ):
        super().__init__(message)


class FirewallInactiveMemberError(SonicWallError):
    """Raised when the firewall we establish our session with
    is in an inactive (standby HA unit) state"""

    def __init__(
        self,
        message="Cannot configure an inactive FW (HA Standby Unit)! "
    ):
        super().__init__(message)


class PromptTimeoutError(SonicWallError):
    """Raised when the CLI prompt does not return within the timeout."""


EXPECTED_ERRORS = (
    SonicWallError,
    paramiko.SSHException,
    EOFError,
    OSError,
)


class FirewallResult(NamedTuple):
    """The outcome of configuring one firewall."""

    ip: str
    log: Text
    succeeded: bool


class RunOptions(NamedTuple):
    """Runtime options shared by every firewall worker."""

    timeout: int
    preempt: bool | None


class SessionMonitor:
    """Background thread that drains the SSH channel into a shared queue.

    Watches the stream for an asynchronous 'session preempted by' notice
    from the firewall and records who took the config lock from us.
    """

    def __init__(self, channel):
        self.channel = channel
        self.queue = queue.Queue()
        self.tail = ""
        self.eof = False
        self.preempted_by = None
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._drain, daemon=True)

    def start(self):
        """Start the background reader thread."""
        self._thread.start()

    def stop(self):
        """Signal the background reader thread to exit."""
        self._stop.set()
        if self._thread.is_alive():
            self._thread.join(timeout=1)

    def pop_chunks(self):
        """Return the chunks received since the last call."""
        chunks = []
        while True:
            try:
                chunks.append(self.queue.get_nowait())
            except queue.Empty:
                return chunks

    def _drain(self):
        while not self._stop.is_set():
            try:
                if self.channel.recv_ready():
                    chunk = self.channel.recv(4096)
                    if not chunk:
                        self.eof = True
                        return
                    self.queue.put(chunk)
                    self.tail = (
                        self.tail + chunk.decode("utf-8", errors="ignore")
                    )[-500:]
                    match = SESSION_PREEMPTED_PATTERN.search(self.tail)
                    if match:
                        self.preempted_by = (
                            match.group(1),
                            match.group(2).rstrip("."),
                        )
                elif self.channel.closed:
                    self.eof = True
                    return
            except OSError:
                self.eof = True
                return
            time.sleep(0.1)


class ZoneDisplay:
    """Live terminal view with one scrolling zone per active worker.

    Each zone shows at most `zone_height` recent lines; newer lines push
    the oldest ones out of the top of the zone. On a non-interactive
    console (e.g. piped output), lines are simply printed as they arrive.
    """

    def __init__(self, console, zone_count):
        self.console = console
        self.zone_height = max(1, console.size.height // zone_count)
        self.zones = [deque(maxlen=self.zone_height) for _ in range(zone_count)]
        self.lock = threading.Lock()
        self.live = (
            Live(console=console, auto_refresh=False)
            if console.is_terminal
            else None
        )

    def __enter__(self):
        if self.live is not None:
            self.live.start()
        return self

    def __exit__(self, *exc_info):
        if self.live is not None:
            self.live.stop()
        return False

    def post(self, zone, line):
        """Publish one log line to a worker's zone."""
        with self.lock:
            if self.live is None:
                self.console.print(line)
                return
            self.zones[zone].extend(line.split("\n"))
            self.live.update(self._render(), refresh=True)

    def _render(self):
        zones = []
        for zone in self.zones:
            padding = self.zone_height - len(zone)
            zones.append(Group(*([Text()] * padding + list(zone))))
        return Group(*zones)


def preempt_value(raw):
    """Parse a --preempt value into a boolean (case-insensitive)."""
    value = raw.lower()
    if value in ("true", "y", "yes"):
        return True
    if value in ("false", "n", "no"):
        return False
    raise argparse.ArgumentTypeError(
        f"--preempt expects a yes/no value (got {raw!r})"
    )


def parse_args(argv=None):
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        description="Apply a set of commands to SonicWall firewalls over SSH.",
        epilog=textwrap.dedent(
            """\
            examples:
              %(prog)s
                  Run with defaults: config/settings.toml, workers set to
                  half the CPU cores, 10s per-command timeout, and never
                  preempt another admin's configuration lock.
              %(prog)s -W 4 -T 30
              %(prog)s --parallel-workers 4 --timeout 30
                  Configure up to 4 firewalls simultaneously and allow 30
                  seconds for each command's response.
              %(prog)s -P
              %(prog)s --preempt yes
                  Answer 'yes' and take the configuration lock if another
                  admin holds it ('no'/'n'/'false' explicitly forbid it).
              %(prog)s --config ./lab.toml --print
                  Use a different config file, and print every firewall's
                  full session log (always saved to results.txt) to the
                  terminal before the final tally.
            """
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=DEFAULT_CONFIG_PATH,
        help=(
            "Path to the TOML config file "
            f"(default: {DEFAULT_CONFIG_PATH})"
        ),
    )
    parser.add_argument(
        "-W",
        "--parallel-workers",
        type=int,
        default=None,
        metavar="N",
        help=(
            "Number of firewalls to configure simultaneously "
            "(default: half the CPU cores, rounded down, minimum 1)"
        ),
    )
    parser.add_argument(
        "-T",
        "--timeout",
        type=int,
        default=10,
        metavar="SECONDS",
        help=(
            "How long to wait for the firewall's CLI prompt after each "
            "command before giving up on that firewall (default: 10)"
        ),
    )
    parser.add_argument(
        "-P",
        "--preempt",
        nargs="?",
        const="true",
        default=None,
        type=preempt_value,
        metavar="yes/no",
        help=(
            "Answer 'yes' to the preemption prompt if another admin holds "
            "the configuration lock. '-P' alone means yes; omitting the "
            "flag entirely never preempts"
        ),
    )
    parser.add_argument(
        "--print",
        action="store_true",
        help=(
            "After all firewalls are done, print each one's full session "
            "log to the terminal before the final tally"
        ),
    )
    args = parser.parse_args(argv)

    if args.parallel_workers is not None and args.parallel_workers < 1:
        parser.error("--parallel-workers must be a positive integer")
    if args.timeout < 1:
        parser.error("--timeout must be a positive integer")

    return args


def default_worker_count():
    """Half the CPU cores, rounded down, with a floor of 1."""
    cores = os.cpu_count() or 2
    return max(1, cores // 2)


def load_config(config_path):
    """Load the command list and firewall targets from a TOML config file.

    Returns a tuple of (commands, firewalls) matching the structures
    previously hardcoded in the COMMANDS and FIREWALLS constants.
    """
    try:
        with open(config_path, "rb") as config_file:
            config = tomllib.load(config_file)
    except FileNotFoundError as exc:
        raise ConfigError(f"Config file not found: {config_path}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"Invalid TOML in config file {config_path}: {exc}") from exc
    except OSError as exc:
        raise ConfigError(f"Could not read config file {config_path}: {exc}") from exc

    try:
        commands = config["commands"]
        firewalls = config["firewalls"]
    except KeyError as exc:
        raise ConfigError(
            f"Config file {config_path} is missing required key: {exc}"
        ) from exc

    if not isinstance(commands, list) or not all(
        isinstance(cmd, str) for cmd in commands
    ):
        raise ConfigError(
            f"'commands' in {config_path} must be a list of strings"
        )

    for fw in firewalls:
        for key in ("ip", "username", "password"):
            if key not in fw:
                raise ConfigError(
                    f"A [[firewalls]] entry in {config_path} is missing '{key}'"
                )

    return commands, firewalls


def _decode_chunks(chunks):
    """Decode the accumulated byte chunks from the channel into text."""
    return b"".join(chunks).decode("utf-8", errors="ignore").replace("\r\n", "\n")


def read_response(monitor, timeout, password=None, watch_preempt=False):
    """Read channel output (via the monitor) until the CLI prompt returns.

    Returns a tuple of (text, eof, preempt_prompt). `eof` is True when
    the remote host closed the channel (i.e. after the final logout).
    Command output can arrive in several bursts (e.g. `commit`), so
    reading continues until the prompt reappears rather than stopping at
    the first output. `preempt_prompt` is True when a config-mode command
    was answered with the config-lock preemption prompt.

    If the firewall presents an in-session 'Password:' prompt, answer it
    once with the supplied password; a repeated prompt means the firewall
    rejected it.
    """
    chunks = []
    deadline = time.monotonic() + timeout
    password_answered = False

    while time.monotonic() < deadline:
        if monitor.preempted_by:
            user, from_ip = monitor.preempted_by
            raise FirewallPreemptError(
                f"Session preempted by {user} from {from_ip}!"
            )
        new_chunks = monitor.pop_chunks()
        if new_chunks:
            chunks.extend(new_chunks)
            text = _decode_chunks(chunks)

            if PROMPT_PATTERN.search(text):
                return text, False, False

            if watch_preempt and PREEMPT_PROMPT_PATTERN.search(text):
                return text, False, True

            if password is not None and PASSWORD_PROMPT_PATTERN.search(text):
                if password_answered:
                    raise FirewallConnectionError(
                        "The firewall rejected the password at its "
                        "in-session 'Password:' prompt."
                    )
                monitor.channel.send(password.encode("utf-8") + b"\n")
                password_answered = True
                chunks = []
                deadline = time.monotonic() + timeout
        elif monitor.eof:
            return _decode_chunks(chunks), True, False

        time.sleep(0.1)

    tail = _decode_chunks(chunks).strip()[-200:]
    raise PromptTimeoutError(
        f"Timed out after {timeout}s waiting for the CLI prompt. "
        f"Last output received:\n{tail}"
    )


def friendly_error(exc):
    """Translate low-level network and SSH errors into user-friendly text."""
    # Paramiko wraps connect() failures for every resolved address in a
    # NoValidConnectionsError; the real OS error (e.g. ECONNREFUSED when
    # the host answers with a TCP RST) is nested inside it.
    if isinstance(exc, NoValidConnectionsError):
        inner_errors = list(exc.errors.values())
        return friendly_error(inner_errors[0]) if inner_errors else "No response"
    if isinstance(exc, ConnectionRefusedError):
        return "Connection refused!"
    if isinstance(exc, PromptTimeoutError) or (
        isinstance(exc, paramiko.SSHException) and "banner" in str(exc).lower()
    ):
        return "Session timeout"
    if isinstance(exc, TimeoutError) or (
        isinstance(exc, OSError)
        and exc.errno in (errno.EHOSTUNREACH, errno.ENETUNREACH)
    ):
        return "No response"
    return str(exc)


def strip_command_echo(response, command):
    """Remove the firewall's terminal echo of the sent command.

    SonicOS echoes each command back before its actual output, so the
    first received line duplicates what we sent; drop it when present.
    """
    lines = response.strip().splitlines()
    if lines and lines[0].strip() == command:
        del lines[0]
    return "\n".join(lines)


def format_log_prefix(ip):
    """Return the styled '[ip]' Text that starts every log line."""
    return Text(f"[{ip}]", style=IP_STYLE)


def format_command_result(ip, sent_desc, response, desc_width, response_style=None):
    """Format one sent command and the firewall's response for the log.

    `sent_desc` is the quoted command text (e.g. "'commit'" or
    "'exit' (2/10)"), padded to `desc_width` so every '-> Response:'
    label starts in the same column. A single-line response stays on
    the same line; each line of a multi-line response is indented to
    line up with the 'R' of 'Response:'.
    """
    line = Text.assemble(
        format_log_prefix(ip),
        " ",
        ("Sent:", LABEL_STYLE),
        f" {sent_desc.ljust(desc_width)} -> ",
        ("Response:", LABEL_STYLE),
    )
    response = response.strip()
    if not response:
        line.append(" (no output)")
    elif "\n" in response:
        indent = " " * (
            len(f"[{ip}]") + 1 + len("Sent:") + 1 + desc_width + len(" -> ")
        )
        line.append("\n" + textwrap.indent(response, indent))
    else:
        line.append(f" {response}", style=response_style)
    return line


class SessionContext(NamedTuple):
    """Shared state the session helpers need to log one firewall."""

    ip: str
    password: str
    timeout: int
    preempt: bool | None
    desc_width: int
    record: Callable[[Text], None]


def handle_preempt_prompt(channel, monitor, cmd, ctx):
    """Answer the config-lock preemption prompt per the --preempt choice."""
    if ctx.preempt:
        channel.send(b"yes\n")
        ctx.record(
            format_command_result(
                ctx.ip,
                f"'{cmd}'",
                "Preempted configuration mode!",
                ctx.desc_width,
                response_style=PREEMPT_STYLE,
            )
        )
        # Wait for the config-mode prompt now that we hold the lock
        if read_response(monitor, ctx.timeout, password=ctx.password)[1]:
            raise FirewallCommandError(cmd)
        return
    ctx.record(
        format_command_result(
            ctx.ip,
            f"'{cmd}'",
            "Config lock not acquired!",
            ctx.desc_width,
            response_style=ERROR_STYLE,
        )
    )
    if ctx.preempt is False:
        raise FirewallPreemptError(
            "Another user has configuration mode but preemption was forbidden!"
        )
    raise FirewallPreemptError()


def run_commands(channel, monitor, commands, ctx):
    """Send each command and record its response as soon as it completes.

    After a config-mode command, also watch for the preemption prompt
    that appears when another admin holds the configuration lock.
    """
    for cmd in commands:
        channel.send(cmd.encode("utf-8") + b"\n")
        watch = cmd.strip().lower() in CONFIGURE_COMMANDS
        response, eof, preempt_prompt = read_response(
            monitor, ctx.timeout, password=ctx.password, watch_preempt=watch
        )
        if preempt_prompt:
            handle_preempt_prompt(channel, monitor, cmd, ctx)
            continue
        if HA_STANDBY_PATTERN.search(response):
            ctx.record(
                format_command_result(
                    ctx.ip,
                    f"'{cmd}'",
                    "Exiting because FW is in standby mode",
                    ctx.desc_width,
                    response_style=ERROR_STYLE,
                )
            )
            raise FirewallInactiveMemberError()
        response = strip_command_echo(response, cmd)
        ctx.record(format_command_result(ctx.ip, f"'{cmd}'", response, ctx.desc_width))
        if eof:
            raise FirewallCommandError(cmd)


def logout_session(channel, monitor, ctx):
    """Exit each context layer until the firewall closes the session.

    The number of layers depends on the commands that were run, so
    keep exiting until the channel reports EOF.
    """
    for attempt in range(1, MAX_EXIT_ATTEMPTS + 1):
        channel.send(b"exit\n")
        try:
            response, eof, _ = read_response(
                monitor, ctx.timeout, password=ctx.password
            )
        except PromptTimeoutError as exc:
            ctx.record(
                Text.assemble(format_log_prefix(ctx.ip), f" WARNING: {exc!s}")
            )
            return
        response = strip_command_echo(response, "exit")
        ctx.record(
            format_command_result(
                ctx.ip,
                f"'exit' ({attempt}/{MAX_EXIT_ATTEMPTS})",
                response,
                ctx.desc_width,
            )
        )
        if eof:
            ctx.record(
                Text.assemble(
                    format_log_prefix(ctx.ip),
                    " Session closed by the firewall; logged out.",
                )
            )
            return
    ctx.record(
        Text.assemble(
            format_log_prefix(ctx.ip),
            f" WARNING: Sent {MAX_EXIT_ATTEMPTS} "
            "'exit' commands but the firewall never closed the session.",
        )
    )


def update_sonicwall(fw, commands, options, emit=None):
    """Apply the config-file commands to one firewall target.

    Each completed log line is passed to `emit` (when supplied) as soon
    as it is produced, so progress can be shown live, and is also kept
    in the full session log that is returned at the end.
    """

    ip = fw["ip"]

    log = []

    def record(line):
        log.append(line)
        if emit is not None:
            emit(line)

    record(Text.assemble(format_log_prefix(ip), " Starting deployment..."))

    # Pad the quoted command descriptions so every '-> Response:' label
    # starts in the same column, based on the longest command (or the
    # longest possible 'exit' descriptor, if that is longer).
    desc_width = max(
        max((len(f"'{cmd}'") for cmd in commands), default=0),
        len(f"'exit' ({MAX_EXIT_ATTEMPTS}/{MAX_EXIT_ATTEMPTS})"),
    )

    succeeded = True
    monitor = None
    ssh = paramiko.SSHClient()
    try:
        # Initialize Paramiko SSH client
        ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())

        # Connect to the firewall
        ssh.connect(
            ip,
            username=fw["username"],
            password=fw["password"],
            timeout=CONNECT_TIMEOUT,
            banner_timeout=CONNECT_TIMEOUT,
            auth_timeout=CONNECT_TIMEOUT,
            look_for_keys=False,
            allow_agent=False
        )

        # Invoke an interactive shell session to handle context menu changes
        channel = ssh.invoke_shell()

        # Monitor the stream in the background for an asynchronous
        # 'session preempted by' notice from the firewall
        monitor = SessionMonitor(channel)
        monitor.start()

        # Wait for the initial CLI prompt. This also absorbs the login
        # banner, however long the FW takes to present it, and answers
        # an in-session 'Password:' prompt if the FW presents one.
        if read_response(monitor, options.timeout, password=fw["password"])[1]:
            raise FirewallConnectionError(
                "The firewall closed the session before reaching a CLI prompt."
            )
        record(Text.assemble(format_log_prefix(ip), " Logged in; CLI prompt detected."))
        # Execute each configuration command sequentially. Each command
        # is only 'done' once the CLI prompt returns, which keeps the
        # sent commands and their responses in sync.
        ctx = SessionContext(
            ip=ip,
            password=fw["password"],
            timeout=options.timeout,
            preempt=options.preempt,
            desc_width=desc_width,
            record=record,
        )
        run_commands(channel, monitor, commands, ctx)
        logout_session(channel, monitor, ctx)

    except EXPECTED_ERRORS as exc:
        succeeded = False
        record(
            Text.assemble(
                format_log_prefix(ip),
                " ",
                ("ERROR:", ERROR_STYLE),
                f" {friendly_error(exc)}",
            )
        )
    finally:
        if monitor is not None:
            monitor.stop()
        ssh.close()

    return FirewallResult(ip=ip, log=Text("\n").join(log), succeeded=succeeded)


def run_firewalls(console, commands, firewalls, workers, options):
    """Configure every firewall, streaming each worker's log lines live.

    Each worker thread claims one zone of the live display and keeps it
    for the whole run, so a zone simply moves on to the next firewall
    when its current one finishes. Returns the per-firewall results in
    config-file order.
    """
    thread_local = threading.local()
    zone_ids = itertools.count()

    def claim_zone():
        if not hasattr(thread_local, "zone"):
            thread_local.zone = next(zone_ids)
        return thread_local.zone

    with ZoneDisplay(console, min(workers, len(firewalls))) as display:

        def run(fw):
            emit = partial(display.post, claim_zone())
            return update_sonicwall(fw, commands, options, emit=emit)

        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
            return list(executor.map(run, firewalls))


def write_results_log(results, output_path):
    """Write each firewall's full session log to the output text file."""
    with open(output_path, "w", encoding="utf-8") as output_file:
        for result in results:
            output_file.write(result.log.plain)
            output_file.write("\n" + "-" * 60 + "\n")


def print_tally(console, results):
    """Print the final success/failure tally for the run."""
    succeeded = sum(1 for result in results if result.succeeded)
    console.print(
        Text.assemble(
            ("Finished:", LABEL_STYLE),
            f" {succeeded} of {len(results)} firewalls configured successfully.",
        )
    )
    failed = [result.ip for result in results if not result.succeeded]
    if failed:
        console.print(
            Text.assemble(("Failed:", ERROR_STYLE), f" {', '.join(failed)}")
        )


def main():
    """Main function to execute updates on the configured firewalls in parallel."""
    args = parse_args()
    console = Console()
    error_console = Console(stderr=True)

    try:
        commands, firewalls = load_config(args.config)
    except ConfigError as exc:
        error_console.print(Text.assemble(("ERROR:", ERROR_STYLE), f" {exc!s}"))
        raise SystemExit(1) from exc

    workers = (
        args.parallel_workers
        if args.parallel_workers is not None
        else default_worker_count()
    )

    # Each firewall gets the same set of commands applied to it;
    # max_workers only controls how many are configured simultaneously.
    options = RunOptions(timeout=args.timeout, preempt=args.preempt)
    results = run_firewalls(console, commands, firewalls, workers, options)

    write_results_log(results, OUTPUT_LOG_PATH)

    if args.print:
        # Drop the finished worker zones so the full logs don't
        # appear duplicated beneath them
        if console.is_terminal:
            console.clear()
            console.print(("\n" * 3) + ("-" * 60))
        for result in results:
            console.print(result.log)
            console.print("-" * 60)

    print_tally(console, results)

if __name__ == "__main__":
    main()
