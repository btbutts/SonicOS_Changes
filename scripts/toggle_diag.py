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
import os
import re
import sys
import time
from functools import partial
from pathlib import Path

import paramiko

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

# SonicOS CLI prompts end in '>' at the base CLI
# (e.g. 'admin@MyFirewall> ') or in '#' inside config contexts
# (e.g. 'config(MyFirewall)# ', '(config-diag-adv-firewall)# ',
# '(edit-ipv4-address-group[MyGroup])# '). The hostname and context
# text are not predictable, so only the trailing character is matched.
PROMPT_PATTERN = re.compile(r"[>#]\s*$")

# Some firmware presents an additional 'Password:' prompt inside the
# shell channel even after SSH authentication already succeeded.
PASSWORD_PROMPT_PATTERN = re.compile(r"password:\s*$", re.IGNORECASE)

# Upper bound on 'exit' commands sent while logging out. Every config
# context entered needs its own 'exit', plus one final 'exit' to log
# out; the cap prevents looping forever if a FW never closes its side.
MAX_EXIT_ATTEMPTS = 10

# Define exceptions for error handling
class SonicWallError(Exception):
    """Base exception for all errors raised by this script."""


class ConfigError(SonicWallError):
    """Raised when the TOML config file is missing, unreadable, or invalid."""


class FirewallConnectionError(SonicWallError):
    """Raised when an SSH session to a firewall cannot be established."""


class FirewallCommandError(SonicWallError):
    """Raised when a command cannot be sent to a firewall."""


class PromptTimeoutError(SonicWallError):
    """Raised when the CLI prompt does not return within the timeout."""


# Exceptions we expect while talking to a firewall over SSH.
# Caught as a group inside update_sonicwall so one bad target
# does not abort the entire run.
EXPECTED_ERRORS = (
    SonicWallError,
    paramiko.SSHException,
    EOFError,
    OSError,
)


def parse_args(argv=None):
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        description="Apply a set of commands to SonicWall firewalls over SSH."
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
    return b"".join(chunks).decode("utf-8", errors="ignore")


def read_response(channel, timeout, password=None):
    """Read channel output until the SonicOS CLI prompt returns.

    Returns a tuple of (text, eof). `eof` is True when the remote host
    closed the channel (i.e. after the final logout). Command output can
    arrive in several bursts (e.g. `commit`), so reading continues until
    the prompt reappears rather than stopping at the first output.

    If the firewall presents an in-session 'Password:' prompt, answer it
    once with the supplied password; a repeated prompt means the firewall
    rejected it.
    """
    chunks = []
    deadline = time.monotonic() + timeout
    password_answered = False

    while time.monotonic() < deadline:
        if channel.recv_ready():
            chunk = channel.recv(4096)
            if not chunk:
                return _decode_chunks(chunks), True
            chunks.append(chunk)
            text = _decode_chunks(chunks)

            if PROMPT_PATTERN.search(text):
                return text, False

            if password is not None and PASSWORD_PROMPT_PATTERN.search(text):
                if password_answered:
                    raise FirewallConnectionError(
                        "The firewall rejected the password at its "
                        "in-session 'Password:' prompt."
                    )
                channel.send(password.encode("utf-8") + b"\n")
                password_answered = True
                chunks = []
                deadline = time.monotonic() + timeout
        elif channel.closed:
            return _decode_chunks(chunks), True

        time.sleep(0.1)

    tail = _decode_chunks(chunks).strip()[-200:]
    raise PromptTimeoutError(
        f"Timed out after {timeout}s waiting for the CLI prompt. "
        f"Last output received:\n{tail}"
    )


def update_sonicwall(fw, commands, timeout):
    """Apply the config-file commands to one firewall target."""

    ip = fw["ip"]
    username = fw["username"]
    password = fw["password"]

    log = []
    log.append(f"[{ip}] Starting deployment...")

    ssh = paramiko.SSHClient()
    try:
        # Initialize Paramiko SSH client
        ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())

        # Connect to the firewall
        ssh.connect(
            ip,
            username=username,
            password=password,
            look_for_keys=False,
            allow_agent=False
        )

        # Invoke an interactive shell session to handle context menu changes
        channel = ssh.invoke_shell()

        # Wait for the initial CLI prompt. This also absorbs the login
        # banner, however long the FW takes to present it, and answers
        # an in-session 'Password:' prompt if the FW presents one.
        _, eof = read_response(channel, timeout, password=password)
        if eof:
            raise FirewallConnectionError(
                "The firewall closed the session before reaching a CLI prompt."
            )
        log.append(f"[{ip}] Logged in; CLI prompt detected.")

        # Execute each configuration command sequentially. Each command
        # is only 'done' once the CLI prompt returns, which keeps the
        # sent commands and their responses in sync.
        for cmd in commands:
            channel.send(cmd.encode("utf-8") + b"\n")
            response, eof = read_response(channel, timeout, password=password)
            log.append(f"[{ip}] Sent: '{cmd}' -> Response:\n{response.strip()}")
            if eof:
                raise FirewallCommandError(
                    f"The firewall closed the session while running '{cmd}'."
                )

        # Exit each context layer until the FW closes the session. The
        # number of layers depends on the commands that were run, so
        # keep exiting until the channel reports EOF.
        for attempt in range(1, MAX_EXIT_ATTEMPTS + 1):
            channel.send(b"exit\n")
            try:
                response, eof = read_response(channel, timeout, password=password)
            except PromptTimeoutError as exc:
                log.append(f"[{ip}] WARNING: {exc!s}")
                break
            log.append(
                f"[{ip}] Sent: 'exit' ({attempt}/{MAX_EXIT_ATTEMPTS}) "
                f"-> Response:\n{response.strip()}"
            )
            if eof:
                log.append(f"[{ip}] Session closed by the firewall; logged out.")
                break
        else:
            log.append(
                f"[{ip}] WARNING: Sent {MAX_EXIT_ATTEMPTS} 'exit' commands "
                "but the firewall never closed the session."
            )

    except EXPECTED_ERRORS as exc:
        log.append(f"[{ip}] ERROR: {exc!s}")
    finally:
        ssh.close()

    return "\n".join(log)

def main():
    """Main function to execute updates on the configured firewalls in parallel."""
    args = parse_args()

    try:
        commands, firewalls = load_config(args.config)
    except ConfigError as exc:
        raise SystemExit(f"ERROR: {exc!s}") from exc

    workers = (
        args.parallel_workers
        if args.parallel_workers is not None
        else default_worker_count()
    )

    # Each firewall gets the same set of commands applied to it;
    # max_workers only controls how many are configured simultaneously.
    run = partial(update_sonicwall, commands=commands, timeout=args.timeout)
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        results = executor.map(run, firewalls)

        for result in results:
            print(result)
            print("-" * 60)

if __name__ == "__main__":
    main()
