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


# Define exceptions for error handling
class SonicWallError(Exception):
    """Base exception for all errors raised by this script."""


class ConfigError(SonicWallError):
    """Raised when the TOML config file is missing, unreadable, or invalid."""


class FirewallConnectionError(SonicWallError):
    """Raised when an SSH connection to a firewall cannot be established."""


class FirewallCommandError(SonicWallError):
    """Raised when a command cannot be sent to a firewall."""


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
    args = parser.parse_args(argv)

    if args.parallel_workers is not None and args.parallel_workers < 1:
        parser.error("--parallel-workers must be a positive integer")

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


def update_sonicwall(fw, commands):
    """Iteratively apply the config-file commands to one firewall target."""

    ip = fw["ip"]
    username = fw["username"]
    password = fw["password"]

    log = []
    log.append(f"[{ip}] Starting deployment...")

    try:
        # Initialize Paramiko SSH client
        ssh = paramiko.SSHClient()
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
        time.sleep(1) # Wait for the initial login prompt

        # Clear out login banner text from the buffer
        if channel.recv_ready():
            channel.recv(4096)

        # Execute each configuration command sequentially
        for cmd in commands:
            channel.send((cmd + "\n").encode("utf-8"))
            time.sleep(1) # Allow SonicOS time to transition context menus

            if channel.recv_ready():
                output = channel.recv(4096).decode('utf-8', errors='ignore')
                log.append(f"[{ip}] Sent: '{cmd}' -> Response:\n{output.strip()}")
            else:
                log.append(f"[{ip}] Sent: '{cmd}' -> No text output (context shifted).")

        # Gracefully exit the 3 distinct context layers
        for i in range(3):
            channel.send(b"exit\n")
            time.sleep(0.5)
            if channel.recv_ready():
                output = channel.recv(4096).decode('utf-8', errors='ignore')
                log.append(f"[{ip}] Sent: 'exit' ({i+1}/3) -> Response:\n{output.strip()}")

        channel.close()
        ssh.close()
        log.append(f"[{ip}] Successfully updated and logged out.")

    except EXPECTED_ERRORS as exc:
        log.append(f"[{ip}] ERROR: {exc!s}")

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
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        results = executor.map(partial(update_sonicwall, commands=commands), firewalls)

        for result in results:
            print(result)
            print("-" * 60)

if __name__ == "__main__":
    main()
