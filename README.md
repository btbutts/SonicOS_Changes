## Usage

#### 1. Install a python virtual env
First, after cloning the repo, cd to the `SonicOS_Changes` directory in PowerShell or bash.
Then create and activate the virtual environment
```pwsh
python -m venv .venv

# On PowerShell run the following to activate the venv
.\.venv\Scripts\Activate.ps1

# If PowerShell blocks the activation script with an UnauthorizedAccess error,
# allow local scripts to run for your user account, then retry activation:
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser

# For bash or zsh
source .venv/bin/activate
```

#### 2. Install the script requirements
```bash
pip install -r requirements.txt

```

#### 3. Execute the script
```bash
python3 scripts/toggle_diag.py -h

```

## Configure the script
The Script uses the `settings.toml` file in the repo's `scripts/config/`
to fetch the commands to run on the remote device, as well as for the
credentials to authenticate with the device. This script was originally
created to run the same set of commands in a sequence on more than one
FW at once.

It appears like the following:
```toml
# Sequence of commands to execute
# These execute in order as they
# appear from the top > down
commands = [
    "configure terminal",
    "diag advanced firewall",
    "no ftp-bounce-attack-protection",
    "commit"
]

# List of firewall targets
# Each unique FW needs the same
# header `[[firewalls]]` to ensure
# it is correctly parsed in python
[[firewalls]]
ip = "192.168.99.1"
username = "admin"
password = "YourPassword Here"

[[firewalls]]
ip = "192.168.99.2"
username = "admin"
password = "YourPasswordHere"
```

Add your commands to the `commands` array of strings, one command per line.
Then add your device credentials under the `[[firewalls]]` header. You must
include a separate `[[firewalls]]` header above each unique FW. The script
will parse these into a single dictionary.

