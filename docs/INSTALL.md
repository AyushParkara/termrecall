# Per-user installation

## Requirements

- Linux Mint 22.3 Cinnamon
- GNOME Terminal and interactive Bash
- Python 3.12 with `venv`
- A C11 compiler (`cc`) for the native nonblocking helper
- `uv` and a locally available `setuptools>=77` build dependency

## Bootstrap with ./install.sh (primary method)

Use a verified, user-owned source checkout. The checkout root and checked source files must have group and other write permissions disabled. Run the bootstrap as your regular user.

### If the checkout is group writable (the usual default)

A normal `git clone` under a common umask is group writable, so `./install.sh` refuses it before changing anything and prints the exact command for your path. The installer never loosens or fixes permissions on your checkout. Stage a private copy and run the bootstrap from there:

```bash
umask 077 && mkdir -p "$HOME/.cache" && dest=$(mktemp -d "$HOME/.cache/termrecall-src.XXXXXX") && \
  cp -R --no-preserve=mode,ownership -- /path/to/termrecall/. "$dest" && \
  chmod -R go-w "$dest" && cd "$dest" && ./install.sh --commands-only --dry-run
```

Replace `/path/to/termrecall` with your checkout and the final arguments with the mode you want. The copy is owned by you and only you can write it. Delete it after installing if you like.

For saved conversation history, preview and install the commands-only mode, then run `termrecall restore`.

```bash
./install.sh --commands-only --dry-run
./install.sh --commands-only
termrecall restore
```

Commands-only installation leaves the integration states as they are. A fresh commands-only installation can browse saved history immediately. Use full mode to enable Bash capture, Cinnamon autostart, and the chooser together.

```bash
./install.sh --full
```

### Modes and integration states

```text
./install.sh [--bash STATE] [--autostart STATE] [--chooser STATE]
./install.sh MODE [--bash STATE] [--autostart STATE] [--chooser STATE] [--dry-run]
MODE  := --full | --no-autostart | --commands-only | --upgrade
STATE := enable | disable | preserve
```

| Mode | Bash capture | Cinnamon autostart | Login chooser |
| --- | --- | --- | --- |
| `--full` | Enable | Enable | Enable |
| `--no-autostart` | Enable | Disable | Preserve |
| `--commands-only` | Preserve | Preserve | Preserve |
| `--upgrade` | Preserve | Preserve | Preserve |
| Interactive | Enable | Disable | Preserve |

The table shows defaults. Interactive mode prompts for all three states. `--commands-only` and `--upgrade` accept only `preserve` for integration overrides. `--no-autostart` permits `disable` or `preserve` for autostart. `--dry-run` requires one named mode and prints the installation plan before making any changes.

The default wheel build is offline. It uses `setuptools>=77` from the `uv` cache or a local wheel directory. Before building, `./install.sh` checks both prerequisites and, if one is missing, stops with the fix:

- **`uv is not installed`**: install it for your user, for example `pipx install uv` (`sudo apt install pipx` first if needed), and make sure `~/.local/bin` is on `PATH`. Other methods are listed at <https://docs.astral.sh/uv/getting-started/installation/>.
- **`setuptools>=77 is not available offline`**: fill the `uv` cache once while online, then re-run the installer.

```bash
uv run --no-project --python 3.12 --with 'setuptools>=77' python -c pass
```

To supply a verified build dependency locally instead, place the setuptools wheel in a directory and set `UV_FIND_LINKS` to its absolute path.

```bash
UV_FIND_LINKS=/path/to/local/wheels ./install.sh --commands-only
```

The resulting wheel includes a compiled Linux helper and carries the platform tag of the build system. Build the wheel on the intended platform and libc for deployment.

## Desktop interface

The optional GUI uses GTK 3 and PyGObject. On Mint or Ubuntu, install
`python3-gi` and `gir1.2-gtk-3.0` through the system package manager. The
bindings must match the Python interpreter used by TermRecall. Choose
**Saved Conversations** or **Last Workspace**, check the rows you want, and
review the exact sessions and directories before opening a batch.

```bash
termrecall gui
termrecall gui --workspace
```

To add a TermRecall shortcut to your desktop app menu, register the generated
launcher for your user. The shortcut is managed separately from the installer.

```bash
desktop_dir="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
mkdir -p "$desktop_dir"
termrecall gui --print-launcher > "$desktop_dir/termrecall-gui.desktop"
```

To use the GUI for the supported Cinnamon login chooser, set
`TERMRECALL_LOGIN_GUI=1` in your desktop session environment and enable both
autostart and the chooser. If the GUI cannot start, the terminal chooser opens.

## Reconfigure installed integrations (no reinstall)

Public installed commands plan/apply only Bash, autostart, and chooser changes against the manifest-verified current installation. They never build, pip-install, create/switch/delete generations, or remove the application.

```bash
termrecall setup --bash STATE --autostart STATE --chooser STATE [--dry-run]
termrecall autostart enable|disable
termrecall chooser enable|disable
termrecall doctor
```

`setup` defaults every omitted state to `preserve` and rejects application modes, `--upgrade`, source/wheel/probe/descriptor flags, and positionals.

## Opt in to Pi session capture

With Bash capture enabled and the TermRecall service running, open a newly captured GNOME Terminal tab and print the path of the packaged Pi extension.

```bash
termrecall pi-extension-path
```

Paste the printed path literally into a separate command, quoting it if it contains spaces. TermRecall recognizes the direct foreground Pi invocation when the path is supplied this way.

```bash
pi -e '/absolute/path/printed/by/termrecall.js'
```

This opts in for that Pi invocation. For ongoing use, explicitly install the reported JavaScript file in the `extensions` directory of your Pi agent configuration. Pi 1.6.1 discovers extensions under `~/.pi/agent/extensions` by default. Store sessions in a directory the TermRecall service can discover. If you use a custom session root, configure the same root for the service. The Pi extension is optional for saved history.

## Upgrade

```bash
./install.sh --upgrade
```

`--upgrade` preserves all integration states and replaces only the application generation/links; the manifest is rewritten last. Keep state/config backups private (`0700` directory, `0600` files).

## Uninstall

Uninstall is manifest-driven and removes only verified, manifest-owned objects. `--yes` is noninteractive and selects a consistent application + Bash + autostart removal, preserving chooser and state.

```bash
termrecall uninstall --yes                       # removes app + Bash + autostart; keeps chooser/state
termrecall uninstall --yes --purge-state         # also quarantines and deletes recovery state
```

Interactive `uninstall` (no `--yes`) asks about application, Bash, autostart, chooser, and state separately before any mutation. Removing the application requires Bash and autostart removal; the chooser may remain. `--purge-state` without `--yes` is a usage error. State purge uses a same-filesystem private quarantine and never prints state descendants.
