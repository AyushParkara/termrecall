# Per-user installation

## Requirements

- Linux with a supported terminal emulator for opening recovered sessions
- Bash and Python 3.12 or newer with `venv`
- A C11 compiler (`cc`) for the native helpers
- `uv` and a locally available `setuptools>=77` build dependency

Use `--commands-only` for saved-history browsing and manual restore on
compatible Linux distributions. The capture service and automatic login
chooser require Cinnamon. Linux Mint 22.3 Cinnamon with GNOME Terminal is
the end-to-end acceptance environment. Other Linux distributions and
desktop combinations have varying terminal and toolkit availability.
macOS and Windows are outside this release's support.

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

The installer accepts group-writable destination folders when the owning group
is a verified private user group. The dry run names an unsafe destination before
installation. TermRecall does not change permissions on existing folders.

```bash
./install.sh --commands-only --dry-run
./install.sh --commands-only
termrecall restore
```

Commands-only installation leaves the integration states as they are. A fresh commands-only installation can browse saved history immediately. Use full mode to enable Bash capture, Cinnamon autostart, and the chooser together.

With Bash capture enabled and the Cinnamon service running, TermRecall also discovers already-open local Kitty Bash tabs and saves their working directories. Discovered tabs reopen at a shell prompt. Agent sessions in these tabs can be selected separately from saved history.

```bash
./install.sh --full
```

### Modes and integration states

```text
./install.sh [--bash STATE] [--autostart STATE] [--chooser STATE] [--layout STATE]
./install.sh MODE [--bash STATE] [--autostart STATE] [--chooser STATE] [--layout STATE] [--dry-run]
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

### Keyboard shortcut on Cinnamon

A fresh full or interactive `./install.sh` install from a running Cinnamon desktop with the GTK requirements above sets **Super+Shift+T** to open **Live terminals**, if that key combination is available. It leaves existing shortcuts alone. Upgrades, `--commands-only`, headless installs, and pip installs do not set a shortcut. A dry run does not change keyboard settings.

To change or remove it, open **System Settings → Keyboard → Shortcuts → Custom Shortcuts** and select **TermRecall — Live terminals**. If it was not created, you can add a custom shortcut there with the command `~/.local/bin/termrecall gui --live` (use your full home directory path in place of `~`). Changes you make in Cinnamon are yours to keep or remove, including after uninstall.

## Reconfigure installed integrations (no reinstall)

Public installed commands plan/apply only Bash, autostart, and chooser changes against the manifest-verified current installation. They never build, pip-install, create/switch/delete generations, or remove the application.

```bash
termrecall setup --bash STATE --autostart STATE --chooser STATE --layout STATE [--dry-run]
termrecall autostart enable|disable
termrecall chooser enable|disable
termrecall doctor
```

`setup` defaults every omitted state to `preserve` and rejects application modes, `--upgrade`, source/wheel/probe/descriptor flags, and positionals.

## Preserve terminal windows and tab order

The interactive installer asks whether to record terminal window membership
and tab order. A fresh unattended install leaves layout capture off unless
you pass `--layout enable` with `--full` or `--no-autostart`. Change the
preference later with `termrecall setup --layout enable` or
`termrecall setup --layout disable`. Bash capture must also be enabled.
This preference controls new layout checkpoints. Existing snapshots can
still be restored.

Konsole supplies window and tab information over the local session bus.
Kitty, GNOME Terminal, and XFCE Terminal require the integrations below.
TermRecall can also restore saved Ghostty groups on GTK builds with
`+new-tab` and `+new-window` support. Older Ghostty builds open separate
windows. Automatic Ghostty layout capture is still unavailable.

### Enable automatic layout capture in Kitty

With Bash capture enabled, run `termrecall kitty-watcher-path` and add the
printed path to your Kitty configuration:

```conf
watcher /absolute/path/to/termrecall/data/kitty/watcher.py
```

Open a new Kitty instance after adding the watcher. It publishes process IDs
and window/tab positions to the private TermRecall runtime directory. The
service checkpoints that placement alongside the working directories. The
captured workspace picker then restores separate Kitty windows and their tab
order. Kitty captures without placement open as one group. Split panes are
restored as tabs.

### Enable automatic layout capture in GNOME Terminal or XFCE Terminal

Print the path to the packaged GTK 3 module with `termrecall gtk-layout-path`.
Load it in a new terminal process after enabling layout capture. For example,
to run a separate XFCE Terminal instance:

```bash
module=$(termrecall gtk-layout-path)
GTK_MODULES="${GTK_MODULES:+$GTK_MODULES:}$module" xfce4-terminal --disable-server
```

GNOME Terminal loads the module in its D-Bus-activated terminal server. In
your desktop session, set the activation environment before the server
starts:

```bash
module=$(termrecall gtk-layout-path)
export GTK_MODULES="${GTK_MODULES:+$GTK_MODULES:}$module"
dbus-update-activation-environment --systemd GTK_MODULES
```

An already running terminal server needs to be restarted for that setting to
take effect. The module activates only in GTK 3 GNOME Terminal and XFCE
Terminal processes. It records PTY identifiers and tab positions in the
private runtime directory. It does not read terminal output. The installer
does not change the desktop session environment or third-party terminal
configuration.

## Opt in to Pi session capture

With Bash capture enabled and the TermRecall service running, open a newly captured GNOME Terminal or Kitty tab and print the path of the packaged Pi extension.

```bash
termrecall pi-extension-path
```

Paste the printed path literally into a separate command, quoting it if it contains spaces. TermRecall recognizes the direct foreground Pi invocation when the path is supplied this way.

```bash
pi -e '/absolute/path/printed/by/termrecall.js'
```

This opts in for that Pi invocation. For ongoing use, explicitly install the reported JavaScript file in the `extensions` directory of your Pi agent configuration. Pi 1.6.1 discovers extensions under `~/.pi/agent/extensions` by default. Store sessions in a directory the TermRecall service can discover. If you use a custom session root, configure the same root for the service. The Pi extension is optional for saved history.

## Opt in to Codex session capture

Run `termrecall codex-hook-command` to print the command for a Codex
`SessionStart` command hook. Add it to the Codex profile's `hooks.json`,
enable hooks in the profile, and trust the hook in Codex.

```json
{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"<printed command>"}]}]}}
```

Use a foreground Codex session in a capture-enabled Bash tab. Shared Codex
App Server sessions cannot identify the originating tab. On Codex 0.172.0,
the tested profile uses `hooks = true` and `daemon_auto_start = false` under
`[features]` in `config.toml`. The hook reports when a conversation begins
its first turn. The picker offers exact resume after verifying the thread ID
against an active rollout in the configured Codex store.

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
