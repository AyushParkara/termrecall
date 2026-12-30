# Per-user installation

## Requirements

- Linux (full capture service and desktop chooser) or macOS (live TTY/agent inventory, durable observations, and saved-history CLI)
- Bash and Python 3.12 or newer with `venv`
- A C11 compiler (`cc`; on macOS, the Apple Command Line Tools / `xcrun --sdk macosx clang`) for the native helpers
- `uv` and a locally available `setuptools>=77` build dependency

Use `--commands-only` for saved-history browsing and manual restore on
compatible Linux distributions. The capture service and automatic login
chooser require Cinnamon. Linux Mint 22.3 Cinnamon with GNOME Terminal is
the end-to-end acceptance environment. Other Linux distributions and
desktop combinations have varying terminal and toolkit availability.
On macOS, `termrecall ttys`, `termrecall agents`, `termrecall agents --save`,
`termrecall agents --collect`, `termrecall agents --watch`,
`termrecall agents --previous-boot`, and `termrecall launchd-plist-path`
are supported via the bundled `termrecall-darwin-process` helper.
The background capture service, launchd auto-registration, and native macOS
GUI packaging remain separate follow-up milestones. Windows is outside this
release's support.

## Commands only from PyPI

To browse and reopen saved conversations without the capture service, you can install the published package as a user tool:

```bash
pipx install termrecall      # or: uv tool install termrecall
termrecall restore
```

This gives you the `termrecall` commands only. `termrecall setup`, `termrecall autostart`, and `termrecall uninstall` manage the Bash capture, autostart, and chooser integrations that `./install.sh` installs, so they report `no installed manifest` after a PyPI install. Use `./install.sh` when you want those integrations.

## Bootstrap with ./install.sh (primary method)

Use a verified, user-owned source checkout. The checkout root and checked source files must have group and other write permissions disabled. Run the bootstrap as your regular user.

### If the checkout is group writable

A clone made with a group-writable umask such as `0002` can fail the source permission check. For a new clone, use `umask 022` in the clone command as shown in the [quick start](../README.md#try-it-without-installing). For an existing checkout, stage a private copy and run the bootstrap from there:

```bash
umask 077 && mkdir -p "$HOME/.cache" && dest=$(mktemp -d "$HOME/.cache/termrecall-src.XXXXXX") && \
  cp -R -- /path/to/termrecall/. "$dest" && \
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
- **`setuptools>=77 is not available offline`**: re-run with `--online` to let `uv` fetch it once (the wheel build itself stays offline), or fill the `uv` cache yourself while online and re-run the installer.

```bash
./install.sh --commands-only --online
# or, to fill the cache yourself:
uv run --no-project --python 3.12 --with 'setuptools>=77' python -c pass
```

To supply a verified build dependency locally instead, place the setuptools wheel in a directory and set `UV_FIND_LINKS` to its absolute path.

```bash
UV_FIND_LINKS=/path/to/local/wheels ./install.sh --commands-only
```

The resulting wheel includes a compiled Linux helper and carries the platform tag of the build system. Build the wheel on the intended platform and libc for deployment.

## Try the release wheel in a virtual environment

For saved-history browsing, Linux x86-64 users can try the prebuilt wheel in
an isolated environment. Download the wheel, source archive, and
`SHA256SUMS` from the [v0.1.0 release](https://github.com/AyushParkara/termrecall/releases/tag/v0.1.0).
In the directory with those files, run:

```bash
sha256sum -c SHA256SUMS
# Continue only after both files report OK.
python3 -m venv .venv
.venv/bin/python -m pip install --no-index --no-deps ./termrecall-0.1.0-py3-none-linux_x86_64.whl
.venv/bin/termrecall restore --backend timestamp
```

Use Python 3.12 or newer. The wheel contains Linux binaries and needs a
compatible system libc. For Bash capture, the login chooser, and manifest-managed
upgrades, use the source bootstrap above.

## Desktop interface

The GUI and the Linux inventory and Oh My Pi commands below describe the current source checkout. The `v0.1.0` tag predates `live`, `ttys`, `agents`, `restore-preview`, and `omp-extension-path`. Check `termrecall --help` in the installation you intend to use.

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

### Preview an alternate launcher for a captured tab

If a captured tab's terminal launcher is missing, open **Captured workspace**,
select one tab, and click **Preview alternate terminal…**. Choose a terminal
and the action to inspect, either opening the recorded directory or resuming
the exact captured conversation when eligible. The preview is read-only.

For the CLI equivalent, get the workspace and item IDs from `termrecall list`.

```bash
termrecall restore-preview --workspace WORKSPACE_ID --item ITEM_ID \
  --terminal kitty --action directory_only
```

Use `--action resume_bound` to preview an exact captured conversation.

Choose **Review alternate launch…** in the GTK picker to open the tab after a separate approval. In an interactive terminal, use `restore-alternate` with the same arguments as `restore-preview`. To retry, add `--retry ATTEMPT_ID` using the returned attempt ID and review the selection again. Check your open terminals before approving a retry if the first result was unconfirmed.

After reopening the picker, select the captured item and use **Retry alternate launch…**. Review the terminal and action again. An unconfirmed prior launch still requires separate acknowledgment.

### See what's running now

Open `termrecall gui --live` or run `termrecall live` to see the foreground job in each detected Bash tab. Refresh the GUI to scan again. These are Linux process names, not saved commands or verified app identities: a wrapper can appear as its runtime, and a pipeline can show several names. **Shell foreground** means Bash owns the foreground process group; **Unknown** means the job could not be confirmed. This read-only scan does not save command arguments, change recovery, or resume any process.

### Inspect controlling TTY sessions on Linux

`termrecall ttys` shows controlling TTY sessions and their visible foreground process-group members. To see the same inventory in the picker, select **TTY inventory** or run `termrecall gui --ttys`. It works without a Bash hook, a recognized terminal emulator, or the capture service. A TTY can belong to a multiplexer or another host, so these results are not a tab list and cannot be restored. “Foreground unconfirmed” means the scan could not confirm the group, not that the terminal was idle.

### Inspect live or last-observed agents on Linux

`termrecall agents` looks for the Linux process names `pi`, `omp`, `codex`, `claude`, `opencode`, `gemini`, `copilot`, and `aider` without a shell hook. Add `--process-name my-agent` to a live or `--save` scan to include another exact process name. Linux names can be truncated or shared by unrelated programs, and an interpreter-hosted agent may use its runtime’s name. TermRecall reports terminal attachment and observed ancestry, with unknown origins shown explicitly.

To include custom names in every scan, including the scheduled collector, put one exact name per line in `~/.config/termrecall/agent-process-names.conf`. With an absolute `XDG_CONFIG_HOME`, use that directory in place of `~/.config` and pass the same value to the timer service. Blank lines and lines starting with `#` are ignored. Use up to 32 additional names, each up to 15 ASCII characters. The file must be owned by your user and writable only by your user. These names identify observations. Exact conversation reopening still requires a verified history provider.

Use `termrecall agents --save` to store a manual observation, and `termrecall agents --last` to read it back with its capture time. Observations contain no command arguments or conversation IDs and cannot launch anything.

#### Opt in to automatic observations on Linux

For the managed install at `~/.local/bin/termrecall`, copy `src/termrecall/data/systemd/termrecall-agents.service` and `src/termrecall/data/systemd/termrecall-agents.timer` from the matching source checkout into `~/.config/systemd/user/`. This requires a running systemd user manager, but not the Bash hook, capture service, or a specific terminal emulator.

```bash
systemctl --user daemon-reload
systemctl --user enable --now termrecall-agents.timer
termrecall agents --previous-boot
termrecall gui --previous-boot
```

The timer samples visible coding-agent process names and controlling TTY sessions (including visible foreground group members) about every 30 seconds while the user manager is running. Manual saves are agent-only. The **Previous boot** view is historical and offers no restore actions; **not recorded** means an older sample did not contain TTY data, while **none visible** means a scan ran and found no visible controlling TTYs. If an automatic snapshot uses an unsupported format, the collector refuses to overwrite it. Short-lived processes can be missed. TermRecall keeps the latest sample from the current boot and the last sample from the preceding observed boot. The first collection after login preserves the older boot before writing a new sample. An empty sample is still a snapshot at a particular time, not a claim that nothing was open at shutdown. Manual observations are independent of the timer. To stop collection, disable the timer with `systemctl --user disable --now termrecall-agents.timer` and stop any in-flight tick with `systemctl --user stop termrecall-agents.service`. This keeps existing observation files. If you customize `XDG_STATE_HOME`, set the same absolute path in the timer service environment and in the CLI or desktop session; otherwise they will read and write different directories.

#### Run collection without a systemd timer

Run `termrecall agents --watch 30` in the foreground or under your session supervisor on Linux. It collects once at startup and waits the specified number of seconds between completed scans. Intervals range from 5 to 3,600 seconds. It uses the same state files as the timer. Press Ctrl-C or send SIGTERM to stop after the current scan. For external schedulers that run one command per tick, use `termrecall agents --collect`.

Add `--bind-t3` to `agents --collect` or `agents --watch SECONDS` to opt in to recording T3 bindings after each saved observation. The Linux binder requires a process-scoped thread ID and checks that an ancestor holds the provider's `server-owner.sqlite` lock. It reads the matching T3 state under `${T3CODE_HOME:-$HOME/.t3}/userdata`. Use `termrecall t3-bindings` to inspect the results and `open-t3-thread` to review a specific link separately.

### Select an existing Yakuake tab

Run `termrecall yakuake-tabs` to list the exact IDs on your local session bus. Run `termrecall focus-yakuake --session ID --preview` for a read-only review, or omit `--preview` to approve selection from an interactive terminal. TermRecall pins the Yakuake connection through approval. Selection changes the active tab inside the running app. This requires the system PyGObject bindings with Gio.

## Gemini CLI, Copilot CLI, and Aider history

- **Gemini CLI** reads the active `GEMINI_CLI_HOME` profile and uses the native project registry or an unambiguous ownership marker. Exact resume uses the full session UUID. Missing or ambiguous project ownership can leave a recording undiscoverable or directory-only. [Gemini session management](https://geminicli.com/docs/cli/session-management/)

  Foreground capture is deferred. An offline PTY check with Gemini CLI 0.74.1
  observed `SessionStart` on launch with `--resume` and after `/clear`, but
  switching conversations via in-process `/resume` emitted neither
  `SessionStart` nor `SessionEnd`. A saved foreground binding could therefore
  point to the previous conversation. Exact foreground recovery requires a
  qualified way to observe every conversation switch.
- **GitHub Copilot CLI** reads `session-state` from the default configuration directory or `COPILOT_HOME`. TermRecall requires matching IDs in `workspace.yaml` and the event stream, rechecks them, and launches the exact `--session-id` with `COPILOT_HOME` set to the recorded directory. Copilot can start fresh if another process removes the selected UUID after that check. [Copilot CLI command reference](https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-command-reference)
- **Aider** uses `.aider.chat.history.md` in the current project, other catalogued working directories, or any absolute paths supplied in `TERMRECALL_AIDER_PROJECTS` as a colon-separated list. Try `termrecall sessions --tool aider --cwd /path/to/project` for one project. Restore reloads the chosen continuous chat history with Aider’s native flags. [Aider options](https://aider.chat/docs/config/options.html)

## Open an existing T3 Code thread

In T3 Code, use **Copy thread** on the thread you want to reopen. Paste that URL into an interactive terminal and review it before opening.

```bash
termrecall open-t3-thread 'https://app.t3.codes/threads/ENVIRONMENT_ID/THREAD_ID'
```

TermRecall hands the exact approved environment and thread link to your browser. Access depends on your T3 Code connection to the owning environment. Live process observations provide ancestry hints, and opening by link requires the copied thread reference. [T3 Code thread links](https://t3.codes/docs/prompt-links#share-a-thread)

To keep the exact link across a restart, use `termrecall remember-t3-thread URL --title "Release review"`. `termrecall t3-threads` lists saved links for use with `open-t3-thread`. They live in `t3-bookmarks.json` under TermRecall’s per-user state directory. Use `termrecall forget-t3-thread URL` to remove one local bookmark. Bookmark operations leave the thread in T3 Code untouched.

## Attach to a surviving tmux session

Use the exact session ID and absolute socket path from your tmux server. `tmux display-message -p '#{socket_path} #{session_id}'` shows both from inside the session.

```bash
termrecall attach-tmux --socket /path/to/socket --session '$1' --preview
termrecall attach-tmux --socket /path/to/socket --session '$1'
```

After approval, TermRecall rechecks the socket, server, and session identity before attaching in the current terminal. This path requires a surviving server and session and has been exercised on tmux 3.4.

## Add a saved-history provider

For a harness without a built-in reader, export its sessions to a local JSON file and register a provider in `${XDG_CONFIG_HOME:-$HOME/.config}/termrecall/providers.toml`. Use the harness’s exact resume syntax. Both files must be owned by you, writable only by you, and regular files. Mode `0600` works for both. This feature is available in the current source checkout.

```toml
[[provider]]
id = "example-agent"
catalog = "/home/dev/.local/state/example-agent/termrecall-export.json"
executable = "/home/dev/.local/bin/example-agent"
args = ["resume", "--profile", "{store}", "--session", "{session_id}"]
```

```json
{
  "version": 1,
  "sessions": [
    {
      "id": "a1b2c3",
      "cwd": "/home/dev/projects/example",
      "store": "work",
      "title": "Review the migration",
      "last_activity": "2026-12-18T09:15:00Z"
    }
  ]
}
```

Each row requires an ID and an absolute working directory. Omit `store` to use `default`. For resume, named stores require `{store}` as a separate argument. Use `{session_id}` once as a separate argument. When a harness has no exact resume interface, omit both `executable` and `args` to offer directory-only recovery. IDs must be unique within each store, and each export can contain up to 1,000 rows. Titles and activity are optional. TermRecall reads the file on discovery and checks the chosen row and arguments again after approval. The harness or a separate exporter updates the file.

Use `termrecall providers` to check import status, `termrecall sessions --tool example-agent` to inspect the rows, or `termrecall restore --backend timestamp --terminal alacritty` to review and open them. GNOME Terminal, Kitty, and Alacritty support literal argv for configured providers. Alacritty uses one new window per item and is a saved-history launcher. Configured providers do not participate in automatic captured-workspace resume.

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

## Opt in to Oh My Pi session capture

With a capture-enabled Bash tab and a TermRecall service running this version, start Oh My Pi with:

```bash
omp --extension "$(termrecall omp-extension-path)"
```

TermRecall can offer exact resume for verified Oh My Pi v3 transcripts in the default or a named profile. The restore is opt-in, uses the recorded file and profile, and does not continue interrupted actions. A missing, unsaved, or unsupported session cannot be resumed from capture. This integration was tested with Oh My Pi 19.6.1 through a simulated boot change; a real desktop reboot has not been qualified.

## Opt in to Zsh shell capture

With a capture service running on Linux, add this line to your `.zshrc` and open a new local interactive Zsh session in a supported terminal. Ensure that `termrecall-bridge` and `termrecall-nonblock` are on `PATH`.

```zsh
source "$(termrecall zsh-hook-path)"
```

The hook captures the working directory, shell kind, and lifecycle events. Directory-only recovery of a Zsh tab in its recorded GNOME Terminal or Kitty opens interactive Zsh and reports a missing Zsh executable. Approved replay and native agent resume run in the saved directory. TermRecall records the approved command while it is active, then the interactive Zsh hook takes over when the prompt opens. Remove the source line to opt out of capture for future interactive Zsh sessions.

## Save an explicit GNOME Terminal title or profile

In a captured GNOME Terminal Bash tab, run `termrecall_title "Build logs"` to set a saved title. Run `termrecall_title` without arguments to clear it. The recovery review shows the saved title before launch.

When you explicitly launch GNOME Terminal with a profile, pass the same profile name or UUID to the capture hook. This works with Bash or Zsh capture enabled in that tab.

```bash
profile='Work'
TERMRECALL_RESTORE_PROFILE="$profile" gnome-terminal --profile="$profile"
```

TermRecall asks GNOME Terminal to use the recorded profile during recovery. The profile's own directory policy still applies to a directory-only launch. For a profile with a custom command, use GNOME Terminal’s **Preserve working directory** setting if that command should start in the saved directory.

## Upgrade

```bash
./install.sh --upgrade
```

`--upgrade` preserves all integration states and switches `current` to the new application generation. The command links follow `current`, and the manifest is rewritten last. Keep state/config backups private (`0700` directory, `0600` files).

Install and upgrade do not automatically delete older generations. Running processes may still need to reopen files at their old absolute paths, so those generations remain on disk and continue to use space. The manifest tracks the active generation; explicit uninstall does not sweep retained generations.

Use the same or a newer build to finish or discard an outstanding alternate-terminal recovery. Older builds may refuse those records or skip checkpoints that contain native Zsh metadata.

## Uninstall

If you installed the observation timer manually, disable the timer and stop its service as described above before uninstalling or purging state. The installer does not own these manually copied units. State purge applies to the state root selected by the uninstall command's environment.

Uninstall is manifest-driven and removes only verified, manifest-owned objects. `--yes` is noninteractive and selects a consistent application + Bash + autostart removal, preserving chooser and state.

```bash
termrecall uninstall --yes                       # removes app + Bash + autostart; keeps chooser/state
termrecall uninstall --yes --purge-state         # also quarantines and deletes recovery state
```

Interactive `uninstall` (no `--yes`) asks about application, Bash, autostart, chooser, and state separately before any mutation. Removing the application requires Bash and autostart removal; the chooser may remain. `--purge-state` without `--yes` is a usage error. State purge uses a same-filesystem private quarantine and never prints state descendants.
