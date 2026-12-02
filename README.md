# TermRecall

Find an older coding conversation or reopen your last terminal workspace. TermRecall runs on Linux with Python 3.12 or newer. Manual recovery from saved history works with supported terminal emulators. The session capture service and automatic login restore use Cinnamon. Linux Mint 22.3 is the end-to-end test platform.

## Find and reopen your work

Run `termrecall restore`, then combine a tool, date, folder, or recognizable text in one search. Select the rows you want and review the exact conversations and directories before opening them in a new GNOME Terminal window.

```text
Search or select > pi yesterday api_scraping
Search or select > 1,2
```

For a desktop window with search, checkboxes, and a confirmation screen, run
`termrecall gui`. Use `termrecall gui --workspace` to start with the last
captured workspace. [Desktop interface requirements and setup](docs/INSTALL.md#desktop-interface)

Saved history reads local tool stores and works with the commands-only installation. With Bash capture enabled, the picker also offers the last captured workspace, including idle shells. The optional Pi extension and Codex hook identify exact conversations for capture-enabled tabs. A saved workspace can reopen idle tabs and resume approved conversations in the same restore. An ordinary command requires a separate restart approval. Typing `exit` in a capture-enabled Bash shell removes that tab from recovery.

Workspace restore uses each tab's recorded terminal emulator. With layout capture enabled, Konsole reports placement over the session bus, Kitty uses a watcher, and GNOME Terminal and XFCE Terminal use a GTK 3 module. Ghostty 1.4 can restore saved window groups, while automatic Ghostty layout capture is still unavailable. TermRecall uses the latest saved checkpoint after a reboot or power loss. [Setup and terminal support](docs/INSTALL.md#preserve-terminal-windows-and-tab-order)

| Tool | Saved conversations | Captured workspace |
| --- | --- | --- |
| Pi | Resume an exact conversation | Automatic exact ID with the Pi extension |
| Codex | Resume an active conversation. Archived entries can require unarchiving. | Exact ID with the optional foreground SessionStart hook |
| OpenCode | Reopen by session ID | Choose a saved conversation or open the directory |
| Claude Code | Reopen by session ID from the recorded directory. Automatic exact capture is not available. | Choose a saved conversation or open the directory |
| Hermes | Reopen by ID in default and named profiles. Interactive resume requires a working Hermes gateway. | Choose a saved conversation or open the directory |

The release scope is conversation and directory recovery in the supported Mint desktop. Panes, scrollback, window geometry, and live process state are outside that scope.

## Install for one user

Run the bootstrap from a verified source checkout as your regular user. The commands-only install is enough to browse your saved conversations.

```bash
./install.sh --commands-only
termrecall restore
```

`./install.sh --full` enables Bash capture, Cinnamon autostart, and the login chooser. Add `--dry-run` to preview either mode. If the installer reports a group-writable checkout, a missing `uv`, or a missing offline `setuptools>=77`, it prints the exact fix. [Installation requirements, private-copy staging, offline builds, and the optional Pi extension](docs/INSTALL.md)

After installation:

```bash
termrecall status
termrecall list
termrecall restore --backend capture
termrecall restore --backend timestamp
termrecall sessions --tool pi --cwd /path/to/project --limit 50
termrecall doctor
```

Installed integrations can be reconfigured without reinstalling:

```bash
termrecall setup --bash enable --autostart disable --chooser preserve
termrecall uninstall --yes                     # removes app + Bash + autostart; keeps chooser/state
termrecall uninstall --yes --purge-state        # also quarantines and deletes recovery state
```

## Development and release checks

```bash
python3.12 -m venv .venv
.venv/bin/pip install '.[test]'
.venv/bin/python -m pytest -q -m 'not desktop'
.venv/bin/python -m compileall -q src tests
```

The desktop smoke test is opt-in and opens real GNOME Terminal windows only when `TERMRECALL_DESKTOP_TEST=1`. Release acceptance also requires the manual Linux Mint procedure in [docs/acceptance/linux-mint-22.3.md](docs/acceptance/linux-mint-22.3.md).

## License

GPL-3.0-or-later. See [LICENSE](LICENSE), [THIRD_PARTY.md](THIRD_PARTY.md), and [LICENSES/README](LICENSES/README).
