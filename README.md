# TermRecall

**Find a past AI coding session and reopen it in the project where it started.** On Linux Mint Cinnamon, TermRecall can also reopen captured terminal workspaces after a reboot.

Search local history from **Codex, Claude Code, OpenCode, Pi, Hermes, Oh My Pi, Gemini CLI, GitHub Copilot CLI, and Aider** in one picker. Filter by tool, project folder, date, or text from a session title or summary. Select several results and review what will open before confirming. Other harnesses can supply a local session export through a [configured history provider](docs/INSTALL.md#add-a-saved-history-provider).

[Try it](#try-it-without-installing) · [Install](#install) · [Compatibility](#compatibility) · [Download v0.1.0](https://github.com/AyushParkara/termrecall/releases/tag/v0.1.0)

## Try it without installing

On Linux with Python 3.12 or newer, clone the release and run the history picker from source. This reads your existing local history without setting up a service, shell hook, or login integration.

```bash
(umask 022 && git clone --branch v0.1.0 https://github.com/AyushParkara/termrecall.git)
cd termrecall
PYTHONPATH=src python3 -m termrecall restore --backend timestamp
```

For example, enter `codex today atlas` to find today's Codex sessions for a project called Atlas. Then enter the displayed row number.

```text
  Filter · codex today atlas
  Sessions 1–1 of 1  ·  Page 1/1
    1  Codex
       Fix failing API tests
       /home/dev/projects/atlas
```

The picker previews the action and working directory before opening the terminal. Use `q` to cancel, or add `--directory-only` to open a shell in the project without resuming the agent. If the picker finds no sessions, run a supported coding tool locally and try again. Opening a conversation requires the original tool and a supported terminal emulator.

Words like `to`, `from`, `since`, `after`, `before`, and `until` filter by date only when a `YYYY-MM-DD` date follows them, so `migrate to postgres` searches for all three words. Use `tool:codex`, `sort:oldest`, `after:2026-11-01`, or `before:2026-11-30` to filter explicitly, and quote a word (`"pi"`) to search for it as plain text.

## Install

For saved-history browsing on Linux x86-64 with a compatible glibc and Python 3.12+, install the [PyPI wheel](https://pypi.org/project/termrecall/) into a virtual environment.

```bash
python3 -m venv .termrecall-venv
.termrecall-venv/bin/python -m pip install --only-binary=:all: termrecall
.termrecall-venv/bin/termrecall restore --backend timestamp
```

Use `termrecall gui` for a GTK picker with checkboxes and a confirmation screen, or `termrecall sessions` to list sessions without opening them. Activate the virtual environment first or use the full executable path from the example. See the [installation guide](docs/INSTALL.md) for GUI requirements, the GitHub release wheel, and managed installation from source.

### Restore your terminal workspace after login

On Cinnamon, run `./install.sh --full` from the [source checkout](#try-it-without-installing) to enable Bash capture, autostart, and the login chooser. See [bootstrap requirements](docs/INSTALL.md#bootstrap-with-installsh-primary-method) first. After logging in again and starting capture-enabled Bash tabs, TermRecall can checkpoint their working directories. The picker can reopen idle shells and resume supported conversations from the same workspace. Ordinary command replay requires separate approval. Typing `exit` in a capture-enabled Bash shell removes that tab from recovery.

Use `termrecall gui --workspace` to start on the recovery queue, or `termrecall gui --live` (`termrecall live` in the CLI) to see currently open Bash tabs. Live detection is read-only and does not require the capture service. It recognizes direct Bash tabs in GNOME Terminal, Kitty, Konsole and XFCE Terminal; Yakuake is live-only. [Enable window grouping and tab order](docs/INSTALL.md#preserve-terminal-windows-and-tab-order) if you want layout capture.

## Compatibility

- **Platforms:** Linux with Python 3.12+. Linux Mint 22.3 Cinnamon with GNOME Terminal is the end-to-end acceptance environment. Cinnamon is required for the supported workspace capture service and login chooser. Check the [release notes](https://github.com/AyushParkara/termrecall/releases/tag/v0.1.0) for validation specific to the shipped wheel.
- **Terminals:** GNOME Terminal, Kitty, Ghostty, XFCE Terminal, and Konsole have restore adapters. Alacritty opens saved history in one window per selection. Workspace recovery uses the recorded emulator for each tab. Window grouping and tab order depend on the terminal and its integration. [Terminal setup and layout limits](docs/INSTALL.md#preserve-terminal-windows-and-tab-order)
- **GNOME Terminal titles and profiles:** In a captured Bash tab, run `termrecall_title "Build logs"` to set and save a title, or `termrecall_title` to clear it. To record a profile on an initial launch, supply the same profile name to GNOME Terminal and the capture hook, for example `TERMRECALL_RESTORE_PROFILE=Work gnome-terminal --window --profile=Work`. Recovery shows these explicit values and passes them to GNOME Terminal when reopening the tab.
- **Recovery scope:** Working directories, supported sessions, and optional window and tab placement. This release does not recover scrollback, split-pane layout, window geometry, or live process state.

| Coding tool | Saved-history recovery | Captured workspace |
| --- | --- | --- |
| Codex | Resume by ID. Archived sessions can require unarchiving. | Exact ID with the optional foreground [SessionStart hook](docs/INSTALL.md#opt-in-to-codex-session-capture) |
| Claude Code | Resume by ID in the recorded directory. | Choose a saved conversation or open the directory. |
| OpenCode | Resume by ID. | Choose a saved conversation or open the directory. |
| Pi | Resume the exact conversation. | Exact ID with the optional [Pi extension](docs/INSTALL.md#opt-in-to-pi-session-capture) |
| Hermes | Resume by ID in default and named profiles. Interactive resume requires a working Hermes gateway. | Choose a saved conversation or open the directory. |
| Oh My Pi | Resume the exact v3 transcript in its default or named profile. | Exact transcript with the optional [Oh My Pi extension](docs/INSTALL.md#opt-in-to-oh-my-pi-session-capture). |
| Gemini CLI | Resume by full UUID in a verified project and storage profile. | Choose a saved conversation or open the directory. |
| GitHub Copilot CLI | Reopen the checked UUID in its recorded configuration directory. | Choose a saved conversation or open the directory. |
| Aider | Reload the project’s exact chat-history file. Each file is one continuous history. | Choose the project chat history or open the directory. |
| Configured provider | Import exact session IDs and working directories from a local export. | Saved history only. |

Run `termrecall providers` for built-in and configured history support. On Linux, `termrecall agents` also observes process names such as `gemini` and `copilot`. A live process observation gives no conversation ID. The capture service keeps workspace metadata in per-user state. See the release notes for capabilities in the published wheel. [Native history discovery details](docs/INSTALL.md#gemini-cli-copilot-cli-and-aider-history)

## Get help

Run `termrecall doctor` to check your terminal and integration setup. If something fails, [open an issue](https://github.com/AyushParkara/termrecall/issues/new/choose) with your Linux distro, desktop, terminal, TermRecall release, and steps to reproduce. Redact command arguments, paths, session identifiers, and chat content before sharing diagnostics.

## License

GPL-3.0-or-later. See [LICENSE](LICENSE) and [THIRD_PARTY.md](THIRD_PARTY.md).
