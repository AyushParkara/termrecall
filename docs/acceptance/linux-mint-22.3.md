# Linux Mint 22.3 release acceptance

Run the desktop and reboot checks in a disposable Linux Mint 22.3 Cinnamon account.
Record the date, tester, wheel hash, operating system, Bash, terminal and agent versions,
the full synthetic session IDs, and the result of each check. Use test conversations that
contain no personal information. Keep a record of which window and tab received each
launch. A skipped desktop or reboot check leaves that release gate open.

## Saved history before installing capture

1. Create two saved Pi conversations with distinct IDs in the same project. Keep an older
   archived Codex fixture with a recorded full ID. Create the history before installing
   TermRecall. In Pi, `/session` shows the active ID and file.
2. Install using the history-only procedure in [the installation guide](../INSTALL.md).
   Run bare `termrecall restore` from a terminal with a pre-existing GNOME Terminal window open.
   Find and select the older Pi session and archived Codex session. Decline the batch.
   Repeat with EOF at confirmation. Count the windows and tabs after each run.
   Both counts must stay unchanged.
3. Check the archived Codex conversation's availability in the preview. If the installed
   Codex build requires an active conversation, unarchive the synthetic fixture explicitly.
   Select both Pi conversations and the available Codex conversation, then explicitly approve.
   Verify each launched tab's directory and full ID in its native application. Check that
   the pre-existing window retained its original tabs. Record the number of newly created windows.
   A native prompt awaiting user input is sufficient evidence of a completed launch.
4. Repeat with a missing agent executable or a moved worktree in the fixture. Record which
   selections are unavailable and which can still be launched. If choosing a replacement
   directory, verify the final directory and the full native ID.

## Captured roster

Enable the Bash integration and service per the installation guide. Confirm
`termrecall doctor` and `termrecall status` in an independent control terminal.
Prepare the following GNOME tabs in the disposable account. Use directories that survive
a reboot, for example subdirectories of `~/Projects/TermRecall/Acceptance` in the VM.

| Tab | Before taking the snapshot | Expected recovery |
| --- | --- | --- |
| A | Open the older Pi session using the optional TermRecall Pi extension | That full Pi ID in the shared directory |
| B | Open a different Pi session in A's directory with the extension, then switch or fork inside Pi | B's last persisted full ID, distinct from A |
| C | Open Codex in another directory and record its native ID | User-selected conversation or directory; automatic Codex tab identity awaits qualification |
| D | Leave an interactive shell at its prompt | Directory only |
| E | Execute `exit` explicitly in Bash | Excluded |
| F | Run a captured Pi invocation without the extension, in the directory shared by A and B | User-selected conversation or directory |
| G | Run `sleep 600` in its own tab | Directory by default, with ordinary command replay subject to separate approval |

1. Snapshot after B's transition. Record the durable generation. In a separate trial, quit
   Pi in B and verify that a snapshot taken after the Bash prompt has returned treats B as idle.
2. Same boot, close an eligible tab using the GNOME tab-close control. Check
   `termrecall list` from the control terminal. Record the `same_boot_dead` item.
   Live tabs and explicitly exited E must be absent. Open its directory with
   `termrecall restore --backend capture --directory-only`. Verify `pwd` and that the
   terminal waits at the prompt. Recreate the full roster before the reboot trial.
3. Reboot normally with A, B, C, D, F and G still open. After login record the chooser
   count and the prior-boot roster. Check the last durable generation and compare each
   previewed Pi ID with the pre-reboot record. Preview G without approving replay.
   Declining or ending input must open zero tabs.
4. Restore a batch with both bound Pi items, idle D, and unbound F. For F explicitly
   choose the older conversation. Check all native IDs, including F, and verify D's
   directory. Repeat from an independent saved VM baseline choosing directory only for F.
   In a separate ordinary-command trial, approve G and verify exactly one new `sleep`
   process belongs to its tab.
5. Test retry with an isolated failing launch while another selected tab succeeds.
   Record which items opened and the attempt ID. Restore the unavailable resource
   and run `termrecall restore --backend capture --retry ATTEMPT_ID`.
   Check that the failed item retains its selected conversation and that the previously
   successful tab stays single. In a separate interrupted-launch trial record whether
   the outcome is uncertain and require explicit confirmation before trying it again.
6. Run `termrecall status` and `termrecall doctor`. For an outstanding fixture
   workspace, test `termrecall discard WORKSPACE_ID` with its exact confirmation and
   verify the recovery count. End only the fixture processes and revert the test VM.

## Automated checks and evidence limits

The offline Linux integration test uses two interactive Bash PTYs, the real bridge,
the compiled nonblocking helper, an isolated Pi profile, a real socket, and synthetic
native sessions. Run it with Pi available. Run the desktop smoke inside the prepared VM.

```bash
python3.12 -m pytest -q tests/integration/test_pi_capture.py
TERMRECALL_DESKTOP_TEST=1 python3.12 -m pytest -v -m desktop tests/desktop/test_gnome_acceptance.py
```

On 2026-11-26, the two-PTY test with Pi 1.6.1 recorded two distinct sessions in one
directory, persisted both IDs, and cleared the active binding when Pi returned to Bash.
It also verified a switch after the service restarted and a restored Pi tab reporting
its binding again. The GNOME desktop smoke passed on Mint 22.3, GNOME Terminal 3.52.0,
VTE 0.76.0, and Muffin 6.6.3 in an isolated display. A separate picker run opened two
Pi 1.6.1 conversations and one active Codex 0.172.0 conversation in one new window,
with native evidence of all three full IDs and the pre-existing window retained.

A disposable Mint 22.3 guest saved generation 10 with two active Pi sessions in the
same working directory and an idle Bash shell. A second kernel boot against the same
persistent disk loaded generation 10 and listed all three items as `previous_boot`,
with both original full Pi IDs. GNOME Terminal startup timed out in the emulated
guest, so the graphical check used a copy of that same checkpoint and its two
session files on a separate isolated Mint display, with paths relocated into a
temporary home. Decline and EOF opened zero tabs. Approval reopened both exact Pi
sessions and an interactive Bash in the idle directory in one new GNOME window,
while retaining the existing window.

In a separate isolated Mint display, the real Cinnamon session manager
dispatched the packaged autostart entry exactly once. Its chooser accepted
keyboard selection and approval, reopened the two recorded Pi sessions and an
idle Bash tab in one new window, and cleared the recovery roster. This trial
used Metacity as the window manager and a copy of the guest checkpoint. A new
isolated login using the final build also opened exactly one chooser, with
GNOME Terminal's D-Bus service initially stopped.

The graphical reboot check on stock Cinnamon remains open. The default Cinnamon
shell failed to register in the software-emulated guest. In a second guest trial
using Metacity, the same persistent disk returned six prior-boot items, including
both exact Pi bindings after the session switch. Cinnamon dispatched the autostart
entry once on the new boot. The acceptance script timed out waiting for the chooser
window in that guest.

A native GNOME retry test forced one selected Pi launch to fail against an
unavailable isolated D-Bus address. The other Pi tab opened successfully.
Restoring the bus and retrying opened only the failed tab, with its original
selection and directory. Repeating the old attempt opened zero tabs. A separate
trial withheld a real launch receipt and exercised the explicit uncertainty
confirmation before allowing a retry.

On the same boot, closing an idle tab in GNOME listed only that tab as
`same_boot_dead`. An explicitly exited Bash and another live tab were excluded.
Directory-only recovery opened Bash at the expected `pwd`. Incorrect discard
confirmation preserved the test workspace. Exact confirmation cleared it and
status reported zero recovery items.

In a real GNOME session, declining an ordinary command or selecting directory
only opened Bash at the recorded directory. Approving the command and the batch
started exactly one foreground `sleep 600` in the expected tab. Declining the
batch opened zero tabs.

The release regression suite passed 1,676 tests with three skipped. A separate
native-shell regression reproduced Bash sending the capture bridge `SIGHUP`
while the explicit-exit event was still in its pipe. The bridge now drains the
pipe to EOF. The original failure and repeated native Pi runs verified the fix.
The login coordinator waits for GNOME Terminal's D-Bus service when `gdbus` is
available, then submits one chooser window request.

OpenCode 1.18.25 reopened two separate synthetic conversations by ID and
displayed the expected transcript in each case. Hermes Agent v0.23.4 reopened
four synthetic conversations with a running local gateway. The Hermes trial
included an older ID reused in two profiles, and each profile displayed its own
transcript. First-run Hermes setup and gateway startup were outside that trial.

A separate Codex CLI 0.172.0 experiment used an isolated profile, a reviewed fixture
hook, and an unavailable loopback model endpoint. The startup, resume and fork hook
IDs all resolved through App Server `thread/read`. The native CLI printed the same
resume target on exit, including the new fork ID. Idle startup and resume emitted no
hook record before the first synthetic turn. The default CLI also uses a managed App
Server, so associating its hook process with one foreground Bash tab requires separate
evidence. Exact automatic Codex capture remains unqualified. [Codex hook events](https://learn.chatgpt.com/docs/hooks)
