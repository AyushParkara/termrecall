# SPDX-License-Identifier: GPL-3.0-or-later
import io
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from termrecall.cli import EXIT_FAILURE, EXIT_OK, EXIT_REFUSED, run
from termrecall.t3_bookmarks import T3Bookmark, forget_t3_bookmark, list_t3_bookmarks, remember_t3_bookmark
from termrecall.t3_reference import T3ThreadReference, parse_t3_thread_link


class T3ThreadReferenceTests(unittest.TestCase):
    def test_round_trips_exact_environment_and_thread(self):
        link = "https://app.t3.codes/threads/Environment-01/Thread_02"
        reference = parse_t3_thread_link(link)
        self.assertEqual(reference, T3ThreadReference("Environment-01", "Thread_02"))
        self.assertEqual(reference.url, link)

    def test_distinguishes_same_thread_id_in_different_environments(self):
        first = parse_t3_thread_link("https://app.t3.codes/threads/first/thread")
        second = parse_t3_thread_link("https://app.t3.codes/threads/second/thread")
        self.assertNotEqual(first, second)

    def test_rejects_noncanonical_and_ambiguous_links(self):
        prefix = "https://app.t3.codes/threads/"
        for link in (
            "thread",
            "http://app.t3.codes/threads/env/thread",
            "https://app.t3.codes.evil.invalid/threads/env/thread",
            "https://app.t3.codes@evil.invalid/threads/env/thread",
            "t3code://threads/env/thread",
            "https://app.t3.codes/env/thread?prompt=text",
            prefix + "env/thread?prompt=text",
            prefix + "env/thread#message",
            prefix + "env/thread\n",
            prefix + "env/",
            prefix + "env/thread/",
            prefix + "env/../thread",
            prefix + "env/..",
            prefix + "env/thread%2Fother",
            prefix + "env/" + "x" * 257,
        ):
            with self.subTest(link=link):
                with self.assertRaises(ValueError):
                    parse_t3_thread_link(link)

    def test_direct_construction_validates_identifiers(self):
        with self.assertRaises(ValueError):
            T3ThreadReference("env", "thread?prompt=text")

    def test_cli_never_opens_when_input_is_unattended_declined_or_invalid(self):
        url = "https://app.t3.codes/threads/Environment-01/Thread_02"
        for link, interactive, answer in ((url, False, "y\n"), (url, True, "n\n"),
                                           (url + "?prompt=hello", True, "y\n")):
            with self.subTest(link=link, interactive=interactive, answer=answer):
                stdin = Mock()
                stdin.isatty.return_value = interactive
                stdin.readline.return_value = answer
                with patch("webbrowser.open") as opener:
                    self.assertEqual(run(["open-t3-thread", link], stdin, io.StringIO(), io.StringIO()), EXIT_REFUSED)
                opener.assert_not_called()

    def test_cli_hands_only_the_exact_approved_link_to_the_browser(self):
        url = "https://app.t3.codes/threads/Environment-01/Thread_02"
        stdin = Mock()
        stdin.isatty.return_value = True
        stdin.readline.return_value = "yes\n"
        for opened in (True, False):
            with self.subTest(opened=opened), patch("webbrowser.open", return_value=opened) as opener:
                stdout, stderr = io.StringIO(), io.StringIO()
                self.assertEqual(run(["open-t3-thread", url], stdin, stdout, stderr), EXIT_OK if opened else EXIT_FAILURE)
                self.assertIn(url, stdout.getvalue())
                opener.assert_called_once_with(url, new=2)


class T3BookmarkTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.path = self.root / "state" / "t3-bookmarks.json"
        self.first = T3ThreadReference("local", "same-id")
        self.second = T3ThreadReference("remote", "same-id")

    def test_persist_two_environments_and_update_only_the_exact_reference(self):
        self.assertEqual(list_t3_bookmarks(self.path), ())
        self.assertFalse(self.path.parent.exists())
        remember_t3_bookmark(self.path, T3Bookmark(self.first, "Older title"))
        remember_t3_bookmark(self.path, T3Bookmark(self.second, "Remote"))
        remember_t3_bookmark(self.path, T3Bookmark(self.first, "New title"))
        self.assertEqual(list_t3_bookmarks(self.path), (T3Bookmark(self.first, "New title"), T3Bookmark(self.second, "Remote")))
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)

    def test_unsupported_state_is_preserved(self):
        self.path.parent.mkdir()
        data = b'{"version": 9, "bookmarks": []}'
        self.path.write_bytes(data)
        self.path.chmod(0o600)
        with self.assertRaises(ValueError):
            remember_t3_bookmark(self.path, T3Bookmark(self.first))
        self.assertEqual(self.path.read_bytes(), data)

    def test_forget_removes_only_the_exact_local_reference_and_is_idempotent(self):
        self.assertFalse(forget_t3_bookmark(self.path, self.first))
        self.assertFalse(self.path.parent.exists())
        remember_t3_bookmark(self.path, T3Bookmark(self.first, "First environment"))
        remember_t3_bookmark(self.path, T3Bookmark(self.second, "Second environment"))
        self.assertTrue(forget_t3_bookmark(self.path, self.first))
        self.assertFalse(forget_t3_bookmark(self.path, self.first))
        self.assertEqual(list_t3_bookmarks(self.path), (T3Bookmark(self.second, "Second environment"),))

    def test_cli_reads_saved_references_without_opening_threads(self):
        with patch.dict(os.environ, {"XDG_STATE_HOME": str(self.root)}), patch("webbrowser.open") as opener:
            self.assertEqual(run(["remember-t3-thread", self.first.url, "--title", "Release"],
                                 io.StringIO(), io.StringIO(), io.StringIO()), EXIT_OK)
            out = io.StringIO()
            self.assertEqual(run(["t3-threads"], io.StringIO(), out, io.StringIO()), EXIT_OK)
        opener.assert_not_called()
        self.assertIn(f"Release · {self.first.url}", out.getvalue())
