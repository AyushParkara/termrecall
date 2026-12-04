# SPDX-License-Identifier: GPL-3.0-or-later
import unittest
from datetime import datetime, timedelta, timezone

from termrecall.smart_query import parse_query

NOW = datetime(2026, 12, 2, 15, 0, tzinfo=timezone.utc)


def midnight(day: int, month: int = 12) -> datetime:
    return datetime(2026, month, day, tzinfo=timezone.utc)


class ParseQueryTests(unittest.TestCase):
    def test_date_words_without_a_date_stay_as_text(self):
        self.assertEqual(parse_query("migrate to postgres", now=NOW).text, "migrate to postgres")
        self.assertEqual(parse_query("data from api", now=NOW).text, "data from api")
        query = parse_query("fix it before lunch", now=NOW)
        self.assertEqual(query.text, "fix it before lunch")
        self.assertIsNone(query.before)

    def test_non_date_word_does_not_reset_earlier_bound(self):
        query = parse_query("yesterday after lunch", now=NOW)
        self.assertEqual(query.after, midnight(1))
        self.assertEqual(query.before, midnight(2))
        self.assertEqual(query.text, "after lunch")

    def test_date_operators_still_work(self):
        query = parse_query("since 2026-11-01 until 2026-11-30 deploy", now=NOW)
        self.assertEqual(query.after, midnight(1, 11))
        self.assertEqual(query.before, midnight(1, 12))
        self.assertEqual(query.text, "deploy")

    def test_bare_date_and_relative_words(self):
        self.assertEqual(parse_query("2026-11-05", now=NOW).after, midnight(5, 11))
        today = parse_query("today", now=NOW)
        self.assertEqual((today.after, today.before), (midnight(2), midnight(2) + timedelta(days=1)))

    def test_explicit_operators(self):
        query = parse_query("tool:codex sort:oldest after:2026-11-01 before:2026-11-02 refactor", now=NOW)
        self.assertEqual(query.tool, "codex")
        self.assertEqual(query.sort, "oldest")
        self.assertEqual(query.after, midnight(1, 11))
        self.assertEqual(query.before, midnight(3, 11))
        self.assertEqual(query.text, "refactor")

    def test_bare_tool_and_sort_words_still_filter(self):
        query = parse_query("codex oldest login", now=NOW)
        self.assertEqual((query.tool, query.sort, query.text), ("codex", "oldest", "login"))
        self.assertEqual(parse_query("sort tool", now=NOW).sort, "tool")

    def test_quoted_words_are_literal(self):
        query = parse_query('fix the "pi" calculation "newest"', now=NOW)
        self.assertIsNone(query.tool)
        self.assertEqual(query.sort, "newest")
        self.assertEqual(query.text, "fix the pi calculation newest")


if __name__ == "__main__":
    unittest.main()
