from datetime import datetime, timezone
from termrecall.backends import RestoreCandidate
from termrecall.smart_query import SessionQuery, apply_query, paginate, parse_query

def row(tool, cwd, sid, ts):
    return RestoreCandidate(f'{tool}-{sid}', tool, sid, cwd, 'summary', ts, ts, 'resume', 'timestamp')

ROWS = [row('pi', '/work/api_scraping', 'pi-new', '2026-08-20T12:00:00Z'), row('pi', '/work/api_scraping/flowise', 'pi-flow', '2026-08-19T12:00:00Z'), row('codex', '/work/api_scraping', 'cx-old', '2026-08-10T12:00:00Z')]

def test_parse_query():
    query = parse_query('pi api_scraping after 2026-08-18')
    assert query.tool == 'pi' and query.text == 'api_scraping'
    assert query.after.date().isoformat() == "2026-08-18"
    assert query.after.tzinfo is not None

def test_filter_matches_parent_directory():
    assert [x.session_id for x in apply_query(ROWS, parse_query('pi api_scraping'))] == ['pi-new', 'pi-flow']

def test_sort_and_paginate():
    rows = apply_query(ROWS, SessionQuery(sort='oldest'))
    assert [x.session_id for x in rows] == ['cx-old', 'pi-flow', 'pi-new']
    page, total = paginate(rows, page=2, page_size=2)
    assert total == 3 and [x.session_id for x in page] == ['pi-new']

def test_invalid_date_is_safe():
    assert parse_query('after nope').after is None


# ---------------------------------------------------------------------------
# Task 1: trustworthy last-activity filtering and ordering
# ---------------------------------------------------------------------------

import os
from datetime import timedelta
from zoneinfo import ZoneInfo

from termrecall.smart_query import _local_midnight


def test_local_date_filter_uses_activity_not_raw_text() -> None:
    """Offsets outside UTC must not reorder or mis-window the date filter."""
    rows = [
        row('pi', '/w', 'edt-evening', '2026-08-20T22:00:00-04:00'),   # 02:00Z on the 21st
        row('pi', '/w', 'utc-midday', '2026-08-20T12:00:00Z'),
    ]
    # Ordering follows the instant, not the stored text.
    assert [r.session_id for r in apply_query(rows, SessionQuery(sort='newest'))] == [
        'edt-evening', 'utc-midday'
    ]
    # Both raw strings say "2026-08-20", but only one *happened* on that UTC day.
    assert [r.session_id for r in apply_query(
        rows, parse_query('2026-08-20', now=datetime(2026, 8, 25, tzinfo=timezone.utc))
    )] == ['utc-midday']
    assert [r.session_id for r in apply_query(
        rows, parse_query('2026-08-21', now=datetime(2026, 8, 25, tzinfo=timezone.utc))
    )] == ['edt-evening']


def test_date_filter_uses_local_midnight_across_dst() -> None:
    """Local dates are DST-correct: 2026-11-01 is 25 hours in New York."""
    tz = ZoneInfo("America/New_York")
    start = _local_midnight(datetime(2026, 11, 1, 12, tzinfo=tz), tz)
    assert start.isoformat() == "2026-11-01T00:00:00-04:00"
    query = parse_query('2026-11-01', now=datetime(2026, 11, 5, 9, tzinfo=tz))
    early = row('pi', '/w', 'edt-late-night', '2026-11-01T03:30:00Z')   # 23:30 EDT Oct 31
    inside = row('pi', '/w', 'edt-morning', '2026-11-01T13:00:00Z')     # 09:00 EDT Nov 1
    late = row('pi', '/w', 'est-late', '2026-11-02T04:30:00Z')          # 23:30 EST Nov 1
    outside = row('pi', '/w', 'next-day', '2026-11-02T05:30:00Z')       # 00:30 EST Nov 2
    assert [r.session_id for r in apply_query([inside, early, outside, late], query)] == [
        'est-late', 'edt-morning'
    ]


def test_default_now_resolves_dst_boundary_per_day(monkeypatch) -> None:
    """Without explicit ``now``, 2026-11-01 is still 25 hours in New York."""
    import time

    original_tz = os.environ.get("TZ")
    try:
        monkeypatch.setenv("TZ", "America/New_York")
        time.tzset()
        query = parse_query('2026-11-01')
        start = query.after.astimezone(timezone.utc)
        end = query.before.astimezone(timezone.utc)
        assert (end - start).total_seconds() == 25 * 3600
    finally:
        if original_tz is None:
            monkeypatch.delenv("TZ", raising=False)
        else:
            monkeypatch.setenv("TZ", original_tz)
        time.tzset()


def test_old_rows_stay_searchable_after_many_newer_records() -> None:
    """Thousands of newer records never hide an older conversation."""
    old = row('pi', '/work/api_scraping', 'old-chat', '2026-01-05T10:00:00Z')
    recent = [
        row('pi', '/work/api_scraping', f'new-{index}', '2026-08-20T12:00:00Z')
        for index in range(3000)
    ]
    everything = [old, *recent]
    assert [r.session_id for r in apply_query(everything, parse_query('old-chat'))] == ['old-chat']
    window = parse_query('2026-01-05', now=datetime(2026, 8, 25, tzinfo=timezone.utc))
    assert [r.session_id for r in apply_query(everything, window)] == ['old-chat']
    # Paging is stable: the last page still reaches the older row.
    ordered = apply_query(everything, SessionQuery(sort='oldest'))
    assert ordered[0].session_id == 'old-chat'
    page, total = paginate(ordered, page=1501, page_size=2)
    assert total == 3001
    assert [r.session_id for r in page] == ['new-2999']


def test_unknown_activity_is_excluded_only_when_a_date_bound_is_set() -> None:
    undated = row('pi', '/w', 'undated', '')
    dated = row('pi', '/w', 'dated', '2026-08-20T12:00:00Z')
    text_only = parse_query('pi')
    assert {r.session_id for r in apply_query([undated, dated], text_only)} == {'undated', 'dated'}
    bounded = parse_query('after 2026-08-01')
    assert [r.session_id for r in apply_query([undated, dated], bounded)] == ['dated']
