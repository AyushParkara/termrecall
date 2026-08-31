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
