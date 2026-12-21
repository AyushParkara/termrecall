# SPDX-License-Identifier: GPL-3.0-or-later
import json
import unittest

from termrecall.darwin_process_inventory import (
    _DarwinInventoryDecodeError,
    _DarwinProcessRow,
    _decode_boot_id,
    _decode_scan,
)

_GOLDEN = (
    b'{"version":1,"rows":[{"pid":4201,"parent":4200,"pgid":4201,"sid":4200,'
    b'"tty":[16,7],"foreground_pgid":4201,"start_us":1700000000123456,"name_hex":"656469741bff"},'
    b'{"pid":4300,"parent":1,"pgid":4300,"sid":4300,"tty":null,"foreground_pgid":null,'
    b'"start_us":1700000000654321,"name_hex":""}]}\n'
)
_GOLDEN_ROWS = json.loads(_GOLDEN)['rows']
_BOOT_ID = 'b0983fd7-14ca-4b22-a0e3-1b678b8a3816'
_BOOT = b'{"version":1,"boot_id":"' + _BOOT_ID.encode('ascii') + b'"}\n'


def _line(obj):
    return (json.dumps(obj, separators=(',', ':')) + '\n').encode('utf-8')


def _row(**overrides):
    return dict(_GOLDEN_ROWS[0], **overrides)


def _scan(*rows):
    return _line({'version': 1, 'rows': rows})


class DarwinProcessInventoryTests(unittest.TestCase):
    def test_golden_rows_preserve_attachment_and_integer_starts(self):
        rows = _decode_scan(_GOLDEN)
        self.assertEqual(rows, (
            _DarwinProcessRow(4201, 4200, 4201, 4200, (16, 7), 4201, 1700000000123456, 'edit?�'),
            _DarwinProcessRow(4300, 1, 4300, 4300, None, None, 1700000000654321, '?'),
        ))
        for row in rows:
            self.assertIs(type(row.start_us), int)

    def test_empty_or_omitted_rows_are_valid(self):
        self.assertEqual(_decode_scan(_scan()), ())
        full = _decode_scan(_GOLDEN)
        for i, row in enumerate(_GOLDEN_ROWS):
            with self.subTest(pid=row['pid']):
                self.assertEqual(_decode_scan(_scan(row)), (full[i],))

    def test_foreground_is_a_report_and_may_be_unknown(self):
        for foreground in (None, 99_999):
            with self.subTest(foreground=foreground):
                row, = _decode_scan(_scan(_row(foreground_pgid=foreground)))
                self.assertEqual(row.tty, (16, 7))
                self.assertEqual(row.foreground_pgid, foreground)

    def test_inclusive_numeric_bounds(self):
        low = _row(pid=1, parent=0, pgid=1, sid=1, tty=[0, 0], foreground_pgid=1, start_us=1)
        high = _row(pid=99_999, parent=99_999, pgid=99_999, sid=99_999, tty=[254, 16_777_215],
                    foreground_pgid=99_999, start_us=2**63 - 1)
        first, last = _decode_scan(_scan(low, high))
        self.assertEqual((first.parent, first.tty, first.start_us), (0, (0, 0), 1))
        self.assertEqual((last.pid, last.tty, last.start_us), (99_999, (254, 16_777_215), 2**63 - 1))
        row, = _decode_scan(_scan(_row(tty=[255, 16_777_214])))
        self.assertEqual(row.tty, (255, 16_777_214))

    def test_names_are_display_only(self):
        for raw, label in ((b' ' * 3, '?'), (b'x' * 31, 'x' * 31),
                           (' é\t\u202e '.encode('utf-8'), 'é??')):
            with self.subTest(raw=raw):
                row, = _decode_scan(_scan(_row(name_hex=raw.hex())))
                self.assertEqual(row.name, label)

    def test_rejects_invalid_scan_and_row_shapes(self):
        for rows in (None, {}, 'rows'):
            with self.subTest(rows=rows), self.assertRaises(_DarwinInventoryDecodeError):
                _decode_scan(_line({'version': 1, 'rows': rows}))
        for field in _row():
            with self.subTest(missing=field), self.assertRaises(_DarwinInventoryDecodeError):
                _decode_scan(_scan({key: value for key, value in _row().items() if key != field}))
        for row in (None, [], _row(extra=None)):
            with self.subTest(row=row), self.assertRaises(_DarwinInventoryDecodeError):
                _decode_scan(_scan(row))

    def test_rejects_duplicate_and_reversed_pids(self):
        for last_pid in (4201, 4200):
            with self.subTest(last_pid=last_pid), self.assertRaises(_DarwinInventoryDecodeError):
                _decode_scan(_scan(_row(), _row(pid=last_pid)))

    def test_rejects_invalid_numeric_types_and_ranges(self):
        fields = ('pid', 'parent', 'pgid', 'sid', 'foreground_pgid', 'start_us')
        for field in fields:
            for value in (True, False, 1.0, '1', -1, 100_000 if field != 'start_us' else 2**63):
                with self.subTest(field=field, value=value), self.assertRaises(_DarwinInventoryDecodeError):
                    _decode_scan(_scan(_row(**{field: value})))
            if field != 'parent':
                with self.subTest(field=field, value=0), self.assertRaises(_DarwinInventoryDecodeError):
                    _decode_scan(_scan(_row(**{field: 0})))
            if field != 'foreground_pgid':
                with self.subTest(field=field, value=None), self.assertRaises(_DarwinInventoryDecodeError):
                    _decode_scan(_scan(_row(**{field: None})))
        for integer in (b'9' * 5000, b'NaN', b'Infinity'):
            with self.subTest(token=integer[:16]), self.assertRaises(_DarwinInventoryDecodeError):
                _decode_scan(_GOLDEN.replace(b'1700000000123456', integer))

    def test_rejects_invalid_device_and_foreground_combinations(self):
        for tty in (None, [], [16], [16, 7, 0], 7, {'major': 16, 'minor': 7}, [True, 7],
                    [16, False], [16.0, 7], [16, '7'], [-1, 0], [0, -1], [256, 0],
                    [0, 16_777_216], [255, 16_777_215]):
            with self.subTest(tty=tty), self.assertRaises(_DarwinInventoryDecodeError):
                _decode_scan(_scan(_row(tty=tty)))

    def test_rejects_invalid_hex_names(self):
        for name in (None, 12, 'a', 'aB', 'ag', 'ef ff', 'ab\n', '00', '610062', '61' * 32):
            with self.subTest(name=name), self.assertRaises(_DarwinInventoryDecodeError):
                _decode_scan(_scan(_row(name_hex=name)))

    def test_scan_rejects_partial_and_oversized_batches(self):
        prefix, marker, _ = _GOLDEN.partition(b'"pid":4300')
        partial = prefix + marker
        for stdout in (partial, partial + b'}\n', _GOLDEN.replace(marker, b'"pid":false')):
            with self.subTest(stdout=stdout), self.assertRaises(_DarwinInventoryDecodeError):
                _decode_scan(stdout)
        # Make the extra row valid and keep the batch under the byte cap.
        rows = [_row(pid=pid) for pid in range(1, 65_537)]
        parsed = _decode_scan(_scan(*rows))
        self.assertEqual((len(parsed), parsed[0].pid, parsed[-1].pid), (65_536, 1, 65_536))
        with self.assertRaisesRegex(_DarwinInventoryDecodeError, 'row limit'):
            _decode_scan(_scan(*rows, _row(pid=65_537)))

    def test_boot_id_is_exact_and_has_no_fallback(self):
        self.assertEqual(_decode_boot_id(_BOOT), _BOOT_ID)
        for value in ('', _BOOT_ID.upper(), '{' + _BOOT_ID + '}', _BOOT_ID.replace('-', ''),
                      _BOOT_ID + ' ', 'g' + _BOOT_ID[1:], None, 123):
            with self.subTest(value=value), self.assertRaises(_DarwinInventoryDecodeError):
                _decode_boot_id(_line({'version': 1, 'boot_id': value}))

    def test_envelopes_enforce_mode_version_and_keys(self):
        for decode, valid, other in ((_decode_scan, _GOLDEN, _BOOT), (_decode_boot_id, _BOOT, _GOLDEN)):
            wrong_versions = (valid.replace(b'"version":1', b'"version":' + token)
                              for token in (b'2', b'true', b'1.0', b'"1"', b'null'))
            for stdout in (other, *wrong_versions, b'{"version":1}\n',
                           valid.replace(b'"version":1,', b''),
                           b'{"extra":null,' + valid[1:], b'[]\n'):
                with self.subTest(decode=decode.__name__, stdout=stdout):
                    with self.assertRaises(_DarwinInventoryDecodeError):
                        decode(stdout)

    def test_rejects_duplicate_keys_at_any_level(self):
        for decode, stdout in (
            (_decode_scan, b'{"version":1,"rows":[],"rows":[]}\n'),
            (_decode_scan, _GOLDEN.replace(b'"pid":4300', br'"pid":4300,"\u0070id":4300')),
            (_decode_scan, b'{"version":1,"rows":[{"nested":{"a":1,"a":1}}]}\n'),
            (_decode_boot_id, b'{"version":1,' + _BOOT[1:]),
        ):
            with self.subTest(stdout=stdout), self.assertRaisesRegex(_DarwinInventoryDecodeError, 'duplicate'):
                decode(stdout)

    def test_one_utf8_lf_terminated_line_without_trailing_data(self):
        for decode, valid in ((_decode_scan, _GOLDEN), (_decode_boot_id, _BOOT)):
            for stdout in (b'', valid[:-1], valid[:-1] + b'\r\n', valid + b'\n', valid + b'{}\n',
                           valid[:-1] + b'{}\n', valid[:-1] + b' \n', b'{\n' + valid[1:],
                           b'\xef\xbb\xbf' + valid, b'{"\xff":null,' + valid[1:], valid.decode('ascii')):
                with self.subTest(decode=decode.__name__, stdout=stdout):
                    with self.assertRaises(_DarwinInventoryDecodeError):
                        decode(stdout)

    def test_byte_caps_are_inclusive_and_mode_specific(self):
        for decode, valid, cap, expected in (
            (_decode_scan, _scan(), 16 * 1024 * 1024, ()),
            (_decode_boot_id, _BOOT, 128, _BOOT_ID),
        ):
            at_limit = b'{' + b' ' * (cap - len(valid)) + valid[1:]
            with self.subTest(decode=decode.__name__):
                self.assertEqual(decode(at_limit), expected)
                with self.assertRaisesRegex(_DarwinInventoryDecodeError, 'byte limit'):
                    decode(b' ' + at_limit)


if __name__ == '__main__':
    unittest.main()
