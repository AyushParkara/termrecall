# SPDX-License-Identifier: GPL-3.0-or-later

import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

from termrecall.desktop_shortcut import install_default_shortcut


class DesktopShortcutTests(unittest.TestCase):
    def test_headless_install_skips_shortcut(self):
        home = Path('/home/example')
        with patch.dict(os.environ, {}, clear=True):
            self.assertFalse(install_default_shortcut(home, home / '.config', Path('/bin/termrecall')))

    def test_cinnamon_registration_and_conflicts(self):
        result = subprocess.run(
            [sys.executable, '-c', r'''
from pathlib import Path
import shlex
from termrecall.desktop_shortcut import _BASE, _CUSTOM, _KEY, _NAME, _PARENT, _register
from termrecall.gui import _load_toolkit

try:
    gtk, _ = _load_toolkit()
    from gi.repository import Gio
except (ImportError, ValueError):
    raise SystemExit(77)
source = Gio.SettingsSchemaSource.get_default()
if source is None or not all(source.lookup(schema, True) for schema in (_PARENT, _CUSTOM, _PARENT + '.wm')):
    raise SystemExit(77)
parent = Gio.Settings.new(_PARENT)
wm = Gio.Settings.new(_PARENT + '.wm')
executable = Path('/home/example user/.local/bin/termrecall')

# Check both built-in and custom conflicts, regardless of modifier order.
wm.set_strv('panel-run-dialog', ['<Shift><Super>t'])
assert not _register(Gio, gtk.accelerator_parse, executable)
wm.reset('panel-run-dialog')
existing = Gio.Settings.new_with_path(_CUSTOM, _BASE + 'custom0/')
existing.set_string('name', 'Existing shortcut')
existing.set_strv('binding', ['<Shift><Super>t'])
parent.set_strv('custom-list', ['custom0'])
assert not _register(Gio, gtk.accelerator_parse, executable)
assert parent.get_strv('custom-list') == ['custom0']
existing.set_strv('binding', ['<Super>y'])

assert _register(Gio, gtk.accelerator_parse, executable)
assert parent.get_strv('custom-list') == ['custom0', 'custom1']
assert existing.get_strv('binding') == ['<Super>y']
created = Gio.Settings.new_with_path(_CUSTOM, _BASE + 'custom1/')
assert created.get_string('name') == _NAME
assert shlex.split(created.get_string('command')) == [str(executable), 'gui', '--live']
assert created.get_strv('binding') == [_KEY]
created.set_strv('binding', ['<Super>u'])
assert not _register(Gio, gtk.accelerator_parse, executable)
assert parent.get_strv('custom-list') == ['custom0', 'custom1']
assert created.get_strv('binding') == ['<Super>u']
'''],
            env={**os.environ, 'GSETTINGS_BACKEND': 'memory'},
            text=True, capture_output=True, timeout=10,
        )
        if result.returncode == 77:
            self.skipTest('GTK bindings or Cinnamon schemas unavailable')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
