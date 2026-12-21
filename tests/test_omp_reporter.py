# SPDX-License-Identifier: GPL-3.0-or-later
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
import unittest

from termrecall.omp_capture import extension_path


@unittest.skipUnless(shutil.which("node"), "Node is required to exercise the OMP reporter")
class OmpReporterTests(unittest.TestCase):
    def test_overlapping_switches_send_only_the_latest_queued_binding(self):
        fixture = Path(self.enterContext(TemporaryDirectory(prefix="tr-omp-order-")))
        result = subprocess.run(
            ["node", "--input-type=module", "-", str(extension_path()), str(fixture / "capture.sock")],
            input="""
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { once } from 'node:events';
import { setTimeout as delay } from 'node:timers/promises';

const [source, address] = process.argv.slice(2);
const body = readFileSync(source).toString('base64');
const hook = (await import('data:text/javascript;base64,' + body)).default;
process.env.TERMRECALL_SHELL_ID = 'shell-fixture';
process.env.TERMRECALL_ACTIVE_COMMAND = '7';
process.env.TERMRECALL_SOCKET = address;
const seen = [];
const handlers = new Map();
const ack = '{"ok":true,"response":"event","sequence":7}\\n';
let holdFirst;
const firstReceived = new Promise(resolve => { holdFirst = resolve; });
const server = createServer(socket => {
    socket.setEncoding('utf8');
    let buffered = '';
    socket.on('data', chunk => {
        buffered += chunk;
        if (!buffered.endsWith('\\n')) return;
        const { binding } = JSON.parse(buffered);
        seen.push(binding.session_id);
        if (seen.length === 1) holdFirst(socket);
        else socket.end(ack);
    });
});
server.listen(address);
await once(server, 'listening');
hook({ on: (name, handler) => handlers.set(name, handler) });
const context = id => ({ sessionManager: {
    getSessionId: () => id,
    getSessionFile: () => `/fixture/${id}.jsonl`,
} });
const a = handlers.get('session_start')({}, context('first'));
const first = await firstReceived;
const b = handlers.get('session_switch')({}, context('superseded'));
const c = handlers.get('session_switch')({}, context('latest'));
await delay(25);
assert.deepEqual(seen, ['first']);
first.end(ack);
await Promise.all([a, b, c]);
assert.deepEqual(seen, ['first', 'latest']);
server.close();
""",
            text=True, capture_output=True, timeout=8,
            env={"PATH": os.environ.get("PATH", os.defpath), "HOME": str(fixture)},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
