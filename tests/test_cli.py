# SPDX-License-Identifier: GPL-3.0-or-later
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from termrecall import __version__

SRC = Path(__file__).resolve().parents[1] / "src"
SESSION = "11111111-2222-4333-8444-555555555555"


def termrecall(*args: str, home: Path, stdout=subprocess.PIPE, **kwargs) -> subprocess.CompletedProcess:
    env = dict(os.environ, HOME=str(home), PYTHONPATH=str(SRC))
    env.pop("XDG_RUNTIME_DIR", None)
    return subprocess.run([sys.executable, "-m", "termrecall", *args], env=env, stdout=stdout,
                          stderr=subprocess.PIPE, text=True, timeout=60, **kwargs)


class CliTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.home = Path(self._tmp.name)
        project = self.home / ".claude/projects/-tmp-demo"
        project.mkdir(parents=True)
        (project / f"{SESSION}.jsonl").write_text(
            json.dumps({"type": "user", "cwd": "/tmp/demo", "sessionId": SESSION, "timestamp": "2026-12-01T10:00:00Z",
                        "message": {"role": "user", "content": "add a dark mode toggle"}}) + "\n"
        )

    def test_version(self):
        result = termrecall("--version", home=self.home)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip(), f"termrecall {__version__}")

    def test_limit_must_be_positive(self):
        for value in ("0", "-1"):
            result = termrecall("sessions", "--limit", value, home=self.home)
            self.assertEqual(result.returncode, 2, value)
            self.assertIn("must be 1 or more", result.stderr)

    def test_sessions_json(self):
        result = termrecall("sessions", "--json", home=self.home)
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = json.loads(result.stdout)
        self.assertEqual([(row["tool"], row["session_id"], row["cwd"]) for row in rows], [("claude", SESSION, "/tmp/demo")])

    def test_closed_pipe_exits_quietly(self):
        env = dict(os.environ, HOME=str(self.home), PYTHONPATH=str(SRC))
        process = subprocess.Popen([sys.executable, "-m", "termrecall", "sessions"], env=env,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        process.stdout.close()  # the reader goes away before anything is written
        _, stderr = process.communicate(timeout=60)
        self.assertNotIn(b"Traceback", stderr)
        self.assertEqual(process.returncode, 141)

    def test_doctor_reports_missing_runtime_dir_and_continues(self):
        result = termrecall("doctor", home=self.home)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("[ERROR] runtime directory: XDG_RUNTIME_DIR is required", result.stdout)
        self.assertIn("boot ID", result.stdout)
        self.assertIn("install manifest", result.stdout)

    def test_service_errors_point_to_commands_that_work_without_it(self):
        runtime = self.home / "run"
        runtime.mkdir(mode=0o700)
        env = dict(os.environ, HOME=str(self.home), PYTHONPATH=str(SRC), XDG_RUNTIME_DIR=str(runtime))
        result = subprocess.run([sys.executable, "-m", "termrecall", "status"], env=env,
                                capture_output=True, text=True, timeout=60)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("service is not available", result.stderr)
        self.assertIn("termrecall sessions", result.stderr)


if __name__ == "__main__":
    unittest.main()
