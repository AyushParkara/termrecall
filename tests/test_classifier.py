# SPDX-License-Identifier: GPL-3.0-or-later
import unittest

from termrecall.classifier import classify_command
from termrecall.model import CommandDisposition

REDACTED = CommandDisposition.REDACTED


class SecretRedactionTests(unittest.TestCase):
    def assertRedacted(self, command):
        record = classify_command(command, 1).record
        self.assertEqual(record.disposition, REDACTED, command)
        self.assertNotIn(command, record.display)

    def assertNotRedacted(self, command):
        self.assertNotEqual(classify_command(command, 1).record.disposition, REDACTED, command)

    def test_client_password_options(self):
        for command in (
            "mysql -u root -pS3cretPass db",
            "mariadb -pS3cretPass",
            "mysqldump -u app -pS3cret appdb",
            "sshpass -p hunter2 ssh host",
            "sshpass -phunter2 ssh host",
            "docker login -p hunter2 registry.example.com",
            "podman login -u me -p hunter2 quay.io",
            "podman login --password hunter2 quay.io",
        ):
            self.assertRedacted(command)

    def test_secret_named_variables(self):
        self.assertRedacted("STRIPE_SECRET=sk_live_123 node app.js")
        self.assertRedacted("CLIENT_SECRET=abc make deploy")
        self.assertRedacted("export OPENAI_API_KEY=sk-test")

    def test_ordinary_commands_are_kept(self):
        self.assertNotRedacted("mysql -u root -p db")
        self.assertNotRedacted("docker run -p 8080:80 nginx")
        self.assertNotRedacted("ls -la")
        self.assertEqual(classify_command("ls -la", 1).record.display, "ls -la")


if __name__ == "__main__":
    unittest.main()
