# SPDX-License-Identifier: GPL-3.0-or-later

"""Read-only restore-preview CLI coverage; all service/socket activity is mocked."""

import io
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock, call, patch

from termrecall import cli
from termrecall.client import ServiceClient, ServiceUnavailable
from termrecall.model import OutcomeKind
from termrecall.protocol import (
    ERROR_MESSAGES,
    FALLBACK_DIRECTORY_WARNING,
    ErrorCode,
    ErrorResponse,
    ProtocolError,
    RestoreFallbackAction,
    RestoreFallbackConversation,
    RestoreFallbackExecuteRequest,
    RestoreFallbackPreviewRequest,
    RestoreFallbackPreviewResponse,
    RestoreResultResponse,
    OutcomeView,
    SafeExternalText,
    decode_request,
    encode_request,
    encode_response,
)


class RestorePreviewCliTests(unittest.TestCase):
    def setUp(self):
        self.argv = [
            "restore-preview", "--workspace", "workspace", "--item", "item",
            "--terminal", "gnome-terminal", "--action", "resume_bound",
        ]
        self.response = RestoreFallbackPreviewResponse(
            "workspace", "item", "kitty", "gnome-terminal",
            RestoreFallbackAction.RESUME_BOUND, "/project", None,
            RestoreFallbackConversation("omp", "exact-saved-session"),
        )

    def test_alternate_only_executes_the_reviewed_preview_after_confirmation(self):
        argv = ["restore-alternate", *self.argv[1:]]
        expected = RestoreFallbackPreviewRequest(
            "workspace", "item", "gnome-terminal", RestoreFallbackAction.RESUME_BOUND,
        )
        success = RestoreResultResponse("workspace", "attempt", (
            OutcomeView("item", OutcomeKind.SUCCESS, SafeExternalText.sanitize("opened")),
        ), ())
        for answer, expected_status in (("n\n", cli.EXIT_REFUSED), ("yes\n", cli.EXIT_OK)):
            with self.subTest(answer=answer):
                stdin = Mock()
                stdin.isatty.return_value = True
                stdin.readline.return_value = answer
                client = Mock(spec=ServiceClient)
                client.request.side_effect = [self.response, success]
                with patch.object(cli, "_service_client", return_value=client):
                    self.assertEqual(cli.run(argv, stdin, io.StringIO(), io.StringIO()), expected_status)
                requests = [call(expected)]
                if expected_status == cli.EXIT_OK:
                    requests.append(call(RestoreFallbackExecuteRequest(self.response)))
                self.assertEqual(client.request.call_args_list, requests)

    def test_retry_prompts_separately_and_cannot_execute_if_second_approval_is_declined(self):
        argv = ["restore-alternate", *self.argv[1:], "--retry", "previous-attempt"]
        stdin = Mock()
        stdin.isatty.return_value = True
        stdin.readline.side_effect = ["yes\n", "no\n"]
        client = Mock(spec=ServiceClient)
        client.request.return_value = replace(self.response, retry_attempt_id="previous-attempt")
        with patch.object(cli, "_service_client", return_value=client):
            self.assertEqual(cli.run(argv, stdin, io.StringIO(), io.StringIO()), cli.EXIT_REFUSED)
        client.request.assert_called_once_with(RestoreFallbackPreviewRequest(
            "workspace", "item", "gnome-terminal", RestoreFallbackAction.RESUME_BOUND, "previous-attempt",
        ))

    def invoke(self, response=None, error=None, argv=None):
        stdout, stderr = io.StringIO(), io.StringIO()
        client = Mock(spec=ServiceClient)
        client.request.return_value = response if response is not None else self.response
        client.request.side_effect = error
        stdin = Mock()
        stdin.readline.side_effect = AssertionError("preview must not prompt")
        with (
            patch.object(cli, "_service_client", return_value=client) as factory,
            patch.object(cli, "_restore", side_effect=AssertionError("must not restore")),
            patch.object(cli, "_restore_from_timestamp", side_effect=AssertionError("must not use timestamp fallback")),
            patch.object(cli, "_bare_restore", side_effect=AssertionError("must not select or launch")),
        ):
            status = cli.run(self.argv if argv is None else argv, stdin, stdout, stderr)
        return status, stdout.getvalue(), stderr.getvalue(), client, factory

    def test_exact_bound_conversation_and_single_preview_request(self):
        for tool in ("pi", "omp", "codex"):
            with self.subTest(tool=tool):
                response = replace(self.response, conversation=RestoreFallbackConversation(tool, "exact-saved-session"))
                status, stdout, stderr, client, factory = self.invoke(response)
                self.assertEqual(status, cli.EXIT_OK)
                self.assertEqual(stderr, "")
                self.assertIn("Preview only", stdout)
                self.assertIn("no terminal launched and no restore approved", stdout)
                for line in (
                    "workspace: workspace", "item: item", "recorded terminal: kitty",
                    "selected terminal: gnome-terminal", "action: resume_bound",
                    "effective directory: /project",
                    f"conversation: {tool} / exact-saved-session",
                ):
                    self.assertIn(line, stdout)
                self.assertNotIn("directory warning:", stdout)
                factory.assert_called_once_with()
                expected = RestoreFallbackPreviewRequest(
                    "workspace", "item", "gnome-terminal", RestoreFallbackAction.RESUME_BOUND,
                )
                client.request.assert_called_once_with(expected)
                self.assertEqual(decode_request(encode_request(expected)), expected)

    def test_directory_only_and_optional_warning(self):
        for warning in (None, FALLBACK_DIRECTORY_WARNING):
            with self.subTest(warning=warning):
                response = replace(
                    self.response, action=RestoreFallbackAction.DIRECTORY_ONLY,
                    effective_cwd="/alternate directory", directory_warning=warning, conversation=None,
                )
                status, stdout, stderr, client, _ = self.invoke(
                    response, argv=self.argv[:-1] + ["directory_only"],
                )
                self.assertEqual(status, cli.EXIT_WARNING if warning else cli.EXIT_OK)
                self.assertEqual(stderr, "")
                self.assertIn("Preview only", stdout)
                self.assertIn("effective directory: /alternate directory", stdout)
                self.assertIn("conversation: none (directory only)", stdout)
                if warning:
                    self.assertIn(f"directory warning: {warning}", stdout)
                else:
                    self.assertNotIn("directory warning:", stdout)
                client.request.assert_called_once_with(RestoreFallbackPreviewRequest(
                    "workspace", "item", "gnome-terminal", RestoreFallbackAction.DIRECTORY_ONLY,
                ))

    def test_required_explicit_arguments_and_invalid_action_do_not_contact_client(self):
        invalid = [["restore-preview"], self.argv[:-1] + ["execute"]]
        for option in ("--workspace", "--item", "--terminal", "--action"):
            index = self.argv.index(option)
            invalid.append(self.argv[:index] + self.argv[index + 2:])
        for argv in invalid:
            with self.subTest(argv=argv):
                status, stdout, stderr, client, factory = self.invoke(argv=argv)
                self.assertEqual(status, cli.EXIT_REFUSED)
                self.assertEqual(stdout, "")
                self.assertIn("error:", stderr)
                factory.assert_not_called()
                client.request.assert_not_called()

    def test_service_errors_are_reported_without_gnome_only_claim_or_retry(self):
        for code in (
            ErrorCode.FALLBACK_PREVIEW_UNAVAILABLE, ErrorCode.ADAPTER_UNAVAILABLE,
            ErrorCode.WORKSPACE_MISMATCH, ErrorCode.UNKNOWN_ITEM, ErrorCode.PERSISTENCE_FAILED,
        ):
            with self.subTest(code=code):
                status, stdout, stderr, client, _ = self.invoke(
                    ErrorResponse(ProtocolError(code, ERROR_MESSAGES[code])),
                )
                self.assertEqual(status, cli.EXIT_FAILURE)
                self.assertEqual(stdout, "")
                self.assertIn(ERROR_MESSAGES[code], stderr)
                self.assertNotIn("only GNOME Terminal is supported", stderr)
                client.request.assert_called_once()

    def test_unavailable_or_invalid_request_fails_without_fallback(self):
        for error in (ServiceUnavailable("service request timed out"), ValueError("invalid workspace_id")):
            with self.subTest(error=error):
                status, stdout, stderr, client, _ = self.invoke(error=error)
                self.assertEqual(status, cli.EXIT_FAILURE)
                self.assertEqual(stdout, "")
                self.assertIn(str(error), stderr)
                client.request.assert_called_once()

    def test_unexpected_response_fails_without_success_output(self):
        for response in (
            object(), replace(self.response, workspace_id="other-workspace"),
            replace(self.response, item_id="other-item"), replace(self.response, target_adapter="ghostty"),
            replace(self.response, action=RestoreFallbackAction.DIRECTORY_ONLY, conversation=None),
        ):
            with self.subTest(response=response):
                status, stdout, stderr, client, _ = self.invoke(response=response)
                self.assertEqual(status, cli.EXIT_FAILURE)
                self.assertEqual(stdout, "")
                self.assertIn("unexpected preview response", stderr)
                client.request.assert_called_once()

    def test_client_initialization_failure_is_reported_without_request(self):
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch.object(cli, "_service_client", side_effect=ValueError("runtime unavailable")):
            status = cli.run(self.argv, io.StringIO(), stdout, stderr)
        self.assertEqual(status, cli.EXIT_FAILURE)
        self.assertEqual(stdout.getvalue(), "")
        self.assertIn("runtime unavailable", stderr.getvalue())


class RestorePreviewClientTimeoutTests(unittest.TestCase):
    def test_preview_uses_read_only_receive_budget_and_preserves_larger_timeout(self):
        request = RestoreFallbackPreviewRequest(
            "workspace", "item", "gnome-terminal", RestoreFallbackAction.DIRECTORY_ONLY,
        )
        response = RestoreFallbackPreviewResponse(
            "workspace", "item", "kitty", "gnome-terminal", RestoreFallbackAction.DIRECTORY_ONLY,
            "/project", None, None,
        )
        for timeout in (1.0, 20.0):
            with self.subTest(timeout=timeout), patch("termrecall.client.socket.socket") as socket_factory:
                connection = socket_factory.return_value.__enter__.return_value
                connection.recv.side_effect = [encode_response(response), b""]
                result = ServiceClient(Path("/mock/service.sock"), timeout=timeout).request(request)
                self.assertEqual(result, response)
                self.assertEqual(connection.settimeout.call_args_list, [
                    call(timeout), call(max(timeout, 15.0)),
                ])
                connection.connect.assert_called_once_with("/mock/service.sock")
                connection.sendall.assert_called_once_with(encode_request(request))

    def test_preview_socket_timeout_becomes_service_unavailable(self):
        request = RestoreFallbackPreviewRequest(
            "workspace", "item", "gnome-terminal", RestoreFallbackAction.DIRECTORY_ONLY,
        )
        with patch("termrecall.client.socket.socket") as socket_factory:
            connection = socket_factory.return_value.__enter__.return_value
            connection.recv.side_effect = TimeoutError
            with self.assertRaisesRegex(ServiceUnavailable, "service request timed out"):
                ServiceClient(Path("/mock/service.sock")).request(request)
            self.assertEqual(connection.settimeout.call_args_list, [call(1.0), call(15.0)])


if __name__ == "__main__":
    unittest.main()
