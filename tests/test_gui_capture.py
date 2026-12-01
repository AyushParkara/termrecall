# SPDX-License-Identifier: GPL-3.0-or-later

from dataclasses import replace

import pytest

from termrecall.client import ServiceUnavailable
from termrecall.classifier import classify_command
from termrecall.gui_capture import CaptureController
from termrecall.model import RestorationLevel
from termrecall.protocol import (
    RecoveryItemView,
    RedactedDisplay,
    RestoreExecuteRequest,
    RestoreListRequest,
    RestoreListResponse,
    RestoreOptionsRequest,
    RestoreOptionsResponse,
    RestoreOptionView,
    RestoreResultResponse,
    RestoreRetryRequest,
    SafeExternalText,
)


class Client:
    def __init__(self, *responses):
        self.responses = iter(responses)
        self.requests = []

    def request(self, request):
        self.requests.append(request)
        return next(self.responses)


def captured(item_id, **attributes):
    item = RecoveryItemView(
        item_id, f"shell-{item_id}", SafeExternalText.catalog("previous_boot"),
        RestorationLevel.PARTIAL, f"/project/{item_id}", None, None, False,
    )
    return replace(item, **attributes)


def running_sleep():
    command = classify_command("sleep 60", 1).record
    return captured("command", replay_eligible=True, replay_display=RedactedDisplay.from_command_record(command))


def test_review_is_read_only_and_submits_only_explicit_captured_choices():
    bound = captured("pi", agent_tool="pi", bound_session_id="pi-session")
    manual = captured("codex", agent_tool="codex")
    ordinary = running_sleep()
    idle = captured("idle")
    listed = RestoreListResponse("workspace", (bound, manual, ordinary, idle), ())
    result = RestoreResultResponse("workspace", "attempt", (), ("command",))
    client = Client(result)
    controller = CaptureController(client)
    option = RestoreOptionView("exact-token", "codex-session", "Previous turn", "2026-12-01")

    plan = controller.prepare(listed, ["idle", "codex", "pi", "command"], {"pi": True, "codex": option})

    assert client.requests == []
    assert plan.rows == (
        ("Open directory only", "/project/idle"),
        ("Resume codex codex-session", "/project/codex"),
        ("Resume pi pi-session", "/project/pi"),
        ("Open directory only", "/project/command"),
    )
    assert controller.submit(plan) == result
    assert client.requests == [RestoreExecuteRequest(
        "workspace", ("idle", "codex", "pi", "command"), ("codex", "pi"), (("codex", "exact-token"),),
    )]


def test_catalog_reads_every_page_and_checks_its_item_metadata():
    item = captured("pi", agent_tool="pi")
    earlier = RestoreOptionView("first-token", "first-id", "", "")
    later = RestoreOptionView("second-token", "second-id", "", "")
    client = Client(
        RestoreOptionsResponse("pi", item.directory, (earlier,), 1),
        RestoreOptionsResponse("pi", item.directory, (later,)),
        RestoreOptionsResponse("codex", item.directory, (later,)),
    )
    controller = CaptureController(client)
    assert controller.options("workspace", item) == (earlier, later)
    assert client.requests[:2] == [RestoreOptionsRequest("workspace", "pi", 0), RestoreOptionsRequest("workspace", "pi", 1)]
    with pytest.raises(ServiceUnavailable, match="conversation list"):
        controller.options("workspace", item)


def test_retry_requires_all_failed_rows_and_separate_uncertain_acknowledgement():
    ordinary = running_sleep()
    manual = captured("uncertain", agent_tool="pi", launch_uncertain=True, retry_resume_key="original")
    option = RestoreOptionView("original", "original-id", "", "")
    listed = RestoreListResponse("workspace", (ordinary, manual), ())
    result = RestoreResultResponse("workspace", "second-attempt", (), ())
    client = Client(RestoreListResponse("workspace", (ordinary, manual, captured("success")), ()), listed, result)
    controller = CaptureController(client)
    assert controller.retry_workspace("first-attempt") == listed
    with pytest.raises(ValueError, match="retry includes every"):
        controller.prepare(listed, ["command"], attempt_id="first-attempt")
    with pytest.raises(ValueError, match="already be open"):
        controller.prepare(listed, ["command", "uncertain"], attempt_id="first-attempt")
    with pytest.raises(ValueError, match="Retry the original"):
        controller.prepare(listed, ["uncertain"], uncertain=True)

    plan = controller.prepare(
        listed, ["command", "uncertain"], {"command": True, "uncertain": option},
        attempt_id="first-attempt", uncertain=True,
    )
    assert plan.rows == (("Restart command sleep 60", "/project/command"), ("Resume pi original-id", "/project/uncertain"))
    assert controller.submit(plan) == result
    assert client.requests == [
        RestoreListRequest(), RestoreListRequest("workspace", "first-attempt"),
        RestoreRetryRequest("workspace", "first-attempt", ("command", "uncertain"), (("uncertain", "original"),), True),
    ]
