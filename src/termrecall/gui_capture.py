# SPDX-License-Identifier: GPL-3.0-or-later
"""Review and submit captured-workspace restores from the desktop picker."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from termrecall.client import ServiceClient, ServiceUnavailable
from termrecall.model import RestorationLevel
from termrecall.protocol import (
    ErrorResponse,
    RecoveryItemView,
    RestoreExecuteRequest,
    RestoreFallbackAction,
    RestoreFallbackExecuteRequest,
    RestoreFallbackPreviewRequest,
    RestoreFallbackPreviewResponse,
    RestoreListRequest,
    RestoreListResponse,
    RestoreOptionsRequest,
    RestoreOptionsResponse,
    RestoreOptionView,
    RestoreResultResponse,
    RestoreRetryRequest,
)


@dataclass(frozen=True, slots=True)
class CapturePlan:
    rows: tuple[tuple[str, str], ...]
    request: RestoreExecuteRequest | RestoreRetryRequest


class CaptureController:
    def __init__(self, client: ServiceClient | None = None) -> None:
        self._client = client

    def _service(self) -> ServiceClient:
        if self._client is not None:
            return self._client
        from termrecall.cli import _service_client

        return _service_client()

    def _list(self, request: RestoreListRequest | None = None) -> RestoreListResponse:
        from termrecall.cli import _fetch_workspace

        result = _fetch_workspace(self._service(), request)
        if isinstance(result, ErrorResponse):
            raise ServiceUnavailable(result.error.message)
        if not isinstance(result, RestoreListResponse):
            raise ServiceUnavailable("The service returned an invalid workspace.")
        return result

    def workspace(self) -> RestoreListResponse:
        return self._list()

    def retry_workspace(self, attempt_id: str) -> RestoreListResponse:
        listed = self.workspace()
        if listed.workspace_id is None:
            raise ValueError("There is no captured workspace to retry.")
        return self._list(RestoreListRequest(listed.workspace_id, attempt_id))

    def preview_alternate(
        self, workspace_id: str, item_id: str, target_adapter: str, action: RestoreFallbackAction,
        retry_attempt_id: str | None = None,
    ) -> RestoreFallbackPreviewResponse:
        request = RestoreFallbackPreviewRequest(workspace_id, item_id, target_adapter, action, retry_attempt_id)
        result = self._service().request(request)
        if isinstance(result, ErrorResponse):
            raise ServiceUnavailable(result.error.message)
        if not isinstance(result, RestoreFallbackPreviewResponse) or (
            result.workspace_id, result.item_id, result.target_adapter, result.action, result.retry_attempt_id
        ) != (workspace_id, item_id, target_adapter, action, retry_attempt_id):
            raise ServiceUnavailable("The service returned an unexpected alternate-terminal preview.")
        return result

    def execute_alternate(
        self, preview: RestoreFallbackPreviewResponse, *, confirm_uncertain: bool = False,
    ) -> RestoreResultResponse:
        try:
            result = self._service().request(RestoreFallbackExecuteRequest(preview, confirm_uncertain))
        except ServiceUnavailable as exc:
            raise ServiceUnavailable(
                f"{exc} Check your open terminals before attempting another launch."
            ) from exc
        if isinstance(result, ErrorResponse):
            raise ServiceUnavailable(result.error.message)
        if (
            not isinstance(result, RestoreResultResponse) or result.workspace_id != preview.workspace_id
            or len(result.outcomes) != 1 or result.outcomes[0].item_id != preview.item_id
        ):
            raise ServiceUnavailable(
                "The service returned an invalid alternate launch result. Check your open terminals."
            )
        return result

    def options(
        self, workspace_id: str, item_id: str | RecoveryItemView, attempt_id: str | None = None,
    ) -> tuple[RestoreOptionView, ...]:
        item = item_id if isinstance(item_id, RecoveryItemView) else None
        if item is not None:
            item_id = item.item_id
        assert isinstance(item_id, str)
        client = self._service()
        offset = 0
        options: list[RestoreOptionView] = []
        tokens: set[str] = set()
        while True:
            page = client.request(RestoreOptionsRequest(workspace_id, item_id, offset, attempt_id))
            if isinstance(page, ErrorResponse):
                raise ServiceUnavailable(page.error.message)
            if not isinstance(page, RestoreOptionsResponse) or (
                item is not None and (page.tool, page.directory) != (item.agent_tool, item.directory)
            ):
                raise ServiceUnavailable("The service returned an invalid conversation list.")
            page_tokens = {option.token for option in page.options}
            if len(page_tokens) != len(page.options) or tokens & page_tokens:
                raise ServiceUnavailable("The conversation list changed while it was loading.")
            tokens.update(page_tokens)
            options.extend(page.options)
            if page.next_offset is None:
                return tuple(options)
            if attempt_id is not None or not page.options or page.next_offset != offset + len(page.options):
                raise ServiceUnavailable("The service returned an invalid conversation list page.")
            offset = page.next_offset

    @staticmethod
    def prepare(
        listed: RestoreListResponse,
        selected_ids: Sequence[str],
        choices: Mapping[str, bool | RestoreOptionView] | None = None,
        *,
        attempt_id: str | None = None,
        uncertain: bool = False,
    ) -> CapturePlan:
        selected = tuple(selected_ids)
        items = {item.item_id: item for item in listed.items}
        choices = choices or {}
        if listed.workspace_id is None or not selected:
            raise ValueError("Select at least one captured item.")
        if len(selected) != len(set(selected)) or not set(choices) <= set(selected) <= items.keys():
            raise ValueError("The selection changed. Refresh the workspace and select the items again.")
        if attempt_id is not None and set(selected) != items.keys():
            raise ValueError("A retry includes every unresolved item from the original attempt.")
        if any(items[item_id].launch_uncertain for item_id in selected):
            if attempt_id is None:
                raise ValueError("Retry the original attempt to reopen items with an unconfirmed launch.")
            if not uncertain:
                raise ValueError("Some tabs may already be open. Confirm the retry separately.")

        rows: list[tuple[str, str]] = []
        approvals: list[str] = []
        resume_choices: list[tuple[str, str]] = []
        for item_id in selected:
            item = items[item_id]
            choice = choices.get(item_id, False)
            action = "Open directory only"
            if item.level is RestorationLevel.UNAVAILABLE:
                action = "Unavailable terminal adapter"
            elif item.directory_warning:
                action += " (fallback directory)"
            elif isinstance(choice, RestoreOptionView) and item.agent_tool:
                if item.retry_resume_key and choice.token != item.retry_resume_key:
                    raise ValueError("The selected conversation differs from the original attempt.")
                action = f"Resume {item.agent_tool} {choice.session_id}"
                approvals.append(item_id)
                resume_choices.append((item_id, choice.token))
            elif choice is True and item.agent_tool and item.bound_session_id and not item.retry_resume_key:
                action = f"Resume {item.agent_tool} {item.bound_session_id}"
                approvals.append(item_id)
            elif choice is True and item.replay_eligible and not item.agent_tool and item.replay_display is not None:
                action = f"Restart command {item.replay_display.value}"
                approvals.append(item_id)
            elif choice is not False:
                raise ValueError("The selected action is unavailable. Review the item again.")
            details = [item.directory]
            if item.title:
                details.append(f"Tab title: {item.title}")
            if item.profile:
                details.append(f"Terminal profile: {item.profile}")
            rows.append((action, "\n".join(details)))

        request: RestoreExecuteRequest | RestoreRetryRequest
        if attempt_id is None:
            request = RestoreExecuteRequest(listed.workspace_id, selected, tuple(approvals), tuple(resume_choices))
        else:
            request = RestoreRetryRequest(
                listed.workspace_id, attempt_id, tuple(approvals), tuple(resume_choices), uncertain,
            )
        return CapturePlan(tuple(rows), request)

    def submit(self, plan: CapturePlan) -> RestoreResultResponse:
        result = self._service().request(plan.request)
        if isinstance(result, ErrorResponse):
            raise ServiceUnavailable(result.error.message)
        if not isinstance(result, RestoreResultResponse) or result.workspace_id != plan.request.workspace_id:
            raise ServiceUnavailable("The service returned an invalid restore result.")
        return result
