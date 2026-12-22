# SPDX-License-Identifier: GPL-3.0-or-later
"""Parse the exact thread identity from T3 Code's Copy thread link."""

from dataclasses import dataclass
import re


_THREAD_LINK_PREFIX = "https://app.t3.codes/threads/"
_IDENTIFIER = re.compile(r"[A-Za-z0-9._~-]{1,256}", re.ASCII)
_MAX_LINK_LENGTH = len(_THREAD_LINK_PREFIX) + 2 * 256 + 1


@dataclass(frozen=True, slots=True)
class T3ThreadReference:
    environment_id: str
    thread_id: str

    def __post_init__(self) -> None:
        for identifier in (self.environment_id, self.thread_id):
            if not _IDENTIFIER.fullmatch(identifier) or identifier in (".", ".."):
                raise ValueError("Invalid T3 thread reference identifier")

    @property
    def url(self) -> str:
        return f"{_THREAD_LINK_PREFIX}{self.environment_id}/{self.thread_id}"


def parse_t3_thread_link(link: str) -> T3ThreadReference:
    """Accept a plain Copy thread URL with bounded, unreserved ASCII IDs."""
    if len(link) > _MAX_LINK_LENGTH or not link.startswith(_THREAD_LINK_PREFIX):
        raise ValueError("Expected a T3 Code Copy thread URL")
    segments = link[len(_THREAD_LINK_PREFIX):].split("/")
    if len(segments) != 2:
        raise ValueError("Expected a T3 Code Copy thread URL")
    return T3ThreadReference(*segments)
