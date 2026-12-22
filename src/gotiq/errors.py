"""Errors the user and agents can act on."""

from __future__ import annotations


class HarnessError(Exception):
    """A user-facing harness error. The message says what to fix."""


class ProviderError(HarnessError):
    """A model provider call failed."""

    def __init__(self, message: str, *, status: int | None = None, retryable: bool = False) -> None:
        super().__init__(message)
        self.status = status
        self.retryable = retryable
