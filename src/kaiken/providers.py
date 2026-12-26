# Tool-call argument repair adapted from Strix (Apache-2.0) and changed.
# See THIRD_PARTY_NOTICES.md.
"""Small model provider adapters for Kaiken's own loop.

No third-party SDKs. Anthropic Messages and OpenAI Chat Completions use their
standard HTTPS JSON APIs over urllib. Each provider keeps its own native message
history, including tool calls and tool results.

Two details matter for reliability:

- A tool call whose arguments are not a JSON object is marked, never silently
  treated as {}. The loop reports the parse error to the model, and the OpenAI
  history is repaired so strict compatible servers accept the next request.
- Transient failures (HTTP 408, 409, 425, 429, 500, 502, 503, 504, 529 and
  connection errors) are retried a few times with backoff. Auth and bad-request
  errors are not retried.
"""

from __future__ import annotations

import copy
import http.client
import json
import os
import time
import urllib.error
import urllib.request
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from kaiken import __version__
from kaiken.context import (
    CompactionResult,
    approx_chars,
    compact_anthropic_messages,
    compact_openai_messages,
    load_compaction_settings,
    merge_summary,
)
from kaiken.errors import ProviderError

RETRY_ATTEMPTS = 3
RETRY_BASE_DELAY_SECONDS = 1.0
RETRY_AFTER_CAP_SECONDS = 5.0
RETRYABLE_STATUS = {408, 409, 425, 429, 500, 502, 503, 504, 529}
# Some provider gateways reject urllib's default User-Agent, so send our own.
USER_AGENT = f"kaiken/{__version__}"
MALFORMED_ARGUMENTS_KEY = "malformed_arguments"


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any]
    parse_error: str = ""
    raw_arguments: str = ""


@dataclass
class ToolResult:
    call: ToolCall
    output: str
    is_error: bool = False


@dataclass
class ModelTurn:
    text: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)
    stop_reason: str = ""
    usage: dict[str, Any] = field(default_factory=dict)

    @property
    def wants_tools(self) -> bool:
        return bool(self.tool_calls)


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _reject_constant(name: str) -> Any:
    raise ValueError(f"non-standard JSON constant {name}")


def _loads_strict(text: str) -> Any:
    try:
        return json.loads(text, parse_constant=_reject_constant)
    except RecursionError as exc:
        raise ValueError("arguments are nested too deeply to parse") from exc


def parse_tool_arguments(raw: Any) -> tuple[dict[str, Any], str, str]:
    """Return (arguments, parse_error, raw_string) for one tool call."""
    if isinstance(raw, dict):
        return raw, "", ""
    if raw is None:
        return {}, "", ""
    if not isinstance(raw, str):
        return {}, f"expected a JSON object, got {type(raw).__name__}", str(raw)
    if not raw.strip():
        return {}, "", ""
    try:
        parsed = _loads_strict(raw)
    except ValueError as exc:
        return {}, f"arguments were not valid JSON ({exc})", raw
    if not isinstance(parsed, dict):
        return {}, f"expected a JSON object, got {type(parsed).__name__}", raw
    return parsed, "", ""


def describe_malformed_arguments(tool_name: str, parse_error: str) -> str:
    return (
        f"{tool_name}: the tool call was not executed because its arguments were truncated or not "
        f"valid JSON ({parse_error}). The model response was likely cut off mid-call. Re-issue the "
        "call with complete, valid JSON arguments."
    )


def clean_tool_arguments(arguments: dict[str, Any]) -> dict[str, Any]:
    """Drop keys that are empty or whitespace only; keep every real key."""
    if not isinstance(arguments, dict):
        return arguments
    return {
        key: value
        for key, value in arguments.items()
        if not (isinstance(key, str) and not key.strip())
    }


def _safe_message(data: dict[str, Any]) -> str | None:
    error = data.get("error")
    if isinstance(error, dict):
        message = error.get("message") or error.get("type") or str(error)
        return str(message)
    if isinstance(error, str) and error.strip():
        return error
    return None


def _error_detail(exc: urllib.error.HTTPError) -> str:
    try:
        raw = exc.read().decode("utf-8", errors="replace")
    except Exception:  # best-effort error body
        raw = ""
    if raw:
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, dict):
            message = _safe_message(parsed)
            if message:
                return message[:1000]
        return raw[:1000]
    return str(exc.reason or exc)


def _retry_delay(exc: Exception | None, attempt: int) -> float:
    if isinstance(exc, urllib.error.HTTPError):
        header = exc.headers.get("Retry-After") if exc.headers else None
        if header:
            try:
                return max(0.0, min(float(header), RETRY_AFTER_CAP_SECONDS))
            except ValueError:
                pass
    return RETRY_BASE_DELAY_SECONDS * (2 ** (attempt - 1))


def _post_json(
    url: str, headers: dict[str, str], body: dict[str, Any], timeout: int = 180
) -> dict[str, Any]:
    data = json.dumps(body).encode("utf-8")
    # Default a User-Agent (a caller header still wins), so a bare urllib request
    # is not blocked by gateways that reject the default agent.
    headers = dict(headers)
    if not any(name.lower() == "user-agent" for name in headers):
        headers["User-Agent"] = USER_AGENT
    last_error: Exception | None = None
    for attempt in range(1, RETRY_ATTEMPTS + 1):
        try:
            request = urllib.request.Request(url, data=data, headers=headers, method="POST")
            with urllib.request.urlopen(request, timeout=timeout) as response:
                raw = response.read().decode("utf-8", errors="replace")
            break
        except ValueError:
            # http.client puts the offending header value in the error text. Do not
            # echo it: that value can be an API key with stray whitespace.
            raise ProviderError(
                "model API request is invalid: check the API key and header values"
            ) from None
        except urllib.error.HTTPError as exc:
            detail = _error_detail(exc)
            last_error = exc
            if exc.code not in RETRYABLE_STATUS or attempt >= RETRY_ATTEMPTS:
                suffix = f" after {attempt} attempt(s)" if exc.code in RETRYABLE_STATUS else ""
                raise ProviderError(
                    f"model API returned HTTP {exc.code}{suffix}: {detail}",
                    status=exc.code,
                    retryable=exc.code in RETRYABLE_STATUS,
                ) from None
            time.sleep(_retry_delay(exc, attempt))
            continue
        except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException) as exc:
            last_error = exc
            if attempt >= RETRY_ATTEMPTS:
                reason = getattr(exc, "reason", exc)
                raise ProviderError(
                    f"could not reach model API after {attempt} attempt(s): {reason}",
                    retryable=True,
                ) from None
            time.sleep(_retry_delay(exc, attempt))
            continue
    else:
        raise ProviderError(f"could not reach model API: {last_error}")

    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ProviderError(f"model API returned invalid JSON: {exc}") from None
    if not isinstance(parsed, dict):
        raise ProviderError("model API returned a non-object JSON response")
    message = _safe_message(parsed)
    if message is not None:
        raise ProviderError(f"model API error: {message}")
    return parsed


def parse_anthropic_response(data: dict[str, Any]) -> ModelTurn:
    content = data.get("content")
    if not isinstance(content, list):
        raise ProviderError("model API response has no content list")
    texts: list[str] = []
    calls: list[ToolCall] = []
    for block in content:
        if not isinstance(block, dict):
            continue
        if block.get("type") == "text" and isinstance(block.get("text"), str):
            texts.append(block["text"])
        elif block.get("type") == "tool_use":
            arguments, parse_error, raw = parse_tool_arguments(block.get("input"))
            calls.append(
                ToolCall(
                    id=str(block.get("id", "")),
                    name=str(block.get("name", "")),
                    arguments=arguments,
                    parse_error=parse_error,
                    raw_arguments=raw,
                )
            )
    usage = _as_dict(data.get("usage"))
    return ModelTurn(
        text="\n".join(t.strip() for t in texts if t.strip()).strip(),
        tool_calls=calls,
        stop_reason=str(data.get("stop_reason") or ""),
        usage=usage,
    )


def _repair_openai_tool_calls(raw_calls: Any) -> tuple[list[dict[str, Any]], list[ToolCall]]:
    """Return a valid history copy of the tool calls plus parsed ToolCall objects."""
    repaired_messages: list[dict[str, Any]] = []
    parsed_calls: list[ToolCall] = []
    if not isinstance(raw_calls, list):
        return repaired_messages, parsed_calls
    for item in raw_calls:
        if not isinstance(item, dict):
            continue
        fn = _as_dict(item.get("function"))
        name = str(fn.get("name", ""))
        raw_args = fn.get("arguments")
        arguments, parse_error, raw = parse_tool_arguments(raw_args)
        call_id = item.get("id")
        if not isinstance(call_id, str) or not call_id.strip():
            call_id = f"call_{uuid.uuid4().hex[:12]}"
        if parse_error:
            # Strict OpenAI-compatible servers reject non-JSON arguments in replay history.
            history_arguments = json.dumps({MALFORMED_ARGUMENTS_KEY: raw}, ensure_ascii=False)
        elif isinstance(raw_args, dict):
            history_arguments = json.dumps(raw_args, ensure_ascii=False)
        elif isinstance(raw_args, str) and raw_args.strip():
            history_arguments = raw_args
        else:
            history_arguments = "{}"
        repaired_messages.append(
            {
                "id": call_id,
                "type": "function",
                "function": {"name": name, "arguments": history_arguments},
            }
        )
        parsed_calls.append(
            ToolCall(
                id=call_id,
                name=name,
                arguments=arguments,
                parse_error=parse_error,
                raw_arguments=raw if parse_error else "",
            )
        )
    return repaired_messages, parsed_calls


def _openai_first_choice(data: dict[str, Any]) -> dict[str, Any]:
    choices = data.get("choices")
    if not isinstance(choices, list) or not choices:
        raise ProviderError("model API response has no choices")
    choice = choices[0]
    if not isinstance(choice, dict):
        raise ProviderError("model API response has an invalid first choice")
    return choice


def parse_openai_response(data: dict[str, Any]) -> ModelTurn:
    choice = _openai_first_choice(data)
    message = _as_dict(choice.get("message"))
    content = message.get("content")
    text = content.strip() if isinstance(content, str) else ""
    _, calls = _repair_openai_tool_calls(message.get("tool_calls"))
    usage = _as_dict(data.get("usage"))
    return ModelTurn(
        text=text,
        tool_calls=calls,
        stop_reason=str(choice.get("finish_reason") or ""),
        usage=usage,
    )


class CostLimitReached(ProviderError):
    """Raised before a model call that would break the configured money cap."""


class Provider:
    """Base class: a provider owns its native message history."""

    def __init__(self, model: str) -> None:
        if not model or not isinstance(model, str):
            raise ProviderError("a model name is required")
        self.model = model
        self.alias = ""  # the provider alias resolve_provider built this from, if any
        self.total_usage: list[dict[str, Any]] = []
        self.compaction_events: list[dict[str, Any]] = []
        self.context_refresh: Callable[[], str] | None = None
        # Optional per-run hooks: a free hand-over note built from the case by code,
        # and an optional model summarizer that may only add what the case does not hold.
        # The own loop sets only the note; no summarizer is wired up in this version.
        self.compaction_note: Callable[[], str] | None = None
        self.summarizer: Callable[[str], str] | None = None
        # Cost tracking and role ("root" or "helper") are attached by the loop.
        self.cost_tracker: Any = None
        self.cost_role = "root"
        # Validated from env at construction, so a bad override fails before any request.
        self.max_context_chars, self.keep_recent_turns = load_compaction_settings()

    def take_compaction_events(self) -> list[dict[str, Any]]:
        """Return and clear compaction stats recorded since the last call."""
        events = self.compaction_events
        self.compaction_events = []
        return events

    def _handover_text(self) -> str:
        """Free case hand-over note, then optional model additions when the context overflows."""
        if approx_chars(getattr(self, "messages", [])) <= self.max_context_chars:
            return ""
        note = ""
        if self.compaction_note is not None:
            try:
                note = str(self.compaction_note() or "")
            except Exception:
                note = ""
        if self.summarizer is not None:
            try:
                additions = str(self.summarizer(note) or "")
            except Exception:
                additions = ""
            note = merge_summary(note, additions)
        return note

    def _check_cost(self) -> None:
        tracker = self.cost_tracker
        if tracker is None:
            return
        allowed, reason = tracker.can_call(self.cost_role, self.model)
        if not allowed:
            raise CostLimitReached(reason)

    def _track_usage(self, usage: dict[str, Any]) -> None:
        if not usage:
            return
        self.total_usage.append(dict(usage))
        tracker = self.cost_tracker
        if tracker is not None:
            tracker.record(self.model, usage)

    def with_model(self, model: str) -> Provider:
        raise ProviderError("this provider cannot switch models")

    def _record_compaction(self, result: CompactionResult | None) -> None:
        if result is not None:
            self.compaction_events.append(
                {
                    "turns_before": result.turns_before,
                    "turns_after": result.turns_after,
                    "chars_before": result.chars_before,
                    "chars_after": result.chars_after,
                }
            )

    def first_turn(self, *, system: str, user: str, tools: list[dict[str, Any]]) -> ModelTurn:
        raise NotImplementedError

    def next_turn(self, *, results: list[ToolResult], tools: list[dict[str, Any]]) -> ModelTurn:
        raise NotImplementedError

    def note(self, *, text: str, tools: list[dict[str, Any]]) -> ModelTurn:
        """Send one operator-style note without tool results (used for a stop nudge)."""
        return self.next_turn(results=[], tools=tools)

    def fork(self) -> Provider:
        """Return a fresh provider with the same settings for a subagent."""
        raise ProviderError("this provider cannot start subagents")


class AnthropicProvider(Provider):
    """Anthropic Messages API: POST /v1/messages."""

    def __init__(
        self,
        model: str,
        api_key: str | None = None,
        base_url: str | None = None,
        max_tokens: int = 4096,
    ):
        super().__init__(model)
        key = (api_key or os.environ.get("ANTHROPIC_API_KEY") or "").strip()
        if not key:
            raise ProviderError("ANTHROPIC_API_KEY is not set")
        self.api_key: str = key
        base = (
            base_url or os.environ.get("ANTHROPIC_BASE_URL") or "https://api.anthropic.com"
        ).rstrip("/")
        self.base_url = base
        self.endpoint = base + ("/messages" if base.endswith("/v1") else "/v1/messages")
        self.max_tokens = max_tokens
        self.system = ""
        self.messages: list[dict[str, Any]] = []

    def fork(self) -> Provider:
        clone = AnthropicProvider(
            self.model,
            api_key=self.api_key,
            base_url=self.base_url,
            max_tokens=self.max_tokens,
        )
        clone.alias = self.alias
        clone.context_refresh = self.context_refresh
        clone.compaction_note = self.compaction_note
        clone.summarizer = self.summarizer
        clone.cost_tracker = self.cost_tracker
        clone.cost_role = "helper"
        return clone

    def with_model(self, model: str) -> Provider:
        clone = AnthropicProvider(
            model,
            api_key=self.api_key,
            base_url=self.base_url,
            max_tokens=self.max_tokens,
        )
        clone.alias = self.alias
        clone.context_refresh = self.context_refresh
        clone.compaction_note = self.compaction_note
        clone.summarizer = self.summarizer
        clone.cost_tracker = self.cost_tracker
        clone.cost_role = self.cost_role
        return clone

    def _append_context_refresh(self, text: str) -> None:
        block = {"type": "text", "text": text}
        if self.messages and self.messages[-1].get("role") == "user":
            last = self.messages[-1]
            content = last.get("content")
            if isinstance(content, list):
                self.messages[-1] = {**last, "content": [*content, block]}
                return
            if isinstance(content, str):
                self.messages[-1] = {**last, "content": content + "\n\n" + text}
                return
        self.messages.append({"role": "user", "content": [block]})

    def _complete(self, tools: list[dict[str, Any]]) -> ModelTurn:
        self._check_cost()
        handover = self._handover_text()
        self.messages, compaction = compact_anthropic_messages(
            self.messages,
            max_chars=self.max_context_chars,
            keep_recent_turns=self.keep_recent_turns,
            handover_note=handover,
        )
        self._record_compaction(compaction)
        if compaction is not None and self.context_refresh is not None:
            try:
                refresh_text = self.context_refresh()
            except Exception:
                refresh_text = ""
            if refresh_text:
                self._append_context_refresh(refresh_text)
        body: dict[str, Any] = {
            "model": self.model,
            "max_tokens": self.max_tokens,
            "system": self.system,
            "messages": self.messages,
        }
        if tools:
            body["tools"] = [
                {
                    "name": tool["name"],
                    "description": tool["description"],
                    "input_schema": tool["parameters"],
                }
                for tool in tools
            ]
        headers = {
            "x-api-key": self.api_key,
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        }
        data = _post_json(self.endpoint, headers, body)
        turn = parse_anthropic_response(data)
        self.messages.append({"role": "assistant", "content": data.get("content", [])})
        self._track_usage(turn.usage)
        return turn

    def first_turn(self, *, system: str, user: str, tools: list[dict[str, Any]]) -> ModelTurn:
        self.system = system
        self.messages = [{"role": "user", "content": user}]
        return self._complete(tools)

    def next_turn(self, *, results: list[ToolResult], tools: list[dict[str, Any]]) -> ModelTurn:
        blocks: list[dict[str, Any]] = []
        for result in results:
            block: dict[str, Any] = {
                "type": "tool_result",
                "tool_use_id": result.call.id,
                "content": result.output,
            }
            if result.is_error:
                block["is_error"] = True
            blocks.append(block)
        self.messages.append({"role": "user", "content": blocks})
        return self._complete(tools)

    def note(self, *, text: str, tools: list[dict[str, Any]]) -> ModelTurn:
        self.messages.append({"role": "user", "content": [{"type": "text", "text": text}]})
        return self._complete(tools)


REASONING_EFFORTS = ("none", "minimal", "low", "medium", "high", "xhigh", "max")


class OpenAIProvider(Provider):
    """OpenAI-compatible Chat Completions API: POST /chat/completions."""

    def __init__(
        self,
        model: str,
        api_key: str | None = None,
        base_url: str | None = None,
        *,
        api_key_env: str = "OPENAI_API_KEY",
        extra_headers: dict[str, str] | None = None,
    ):
        super().__init__(model)
        key = (
            api_key or os.environ.get(api_key_env) or os.environ.get("KAIKEN_API_KEY") or ""
        ).strip()
        if not key:
            raise ProviderError(f"{api_key_env} (or KAIKEN_API_KEY) is not set")
        self.api_key: str = key
        self.api_key_env = api_key_env
        self.extra_headers = dict(extra_headers or {})
        # Unset leaves the choice to the server. Some proxies then use no reasoning at all.
        self.reasoning_effort = os.environ.get("KAIKEN_REASONING_EFFORT", "").strip().lower()
        if self.reasoning_effort and self.reasoning_effort not in REASONING_EFFORTS:
            raise ProviderError(
                "KAIKEN_REASONING_EFFORT must be one of " + ", ".join(REASONING_EFFORTS)
            )
        base = (
            base_url
            or os.environ.get("OPENAI_BASE_URL")
            or os.environ.get("KAIKEN_API_BASE")
            or "https://api.openai.com/v1"
        ).rstrip("/")
        self.base_url = base
        self.endpoint = base + "/chat/completions"
        self.messages: list[dict[str, Any]] = []

    def fork(self) -> Provider:
        clone = OpenAIProvider(
            self.model,
            api_key=self.api_key,
            base_url=self.base_url,
            api_key_env=self.api_key_env,
            extra_headers=self.extra_headers,
        )
        clone.alias = self.alias
        clone.context_refresh = self.context_refresh
        clone.compaction_note = self.compaction_note
        clone.summarizer = self.summarizer
        clone.cost_tracker = self.cost_tracker
        clone.cost_role = "helper"
        return clone

    def with_model(self, model: str) -> Provider:
        clone = OpenAIProvider(
            model,
            api_key=self.api_key,
            base_url=self.base_url,
            api_key_env=self.api_key_env,
            extra_headers=self.extra_headers,
        )
        clone.alias = self.alias
        clone.context_refresh = self.context_refresh
        clone.compaction_note = self.compaction_note
        clone.summarizer = self.summarizer
        clone.cost_tracker = self.cost_tracker
        clone.cost_role = self.cost_role
        return clone

    def _complete(self, tools: list[dict[str, Any]]) -> ModelTurn:
        self._check_cost()
        handover = self._handover_text()
        self.messages, compaction = compact_openai_messages(
            self.messages,
            max_chars=self.max_context_chars,
            keep_recent_turns=self.keep_recent_turns,
            handover_note=handover,
        )
        self._record_compaction(compaction)
        if compaction is not None and self.context_refresh is not None:
            try:
                refresh_text = self.context_refresh()
            except Exception:
                refresh_text = ""
            if refresh_text:
                self.messages.append({"role": "user", "content": refresh_text})
        body: dict[str, Any] = {
            "model": self.model,
            "messages": self.messages,
        }
        if self.reasoning_effort:
            body["reasoning_effort"] = self.reasoning_effort
        if tools:
            body["tools"] = [
                {
                    "type": "function",
                    "function": {
                        "name": tool["name"],
                        "description": tool["description"],
                        "parameters": tool["parameters"],
                    },
                }
                for tool in tools
            ]
            body["tool_choice"] = "auto"
        headers = {
            **self.extra_headers,
            "authorization": f"Bearer {self.api_key}",
            "content-type": "application/json",
        }
        data = _post_json(self.endpoint, headers, body)
        choice = _openai_first_choice(data)
        message = _as_dict(choice.get("message"))
        assistant: dict[str, Any] = {"role": "assistant", "content": message.get("content") or ""}
        repaired_calls, parsed_calls = _repair_openai_tool_calls(message.get("tool_calls"))
        if repaired_calls:
            assistant["tool_calls"] = repaired_calls
        self.messages.append(assistant)
        turn = ModelTurn(
            text=assistant["content"].strip() if isinstance(assistant["content"], str) else "",
            tool_calls=parsed_calls,
            stop_reason=str(choice.get("finish_reason") or ""),
            usage=_as_dict(data.get("usage")),
        )
        self._track_usage(turn.usage)
        return turn

    def first_turn(self, *, system: str, user: str, tools: list[dict[str, Any]]) -> ModelTurn:
        self.messages = [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ]
        return self._complete(tools)

    def next_turn(self, *, results: list[ToolResult], tools: list[dict[str, Any]]) -> ModelTurn:
        for result in results:
            self.messages.append(
                {"role": "tool", "tool_call_id": result.call.id, "content": result.output}
            )
        return self._complete(tools)

    def note(self, *, text: str, tools: list[dict[str, Any]]) -> ModelTurn:
        self.messages.append({"role": "user", "content": text})
        return self._complete(tools)


class RestTracker:
    """Rests a failing model for some minutes before it is tried again."""

    def __init__(
        self,
        rest_seconds: float = 300.0,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.rest_seconds = max(0.0, float(rest_seconds))
        self._clock = clock or time.monotonic
        self._until: dict[str, float] = {}

    def rest(self, model: str) -> None:
        self._until[model] = self._clock() + self.rest_seconds

    def is_rested(self, model: str) -> bool:
        return self._clock() < self._until.get(model, 0.0)

    def seconds_left(self, model: str) -> float:
        return max(0.0, self._until.get(model, 0.0) - self._clock())


class ResilientProvider(Provider):
    """Provider wrapper: rests a failing model and uses the next configured model.

    Works with providers that can clone themselves for another model (with_model),
    or with an explicit factory. Conversation history is copied to the next model
    of the same provider type so the run continues without losing context.
    """

    def __init__(
        self,
        primary: Provider,
        *,
        fallback_models: list[str] | None = None,
        rest: RestTracker | None = None,
        rest_minutes: float = 5.0,
        factory: Callable[[str], Provider] | None = None,
        helper_model: str = "",
        clock: Callable[[], float] | None = None,
    ) -> None:
        super().__init__(primary.model)
        self.alias = primary.alias
        self._primary = primary
        self._factory = factory or primary.with_model
        chain = [primary.model]
        for name in fallback_models or []:
            if isinstance(name, str) and name.strip() and name.strip() not in chain:
                chain.append(name.strip())
        self._chain = chain
        self._rest = rest or RestTracker(rest_seconds=rest_minutes * 60, clock=clock)
        self._helper_model = helper_model
        self._providers: dict[str, Provider] = {primary.model: primary}
        self._all: list[Provider] = [primary]
        self._active = primary
        self._bind(primary)

    def _bind(self, provider: Provider, role: str | None = None) -> None:
        provider.total_usage = self.total_usage
        provider.cost_tracker = self.cost_tracker
        provider.cost_role = self.cost_role if role is None else role
        provider.compaction_note = self.compaction_note
        provider.summarizer = self.summarizer
        provider.context_refresh = self.context_refresh
        provider.max_context_chars = self.max_context_chars
        provider.keep_recent_turns = self.keep_recent_turns

    def _provider_for(self, model: str) -> Provider:
        existing = self._providers.get(model)
        if existing is None:
            existing = self._factory(model)
            if not existing.alias:
                existing.alias = self.alias
            self._bind(existing)
            self._providers[model] = existing
            self._all.append(existing)
        return existing

    @staticmethod
    def _copy_state(old: Provider, new: Provider) -> None:
        if hasattr(old, "messages") and hasattr(new, "messages"):
            new.messages = copy.deepcopy(old.messages)
        if hasattr(old, "system") and hasattr(new, "system"):
            new.system = old.system

    def _call(self, method: str, *args: Any, **kwargs: Any) -> ModelTurn:
        tried: set[str] = set()
        # Try the primary first whenever it is not resting, then the fallbacks.
        if not self._rest.is_rested(self._chain[0]):
            active = self._provider_for(self._chain[0])
            if active is not self._active and method != "first_turn":
                self._copy_state(self._active, active)
            self._active = active
        while True:
            active = self._active
            self._bind(active)
            model = active.model
            try:
                result = getattr(active, method)(*args, **kwargs)
                self.model = active.model
                return result
            except CostLimitReached:
                raise
            except ProviderError:
                tried.add(model)
                self._rest.rest(model)
                current = self._active
                candidate = next(
                    (
                        name
                        for name in self._chain
                        if name not in tried and not self._rest.is_rested(name)
                    ),
                    None,
                )
                if candidate is None:
                    raise
                replacement = self._provider_for(candidate)
                if method != "first_turn":
                    self._copy_state(current, replacement)
                self._active = replacement
                self.model = replacement.model

    def first_turn(self, *, system: str, user: str, tools: list[dict[str, Any]]) -> ModelTurn:
        return self._call("first_turn", system=system, user=user, tools=tools)

    def next_turn(self, *, results: list[ToolResult], tools: list[dict[str, Any]]) -> ModelTurn:
        return self._call("next_turn", results=results, tools=tools)

    def note(self, *, text: str, tools: list[dict[str, Any]]) -> ModelTurn:
        return self._call("note", text=text, tools=tools)

    def take_compaction_events(self) -> list[dict[str, Any]]:
        events: list[dict[str, Any]] = []
        for provider in self._all:
            events.extend(provider.take_compaction_events())
        return events

    def fork(self) -> Provider:
        model = self._helper_model or self._active.model
        base = self._factory(model)
        if not base.alias:
            base.alias = self.alias
        fallbacks = [name for name in self._chain if name != model]
        clone = ResilientProvider(
            base,
            fallback_models=fallbacks,
            rest=self._rest,
            factory=self._factory,
            helper_model=self._helper_model,
        )
        clone.alias = self.alias
        clone.context_refresh = self.context_refresh
        clone.compaction_note = self.compaction_note
        clone.summarizer = self.summarizer
        clone.cost_tracker = self.cost_tracker
        clone.cost_role = "helper"
        clone._bind(base, role="helper")
        return clone


def resolve_provider(
    provider: str | None = None, model: str | None = None, api_key: str | None = None
) -> Provider:
    """Pick a provider from arguments, environment or the model name.

    Model ids can carry a provider prefix, for example openrouter/z-ai/glm-5.3
    or ollama/llama3.2. The provider keeps the rest of the id.
    """
    model = (model or os.environ.get("KAIKEN_MODEL") or "").strip()
    if not model:
        raise ProviderError("set --model or KAIKEN_MODEL, for example claude-sonnet-4-5 or gpt-5")
    name = (provider or os.environ.get("KAIKEN_PROVIDER") or "").strip().lower()
    aliases = ("anthropic", "openai", "openai-compatible", "openrouter", "ollama")
    if "/" in model:
        prefix, rest = model.split("/", 1)
        low = prefix.lower()
        if low in aliases and (not name or name == low) and rest:
            name = low
            model = rest
    if not name:
        lower = model.lower()
        if lower.startswith("claude"):
            name = "anthropic"
        elif lower.startswith(("gpt", "o1", "o3", "o4", "o5")):
            name = "openai"
        else:
            raise ProviderError(
                "cannot infer provider from model name. Pass --provider anthropic, openai, "
                "openrouter or ollama"
            )
    if name == "anthropic":
        prov: Provider = AnthropicProvider(model, api_key=api_key)
    elif name in ("openai", "openai-compatible"):
        prov = OpenAIProvider(model, api_key=api_key)
    elif name == "openrouter":
        prov = OpenAIProvider(
            model,
            api_key=api_key,
            base_url=os.environ.get("OPENROUTER_BASE_URL") or "https://openrouter.ai/api/v1",
            api_key_env="OPENROUTER_API_KEY",
            extra_headers={
                "HTTP-Referer": "https://github.com/GotiqLab/kaiken",
                "X-Title": "Kaiken",
            },
        )
    elif name == "ollama":
        prov = OpenAIProvider(
            model,
            api_key=api_key or os.environ.get("OLLAMA_API_KEY") or "ollama",
            base_url=os.environ.get("OLLAMA_BASE_URL") or "http://127.0.0.1:11434/v1",
            api_key_env="OLLAMA_API_KEY",
        )
    else:
        raise ProviderError(
            f"unknown provider {name!r}. Use anthropic, openai, openai-compatible, openrouter or ollama"
        )
    # Record the alias so a resumed run can rebuild the same provider.
    prov.alias = name
    return prov
