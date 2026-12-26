"""Provider adapters: request shapes, malformed tool calls, retries and history repair."""

from __future__ import annotations

import http.client
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest

from kaiken import providers
from kaiken.errors import ProviderError
from kaiken.providers import (
    AnthropicProvider,
    OpenAIProvider,
    ToolCall,
    ToolResult,
    _post_json,
    parse_tool_arguments,
    resolve_provider,
)


class _ModelHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8") if length else "{}"
        try:
            body = json.loads(raw)
        except json.JSONDecodeError:
            body = {"_raw": raw}
        record = {
            "path": self.path,
            "headers": {k.lower(): v for k, v in self.headers.items()},
            "body": body,
        }
        self.server.requests.append(record)  # type: ignore[attr-defined]
        if not self.server.responses:  # type: ignore[attr-defined]
            response = {
                "status": 500,
                "body": {"error": {"message": "test server has no queued response"}},
            }
        else:
            response = self.server.responses.pop(0)  # type: ignore[attr-defined]
        status = int(response.get("status", 200))
        payload = response.get("body", {})
        data = (
            json.dumps(payload).encode("utf-8")
            if not isinstance(payload, str)
            else payload.encode("utf-8")
        )
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        for key, value in (response.get("headers") or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture
def model_server():
    started: list[tuple[ThreadingHTTPServer, threading.Thread]] = []

    def start(responses: list[dict]) -> SimpleNamespace:
        server = ThreadingHTTPServer(("127.0.0.1", 0), _ModelHandler)
        server.responses = list(responses)  # type: ignore[attr-defined]
        server.requests = []  # type: ignore[attr-defined]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        started.append((server, thread))
        host, port = server.server_address[:2]
        return SimpleNamespace(
            base=f"http://{host}:{port}",
            server=server,
            requests=server.requests,  # type: ignore[attr-defined]
        )

    yield start
    for server, thread in started:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


TOOLS = [
    {
        "name": "kaiken_status",
        "description": "Show status.",
        "parameters": {
            "type": "object",
            "properties": {},
            "required": [],
            "additionalProperties": False,
        },
    }
]


# ---- Anthropic -------------------------------------------------------------


def test_anthropic_turns_and_tool_result_blocks(model_server):
    server = model_server(
        [
            {
                "status": 200,
                "body": {
                    "content": [
                        {"type": "text", "text": "Checking the case."},
                        {"type": "tool_use", "id": "toolu_1", "name": "kaiken_status", "input": {}},
                    ],
                    "stop_reason": "tool_use",
                    "usage": {"input_tokens": 12, "output_tokens": 7},
                },
            },
            {
                "status": 200,
                "body": {
                    "content": [{"type": "text", "text": "All done."}],
                    "stop_reason": "end_turn",
                },
            },
            {
                "status": 200,
                "body": {
                    "content": [{"type": "text", "text": "Recovered."}],
                    "stop_reason": "end_turn",
                },
            },
        ]
    )
    provider = AnthropicProvider("claude-test", api_key="test-key", base_url=server.base)
    first = provider.first_turn(system="System text", user="Hello", tools=TOOLS)
    assert first.text == "Checking the case."
    assert first.stop_reason == "tool_use"
    assert first.usage == {"input_tokens": 12, "output_tokens": 7}
    assert len(first.tool_calls) == 1
    call = first.tool_calls[0]
    assert (call.id, call.name, call.arguments) == ("toolu_1", "kaiken_status", {})

    request = server.requests[0]
    assert request["path"] == "/v1/messages"
    assert request["headers"]["x-api-key"] == "test-key"
    assert request["headers"]["anthropic-version"] == "2023-06-01"
    assert request["body"]["system"] == "System text"
    assert request["body"]["messages"] == [{"role": "user", "content": "Hello"}]
    assert request["body"]["tools"][0]["input_schema"] == TOOLS[0]["parameters"]

    second = provider.next_turn(
        results=[ToolResult(call=call, output="Gate blocked", is_error=False)], tools=TOOLS
    )
    assert second.text == "All done."
    messages = server.requests[1]["body"]["messages"]
    assert messages[1]["role"] == "assistant"
    assert messages[2] == {
        "role": "user",
        "content": [{"type": "tool_result", "tool_use_id": "toolu_1", "content": "Gate blocked"}],
    }

    provider.next_turn(
        results=[ToolResult(call=call, output="ERROR: nope", is_error=True)], tools=TOOLS
    )
    block = server.requests[2]["body"]["messages"][-1]["content"][0]
    assert block["is_error"] is True
    assert block["content"] == "ERROR: nope"
    assert len(provider.total_usage) == 1


def test_anthropic_missing_key_and_v1_base_url(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    with pytest.raises(ProviderError, match="ANTHROPIC_API_KEY"):
        AnthropicProvider("claude-test")
    provider = AnthropicProvider(
        "claude-test", api_key="k", base_url="https://api.example.test/v1/"
    )
    assert provider.endpoint == "https://api.example.test/v1/messages"


# ---- OpenAI ----------------------------------------------------------------


def test_openai_malformed_arguments_are_marked_and_history_is_repaired(model_server):
    server = model_server(
        [
            {
                "status": 200,
                "body": {
                    "choices": [
                        {
                            "message": {
                                "content": None,
                                "tool_calls": [
                                    {
                                        "function": {
                                            "name": "kaiken_set",
                                            "arguments": '{"field": "map.summary", "value": "x',
                                        }
                                    },
                                    {
                                        "id": "call_2",
                                        "type": "function",
                                        "function": {
                                            "name": "kaiken_status",
                                            "arguments": "[1, 2]",
                                        },
                                    },
                                    {
                                        "id": "call_3",
                                        "type": "function",
                                        "function": {
                                            "name": "kaiken_status",
                                            "arguments": '{"ok": true}',
                                        },
                                    },
                                ],
                            },
                            "finish_reason": "tool_calls",
                        }
                    ],
                    "usage": {"prompt_tokens": 5, "completion_tokens": 3},
                },
            },
            {
                "status": 200,
                "body": {
                    "choices": [{"message": {"content": "Done."}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 20, "completion_tokens": 2},
                },
            },
        ]
    )
    provider = OpenAIProvider("gpt-test", api_key="test-key", base_url=server.base)
    turn = provider.first_turn(system="System text", user="Hello", tools=TOOLS)
    assert turn.text == ""
    assert len(turn.tool_calls) == 3
    broken, list_arg, good = turn.tool_calls

    assert broken.id  # generated because the provider omitted it
    assert broken.arguments == {}
    assert "not valid JSON" in broken.parse_error
    assert broken.raw_arguments.startswith('{"field"')

    assert list_arg.parse_error.startswith("expected a JSON object, got list")
    assert list_arg.arguments == {}

    assert good.parse_error == ""
    assert good.arguments == {"ok": True}

    first_request = server.requests[0]
    assert first_request["path"] == "/chat/completions"
    assert first_request["headers"]["authorization"] == "Bearer test-key"
    assert first_request["body"]["messages"] == [
        {"role": "system", "content": "System text"},
        {"role": "user", "content": "Hello"},
    ]
    assert first_request["body"]["tools"][0]["function"]["parameters"] == TOOLS[0]["parameters"]

    results = [
        ToolResult(call=broken, output="ERROR: not executed", is_error=True),
        ToolResult(call=list_arg, output="ERROR: not executed", is_error=True),
        ToolResult(call=good, output="passed", is_error=False),
    ]
    final = provider.next_turn(results=results, tools=TOOLS)
    assert final.text == "Done."

    messages = server.requests[1]["body"]["messages"]
    assert [m["role"] for m in messages] == ["system", "user", "assistant", "tool", "tool", "tool"]
    replayed = messages[2]["tool_calls"]
    assert [c["id"] for c in replayed] == [broken.id, "call_2", "call_3"]
    repaired_args = [json.loads(c["function"]["arguments"]) for c in replayed]
    assert repaired_args[0] == {"malformed_arguments": '{"field": "map.summary", "value": "x'}
    assert repaired_args[1] == {"malformed_arguments": "[1, 2]"}
    assert repaired_args[2] == {"ok": True}
    assert [m["tool_call_id"] for m in messages[3:]] == [broken.id, "call_2", "call_3"]
    assert messages[3]["content"] == "ERROR: not executed"
    assert len(provider.total_usage) == 2


def test_openai_accepts_dict_arguments_and_empty_arguments(model_server):
    server = model_server(
        [
            {
                "status": 200,
                "body": {
                    "choices": [
                        {
                            "message": {
                                "content": "ok",
                                "tool_calls": [
                                    {"id": "a", "function": {"name": "x", "arguments": {"k": 1}}},
                                    {"id": "b", "function": {"name": "y", "arguments": ""}},
                                ],
                            },
                            "finish_reason": "tool_calls",
                        }
                    ]
                },
            }
        ]
    )
    provider = OpenAIProvider("gpt-test", api_key="k", base_url=server.base)
    turn = provider.first_turn(system="s", user="u", tools=TOOLS)
    assert turn.text == "ok"
    assert turn.tool_calls[0].arguments == {"k": 1}
    assert turn.tool_calls[0].parse_error == ""
    assert turn.tool_calls[1].arguments == {}
    assert turn.tool_calls[1].parse_error == ""
    replayed = provider.messages[2]["tool_calls"]
    assert json.loads(replayed[0]["function"]["arguments"]) == {"k": 1}
    assert replayed[1]["function"]["arguments"] == "{}"


def test_parse_tool_arguments_is_strict():
    assert parse_tool_arguments({"a": 1}) == ({"a": 1}, "", "")
    assert parse_tool_arguments(None) == ({}, "", "")
    assert parse_tool_arguments("   ") == ({}, "", "")
    args, error, raw = parse_tool_arguments("{bad")
    assert args == {} and "not valid JSON" in error and raw == "{bad"
    args, error, _ = parse_tool_arguments('{"x": NaN}')
    assert args == {} and "non-standard JSON constant" in error
    args, error, _ = parse_tool_arguments('"text"')
    assert args == {} and "got str" in error


# ---- retries ---------------------------------------------------------------


def test_post_json_retries_transient_errors_then_succeeds(model_server, monkeypatch):
    monkeypatch.setattr(providers, "RETRY_BASE_DELAY_SECONDS", 0.0)
    server = model_server(
        [
            {
                "status": 429,
                "headers": {"Retry-After": "0"},
                "body": {"error": {"message": "slow down"}},
            },
            {"status": 503, "body": {"error": {"message": "overloaded"}}},
            {"status": 200, "body": {"ok": True}},
        ]
    )
    result = _post_json(server.base + "/test", {"content-type": "application/json"}, {"x": 1})
    assert result == {"ok": True}
    assert len(server.requests) == 3


def test_post_json_retries_connection_protocol_errors(monkeypatch):
    monkeypatch.setattr(providers, "RETRY_BASE_DELAY_SECONDS", 0.0)

    class _Response:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self) -> bytes:
            return b'{"ok": true}'

    calls = {"n": 0}

    def fake_urlopen(request, timeout=0):
        calls["n"] += 1
        if calls["n"] == 1:
            raise http.client.BadStatusLine("bad status line")
        return _Response()

    monkeypatch.setattr(providers.urllib.request, "urlopen", fake_urlopen)
    assert _post_json("http://example.test/v1/messages", {}, {}) == {"ok": True}
    assert calls["n"] == 2


def test_post_json_does_not_retry_auth_or_bad_request(model_server, monkeypatch):
    monkeypatch.setattr(providers, "RETRY_BASE_DELAY_SECONDS", 0.0)
    server = model_server(
        [
            {"status": 401, "body": {"error": {"message": "bad key"}}},
            {"status": 400, "body": {"error": {"message": "bad field"}}},
        ]
    )
    with pytest.raises(ProviderError) as first:
        _post_json(server.base + "/test", {}, {})
    assert first.value.status == 401
    assert first.value.retryable is False
    assert "HTTP 401" in str(first.value) and "bad key" in str(first.value)
    assert len(server.requests) == 1

    with pytest.raises(ProviderError) as second:
        _post_json(server.base + "/test", {}, {})
    assert second.value.status == 400
    assert "bad field" in str(second.value)
    assert "attempt" not in str(second.value)
    assert len(server.requests) == 2


def test_post_json_gives_up_after_three_attempts(model_server, monkeypatch):
    monkeypatch.setattr(providers, "RETRY_BASE_DELAY_SECONDS", 0.0)
    server = model_server([{"status": 500, "body": {"error": {"message": "boom"}}}] * 4)
    with pytest.raises(ProviderError) as exc:
        _post_json(server.base + "/test", {}, {})
    assert exc.value.status == 500
    assert exc.value.retryable is True
    assert "after 3 attempt(s)" in str(exc.value)
    assert len(server.requests) == 3


def test_post_json_reports_error_object_inside_200(model_server):
    server = model_server([{"status": 200, "body": {"error": {"message": "quota gone"}}}])
    with pytest.raises(ProviderError, match="quota gone"):
        _post_json(server.base + "/test", {}, {})
    assert len(server.requests) == 1


def test_provider_strips_stray_whitespace_from_api_keys(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "  secret-key\r\n")
    monkeypatch.delenv("KAIKEN_API_KEY", raising=False)
    assert OpenAIProvider("m").api_key == "secret-key"
    monkeypatch.setenv("ANTHROPIC_API_KEY", " secret-key\r")
    assert AnthropicProvider("m").api_key == "secret-key"


def test_post_json_does_not_echo_an_invalid_header_value(monkeypatch):
    def fake_urlopen(request, timeout=0):
        raise ValueError("Invalid header value b'Bearer sk-secret\\r'")

    monkeypatch.setattr(providers.urllib.request, "urlopen", fake_urlopen)
    with pytest.raises(ProviderError) as exc:
        _post_json(
            "http://example.test/v1/messages",
            {"authorization": "Bearer sk-secret\r"},
            {},
        )
    assert "sk-secret" not in str(exc.value)
    assert "invalid" in str(exc.value)


# ---- resolve_provider ------------------------------------------------------


def test_resolve_provider_uses_env_and_model_name(monkeypatch):
    monkeypatch.setenv("KAIKEN_MODEL", "claude-sonnet-4-5")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "anthropic-key")
    monkeypatch.delenv("KAIKEN_PROVIDER", raising=False)
    provider = resolve_provider()
    assert isinstance(provider, AnthropicProvider)
    assert provider.model == "claude-sonnet-4-5"

    monkeypatch.setenv("KAIKEN_MODEL", "gpt-test")
    monkeypatch.setenv("OPENAI_API_KEY", "openai-key")
    provider = resolve_provider()
    assert isinstance(provider, OpenAIProvider)
    assert provider.model == "gpt-test"

    monkeypatch.setenv("KAIKEN_MODEL", "mystery-model")
    with pytest.raises(ProviderError, match="cannot infer provider"):
        resolve_provider()

    monkeypatch.setenv("KAIKEN_PROVIDER", "openai")
    provider = resolve_provider()
    assert isinstance(provider, OpenAIProvider)
    monkeypatch.setenv("KAIKEN_PROVIDER", "unknown")
    with pytest.raises(ProviderError, match="unknown provider"):
        resolve_provider()

    monkeypatch.delenv("KAIKEN_MODEL", raising=False)
    with pytest.raises(ProviderError, match="--model"):
        resolve_provider()


def test_provider_response_validation_rejects_empty_shapes(model_server):
    from kaiken.providers import parse_anthropic_response, parse_openai_response

    with pytest.raises(ProviderError, match="no content list"):
        parse_anthropic_response({})
    with pytest.raises(ProviderError, match="no content list"):
        parse_anthropic_response({"content": "text"})
    for bad in ({}, {"choices": []}, {"choices": ["nope"]}, {"choices": [None]}):
        with pytest.raises(ProviderError):
            parse_openai_response(bad)

    server = model_server(
        [
            {"status": 200, "body": {"content": "not-a-list"}},
            {"status": 200, "body": {"choices": []}},
        ]
    )
    anthropic = AnthropicProvider("claude-test", api_key="k", base_url=server.base)
    with pytest.raises(ProviderError, match="no content list"):
        anthropic.first_turn(system="s", user="u", tools=[])
    assert [m["role"] for m in anthropic.messages] == ["user"]

    openai = OpenAIProvider("gpt-test", api_key="k", base_url=server.base)
    with pytest.raises(ProviderError, match="no choices"):
        openai.first_turn(system="s", user="u", tools=[])
    assert [m["role"] for m in openai.messages] == ["system", "user"]


def test_tool_call_defaults_are_safe():
    call = ToolCall(id="1", name="x", arguments={})
    assert call.parse_error == ""
    assert call.raw_arguments == ""


# ---- v0.2 provider aliases, prefixes, extra headers and fork --------------


def test_resolve_provider_aliases_prefixes_and_keys(monkeypatch):
    for name in (
        "KAIKEN_MODEL",
        "KAIKEN_PROVIDER",
        "OPENAI_API_KEY",
        "OPENROUTER_API_KEY",
        "OLLAMA_API_KEY",
        "KAIKEN_API_KEY",
        "OPENAI_BASE_URL",
        "KAIKEN_API_BASE",
        "OPENROUTER_BASE_URL",
        "OLLAMA_BASE_URL",
        "ANTHROPIC_BASE_URL",
    ):
        monkeypatch.delenv(name, raising=False)

    monkeypatch.setenv("OPENROUTER_API_KEY", "or-key")
    provider = resolve_provider(provider="openrouter", model="z-ai/glm-5.3")
    assert isinstance(provider, OpenAIProvider)
    assert provider.model == "z-ai/glm-5.3"
    assert provider.base_url == "https://openrouter.ai/api/v1"
    assert provider.endpoint == "https://openrouter.ai/api/v1/chat/completions"
    assert provider.extra_headers["X-Title"] == "Kaiken"
    assert "HTTP-Referer" in provider.extra_headers

    prefixed = resolve_provider(model="openrouter/z-ai/glm-5.3")
    assert isinstance(prefixed, OpenAIProvider)
    assert prefixed.model == "z-ai/glm-5.3"
    assert prefixed.base_url == "https://openrouter.ai/api/v1"

    ollama = resolve_provider(model="ollama/llama3.2")
    assert isinstance(ollama, OpenAIProvider)
    assert ollama.model == "llama3.2"
    assert ollama.base_url == "http://127.0.0.1:11434/v1"

    monkeypatch.setenv("OLLAMA_BASE_URL", "http://127.0.0.1:9999/v1")
    local = resolve_provider(provider="ollama", model="qwen3")
    assert local.base_url == "http://127.0.0.1:9999/v1"

    monkeypatch.setenv("KAIKEN_API_KEY", "shared-key")
    compat = resolve_provider(provider="openai-compatible", model="local-model")
    assert isinstance(compat, OpenAIProvider)
    assert compat.api_key == "shared-key"
    assert compat.model == "local-model"

    monkeypatch.setenv("OPENAI_API_KEY", "openai-key")
    explicit = resolve_provider(provider="openai", model="gpt-test", api_key="explicit")
    assert explicit.api_key == "explicit"

    with pytest.raises(ProviderError, match="unknown provider"):
        resolve_provider(provider="mystery", model="gpt-test")


def test_openrouter_sends_extra_headers(model_server, monkeypatch):
    server = model_server([{"status": 200, "body": {"choices": [{"message": {"content": "ok"}}]}}])
    monkeypatch.setenv("OPENROUTER_API_KEY", "or-key")
    monkeypatch.setenv("OPENROUTER_BASE_URL", server.base)
    provider = resolve_provider(provider="openrouter", model="z-ai/glm-5.3")
    turn = provider.first_turn(system="s", user="u", tools=[])
    assert turn.text == "ok"
    headers = server.requests[0]["headers"]
    assert headers["authorization"] == "Bearer or-key"
    assert headers["x-title"] == "Kaiken"
    assert "github.com/GotiqLab/kaiken" in headers["http-referer"]


def test_provider_fork_copies_settings_with_fresh_history():
    from kaiken.providers import Provider

    anthropic = AnthropicProvider(
        "claude-test", api_key="a-key", base_url="http://anthropic.test/v1", max_tokens=321
    )
    anthropic.system = "sys"
    anthropic.alias = "anthropic"
    anthropic.messages.append({"role": "user", "content": "hello"})
    anthropic.total_usage.append({"input_tokens": 1})
    forked_a = anthropic.fork()
    assert forked_a.alias == "anthropic"  # a subagent resolves to the same provider
    assert isinstance(forked_a, AnthropicProvider)
    assert forked_a is not anthropic
    assert (forked_a.model, forked_a.api_key, forked_a.base_url, forked_a.max_tokens) == (
        "claude-test",
        "a-key",
        "http://anthropic.test/v1",
        321,
    )
    assert forked_a.endpoint == "http://anthropic.test/v1/messages"
    assert forked_a.messages == []
    assert forked_a.system == ""
    assert forked_a.total_usage == []

    openai = OpenAIProvider(
        "gpt-test",
        api_key="o-key",
        base_url="http://openai.test/v1",
        extra_headers={"X-Test": "1"},
    )
    openai.alias = "openai-compatible"
    openai.messages.append({"role": "user", "content": "hello"})
    forked_o = openai.fork()
    assert forked_o.alias == "openai-compatible"
    assert isinstance(forked_o, OpenAIProvider)
    assert forked_o is not openai
    assert (forked_o.model, forked_o.api_key, forked_o.base_url) == (
        "gpt-test",
        "o-key",
        "http://openai.test/v1",
    )
    assert forked_o.extra_headers == {"X-Test": "1"}
    assert forked_o.endpoint == "http://openai.test/v1/chat/completions"
    assert forked_o.messages == []

    with pytest.raises(ProviderError, match="cannot start subagents"):
        Provider("base").fork()


def test_providers_send_user_agent_that_fork_keeps_and_caller_overrides(model_server):
    # Some provider gateways (Cloudflare) reject urllib's default agent, so every
    # provider request must carry our own User-Agent. A caller header still wins.
    from kaiken.providers import USER_AGENT

    ok_anthropic = {
        "status": 200,
        "body": {"content": [{"type": "text", "text": "hi"}], "stop_reason": "end_turn"},
    }
    ok_openai = {
        "status": 200,
        "body": {"choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}]},
    }

    a_server = model_server([ok_anthropic, ok_anthropic])
    anthropic = AnthropicProvider("claude-test", api_key="k", base_url=a_server.base)
    anthropic.first_turn(system="s", user="u", tools=TOOLS)
    assert a_server.requests[0]["headers"]["user-agent"] == USER_AGENT
    # A forked provider (a subagent) keeps sending it.
    anthropic.fork().first_turn(system="s", user="u", tools=TOOLS)
    assert a_server.requests[1]["headers"]["user-agent"] == USER_AGENT

    o_server = model_server([ok_openai])
    openai = OpenAIProvider("gpt-test", api_key="k", base_url=o_server.base)
    openai.first_turn(system="s", user="u", tools=TOOLS)
    assert o_server.requests[0]["headers"]["user-agent"] == USER_AGENT

    # A caller-supplied User-Agent overrides the default.
    c_server = model_server([ok_openai])
    custom = OpenAIProvider(
        "gpt-test", api_key="k", base_url=c_server.base, extra_headers={"User-Agent": "custom/9"}
    )
    custom.first_turn(system="s", user="u", tools=TOOLS)
    assert c_server.requests[0]["headers"]["user-agent"] == "custom/9"


def test_reasoning_effort_is_sent_only_when_it_is_set(monkeypatch):
    from kaiken import providers

    sent = []

    def reply(_url, _headers, body):
        sent.append(body)
        return {"choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}]}

    monkeypatch.setattr(providers, "_post_json", reply)
    monkeypatch.delenv("KAIKEN_REASONING_EFFORT", raising=False)
    providers.OpenAIProvider("m", api_key="k").first_turn(system="s", user="u", tools=[])
    monkeypatch.setenv("KAIKEN_REASONING_EFFORT", "High")
    model = providers.OpenAIProvider("m", api_key="k")
    for item in (model, model.fork(), model.with_model("n")):
        item.first_turn(system="s", user="u", tools=[])
    assert ["reasoning_effort" in body for body in sent] == [False, True, True, True]
    assert sent[1]["reasoning_effort"] == "high"
    monkeypatch.setenv("KAIKEN_REASONING_EFFORT", "a lot")
    with pytest.raises(providers.ProviderError, match="must be one of"):
        providers.OpenAIProvider("m", api_key="k")
