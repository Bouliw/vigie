"""The anthropic provider of `vigie atlas explain --ask`, against the real anthropic package.

tests/test_atlas_agent.py uses a stand-in module; here the installed SDK builds the request
and parses the answer, so a change in its API shows. Nothing goes on the network: the client
sends through an httpx transport that answers in this process. CI runs this file with the
lowest anthropic version pyproject.toml allows (the agent-floor job, which sets
VIGIE_REQUIRE_ANTHROPIC=1); elsewhere it is skipped when the package is not installed.
"""

import importlib
import inspect
import json
import os
import types

import pytest

from vigie.atlas import agent, default_atlas_data
from vigie.atlas.context import technique_context

if os.environ.get("VIGIE_REQUIRE_ANTHROPIC") == "1":
    import anthropic
else:
    anthropic = pytest.importorskip("anthropic")
# The HTTP client the SDK takes: httpx up to the 2.x releases that moved to its fork httpx2.
_HTTP_CLIENT = inspect.signature(anthropic.Anthropic.__init__).parameters["http_client"]
httpx = importlib.import_module("httpx2" if "httpx2" in str(_HTTP_CLIENT.annotation) else "httpx")

ATLAS = default_atlas_data()
BETA = "server-side-fallback-2026-07-01"


def message(text="Apply AML.M0024.", stop_reason="end_turn"):
    return {
        "id": "msg_test",
        "type": "message",
        "role": "assistant",
        "model": "served-model",
        "content": [{"type": "text", "text": text}],
        "stop_reason": stop_reason,
        "stop_sequence": None,
        "usage": {"input_tokens": 10, "output_tokens": 5},
    }


@pytest.fixture
def api(monkeypatch):
    """Route the SDK's requests to ``api.answer`` (a function of the httpx.Request)."""

    api = types.SimpleNamespace(
        requests=[], answer=lambda request: httpx.Response(200, json=message())
    )

    def handler(request):
        api.requests.append(request)
        return api.answer(request)

    real = anthropic.Anthropic

    class Offline(real):
        def __init__(self, **kwargs):
            transport = httpx.MockTransport(handler)
            kwargs.setdefault("http_client", httpx.Client(transport=transport))
            super().__init__(max_retries=0, **kwargs)

    monkeypatch.setattr(anthropic, "Anthropic", Offline)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    for name in ("ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL"):
        monkeypatch.delenv(name, raising=False)
    return api


def ask(env=None):
    return agent.ask(
        "How do I fix it?",
        atlas=ATLAS,
        contexts=[technique_context(ATLAS, "AML.T0051.001")],
        alert=agent.AlertFacts("Rule", "high", "what it looks for", ("event one",)),
        provider="anthropic",
        env=env or {},
    )


def test_the_sdk_sends_the_request_vigie_means(api):
    answer = ask({"VIGIE_ANTHROPIC_MODEL": "asked-model"})
    assert (answer.provider, answer.model, answer.text) == (
        "anthropic",
        "served-model",
        "Apply AML.M0024.",
    )
    (request,) = api.requests
    assert request.method == "POST" and request.url.path == "/v1/messages"
    assert BETA in request.headers["anthropic-beta"].split(",")
    # The key from the environment: x-api-key up to 1.x, a bearer token from 2.x.
    sent = request.headers.get("x-api-key") or request.headers.get("authorization", "")
    assert sent in ("test-key", "Bearer test-key")
    body = json.loads(request.content)
    assert body["model"] == "asked-model" and body["max_tokens"] == 4000
    assert body["system"] == agent.SYSTEM
    assert body["fallbacks"] == "default"
    assert [m["role"] for m in body["messages"]] == ["user"]
    assert "event one" in body["messages"][0]["content"]


def test_a_refusal_is_reported(api):
    api.answer = lambda request: httpx.Response(200, json=message("", "refusal"))
    with pytest.raises(agent.AgentError, match="declined"):
        ask()


@pytest.mark.parametrize(
    ("status", "expected"),
    [(401, "refused the credentials"), (500, "the Anthropic API answered 500")],
)
def test_error_answers_are_mapped(api, status, expected):
    error = {"type": "error", "error": {"type": "api_error", "message": "no"}}
    api.answer = lambda request: httpx.Response(status, json=error)
    with pytest.raises(agent.AgentError, match=expected):
        ask()


def test_an_unreachable_api_is_reported(api):
    def unreachable(request):
        raise httpx.ConnectError("connection refused", request=request)

    api.answer = unreachable
    with pytest.raises(agent.AgentError, match="could not reach the Anthropic API"):
        ask()
