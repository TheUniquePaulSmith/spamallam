import json

import httpx
import pytest

from app.providers.anthropic_provider import AnthropicProvider
from app.providers.base import ProviderSettings

TOOLS = [{"name": "t", "description": "d", "parameters": {"type": "object", "properties": {}}}]


def _provider(handler, max_tokens=1024):
    p = AnthropicProvider(ProviderSettings(type="anthropic", model="claude-haiku-5-5",
                                           api_key="k", max_tokens=max_tokens))
    p._client = lambda: httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return p


async def test_request_sends_no_sampling_params():
    seen = {}

    def handler(request):
        seen.update(json.loads(request.content))
        return httpx.Response(200, json={"content": [{"type": "text", "text": "ok"}],
                                         "stop_reason": "end_turn", "usage": {}})

    resp = await _provider(handler)._request([{"role": "user", "content": "hi"}], TOOLS, "sys")
    assert resp.text == "ok"
    # current Claude models 400 on non-default temperature/top_p/top_k
    assert not {"temperature", "top_p", "top_k"} & set(seen)
    assert seen["tools"][0]["input_schema"] == TOOLS[0]["parameters"]


async def test_api_error_body_is_surfaced():
    def handler(request):
        return httpx.Response(400, json={"type": "error", "error": {
            "type": "invalid_request_error", "message": "temperature is not supported for this model"}})

    with pytest.raises(httpx.HTTPStatusError) as exc:
        await _provider(handler)._request([{"role": "user", "content": "hi"}], TOOLS, "sys")
    assert "400" in str(exc.value)
    assert "invalid_request_error: temperature is not supported" in str(exc.value)


async def test_truncated_response_raises_clear_error():
    def handler(request):
        return httpx.Response(200, json={"content": [{"type": "thinking", "thinking": ""}],
                                         "stop_reason": "max_tokens", "usage": {}})

    with pytest.raises(RuntimeError, match="Max tokens"):
        await _provider(handler)._request([{"role": "user", "content": "hi"}], TOOLS, "sys")
