"""Anthropic (Claude) Messages API provider."""
from __future__ import annotations

from typing import Any

import httpx

from .base import BaseProvider, ChatResponse, ProviderSettings, ToolCall, raise_for_api_status

BASE_URL = "https://api.anthropic.com/v1"
API_VERSION = "2023-06-01"
# The Messages API requires max_tokens. Used when the admin left it automatic:
# roomy enough that thinking plus a verdict never hits it, small enough for a
# non-streaming request.
DEFAULT_MAX_TOKENS = 16000


class AnthropicProvider(BaseProvider):
    def __init__(self, settings: ProviderSettings):
        super().__init__(settings)
        self.base_url = (settings.base_url or BASE_URL).rstrip("/")

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            timeout=self.settings.timeout_seconds,
            headers={
                "x-api-key": self.settings.api_key,
                "anthropic-version": API_VERSION,
            },
        )

    def _initial_messages(self, system: str, user: str) -> list[dict[str, Any]]:
        # system prompt travels as a top-level param, not a message
        return [{"role": "user", "content": user}]

    async def _request(self, messages, tools, system) -> ChatResponse:
        max_tokens = self.settings.max_tokens or DEFAULT_MAX_TOKENS
        body: dict[str, Any] = {
            "model": self.settings.model,
            "system": system,
            "messages": messages,
            "max_tokens": max_tokens,
            # No sampling parameters. Current Claude models (Opus 4.7+, the 5.x
            # family incl. Haiku 5.5) reject a non-default `temperature` with a
            # 400, and older ones run fine at their default.
        }
        if tools:
            body["tools"] = [
                {
                    "name": t["name"],
                    "description": t["description"],
                    "input_schema": t["parameters"],
                }
                for t in tools
            ]

        async with self._client() as client:
            resp = await client.post(f"{self.base_url}/messages", json=body)
            raise_for_api_status(resp)
            data = resp.json()

        if data.get("stop_reason") == "max_tokens":
            # Current models think before answering and that thinking counts
            # against max_tokens, so a small cap can end the turn before the
            # verdict tool call is written. Fail loudly instead of parsing a
            # truncated reply.
            raise RuntimeError(
                f"Anthropic response was cut off at max_tokens={max_tokens} before the "
                "model finished; clear 'Max tokens' under Advanced settings for this "
                "provider (automatic), or raise it to 4096 or more."
            )
        if data.get("stop_reason") == "refusal":
            raise RuntimeError("Anthropic model declined to analyze this message (stop_reason=refusal)")

        text_parts: list[str] = []
        calls: list[ToolCall] = []
        for block in data.get("content", []):
            if block.get("type") == "text":
                text_parts.append(block.get("text", ""))
            elif block.get("type") == "tool_use":
                calls.append(ToolCall(id=block["id"], name=block["name"],
                                      arguments=block.get("input") or {}))
        return ChatResponse(
            text="\n".join(text_parts),
            tool_calls=calls,
            raw=data.get("content", []),
            usage=data.get("usage", {}),
        )

    def _append_assistant(self, messages, resp) -> None:
        messages.append({"role": "assistant", "content": resp.raw})

    def _append_tool_results(self, messages, resp, results) -> None:
        messages.append({
            "role": "user",
            "content": [
                {"type": "tool_result", "tool_use_id": call.id, "content": result_json}
                for call, result_json in results
            ],
        })

    async def ping(self) -> dict[str, Any]:
        async with self._client() as client:
            resp = await client.post(
                f"{self.base_url}/messages",
                json={
                    "model": self.settings.model,
                    "max_tokens": 8,
                    "messages": [{"role": "user", "content": "ping"}],
                },
            )
            raise_for_api_status(resp)
            data = resp.json()
        return {
            "endpoint": f"{self.base_url}/messages",
            "status": resp.status_code,
            "model": data.get("model"),
            "usage": data.get("usage", {}),
        }

    async def list_models(self) -> list[str]:
        async with self._client() as client:
            resp = await client.get(f"{self.base_url}/models", params={"limit": 100})
            raise_for_api_status(resp)
            data = resp.json()
        return sorted({m.get("id") for m in data.get("data", []) if m.get("id")})
