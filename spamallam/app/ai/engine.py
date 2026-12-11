"""AI analysis engine: summarize -> provider tool-calling loop -> verdict."""
from __future__ import annotations

import asyncio
import copy
import json
import re
import time
from typing import Any

from ..config import ENV
from ..pipeline.headers import SpamallamVerdict
from ..providers.base import VERDICT_TOOL
from ..providers import pool
from ..providers.factory import build_provider
from ..store.secrets import SecretsBox
from ..store.settings import SETTINGS
from .prompt import SAMPLE_EMAIL, build_user_message, effective_system_prompt
from .summarize import summarize
from .untrusted import new_nonce, wrap

_JSON_RE = re.compile(r"\{.*\}", re.DOTALL)
_VALID_VERDICTS = {"HAM", "SPAM", "PHISHING", "MALICIOUS"}
_MAX_LABELS = 3
_MAX_CATEGORY_CHARS = 120
# The verdict tool asks for "one or two sentences", but models routinely write a
# short paragraph (600-900 characters), and the old 500 cut those mid-sentence
# everywhere the reason is shown. This is a bound on untrusted model output, not
# a style rule, so it sits well above what a real answer needs. The
# X-SpamAllam-Reason header keeps its own, shorter limit (headers._fold).
_MAX_REASON_CHARS = 2000
_CLIP_MARK = "..."


def _clip_reason(text: str, limit: int = _MAX_REASON_CHARS) -> str:
    """Bound a model-written reason without cutting a word in half, and mark the
    cut so a clipped reason never reads as if the model stopped mid-thought."""
    text = text.strip()
    if len(text) <= limit:
        return text
    cut = text[: limit - len(_CLIP_MARK)]
    # Back up to the last word break, unless that would throw away a lot (one
    # huge unbroken token) -- then a hard cut is the lesser evil.
    brk = cut.rfind(" ")
    if brk >= len(cut) * 0.8:
        cut = cut[:brk]
    return cut.rstrip(" ,;:-") + _CLIP_MARK


def build_verdict_tool(classification_cfg: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """Return (tool_schema, enabled_label_keys). Adds an optional 'labels' field
    to the standard verdict tool, enum'd from admin-configured classification
    labels, when classification is enabled and at least one label is enabled."""
    if not classification_cfg.get("enabled"):
        return VERDICT_TOOL, []
    labels = [l for l in classification_cfg.get("labels", []) if l.get("enabled")]
    if not labels:
        return VERDICT_TOOL, []
    tool = copy.deepcopy(VERDICT_TOOL)
    keys = [l["key"] for l in labels]
    descriptions = "; ".join(f"{l['key']} = {l.get('name', l['key'])}: {l.get('description', '')}"
                              for l in labels)
    tool["parameters"]["properties"]["labels"] = {
        "type": "array",
        "items": {"type": "string", "enum": keys},
        "description": (
            "Optional classification labels for this e-mail (0 to "
            f"{_MAX_LABELS}), independent of the spam verdict. Choose from: "
            f"{descriptions}"
        ),
    }
    return tool, keys


def parse_verdict(text: str, model_label: str, tools_used: list[str],
                   valid_labels: list[str] | None = None) -> SpamallamVerdict:
    match = _JSON_RE.search(text or "")
    if not match:
        raise ValueError(f"provider returned no JSON verdict: {text[:200]!r}")
    data = json.loads(match.group(0))
    verdict = str(data.get("verdict", "")).upper()
    if verdict not in _VALID_VERDICTS:
        raise ValueError(f"provider returned invalid verdict {verdict!r}")
    confidence = max(0.0, min(1.0, float(data.get("confidence", 0.0))))
    valid_labels = set(valid_labels or [])
    raw_labels = data.get("labels", []) if isinstance(data.get("labels"), list) else []
    seen: set[str] = set()
    labels: list[str] = []
    for l in raw_labels:
        l = str(l)
        if l in valid_labels and l not in seen:
            seen.add(l)
            labels.append(l)
        if len(labels) >= _MAX_LABELS:
            break
    return SpamallamVerdict(
        verdict=verdict,
        confidence=confidence,
        category=str(data.get("category", ""))[:_MAX_CATEGORY_CHARS],
        reason=_clip_reason(str(data.get("reason", ""))),
        model=model_label,
        tools_used=tools_used,
        labels=labels,
    )


async def analyze_message(
    raw: bytes,
    envelope_from: str,
    rcpt_tos: list[str],
    client: dict[str, Any],
    recorder,
    only_provider_id: str | None = None,
) -> SpamallamVerdict:
    """Analyze one message with the configured provider(s).

    The router decides the order (see providers/pool.py). Each provider is
    tried in turn; any failure -- HTTP error, timeout, unparseable verdict --
    moves on to the next, and only when all have failed does the error reach
    the caller (and with it the AI failure policy). ``only_provider_id`` pins
    one provider with no fallback (admin "Test" button), enabled or not.
    """
    from ..tools import registry  # lazy: tools pull in optional deps

    cfg = SETTINGS.all()
    box = SecretsBox(ENV.secrets_key)
    if only_provider_id is not None:
        pinned = pool.find(cfg, only_provider_id)
        candidates = [pinned] if pinned else []
    else:
        candidates = pool.ROUTER.order(cfg)
    if not candidates:
        raise RuntimeError("no LLM provider is enabled (Settings -> LLM providers)")

    summary = summarize(raw, envelope_from, rcpt_tos, client)
    # One random nonce per message marks every piece of attacker-influenced
    # text the model sees: the e-mail here, tool results below.
    nonce = new_nonce(json.dumps(summary, ensure_ascii=False))
    user = build_user_message(summary, cfg["context"], nonce)
    tools = registry.tool_definitions(cfg)
    verdict_tool, valid_labels = build_verdict_tool(cfg.get("classification", {}))

    # The caller enforces one overall deadline for the whole analysis. Split it
    # so a provider that hangs cannot use up the time its fallbacks need: each
    # attempt may take an equal share of what is left, the last one all of it.
    budget = float(cfg["ai"].get("timeout_seconds") or ENV.ai_timeout_seconds)
    deadline = time.monotonic() + budget
    errors: list[str] = []

    for index, pcfg in enumerate(candidates):
        attempts_left = len(candidates) - index
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            errors.append(f"{pool.label(pcfg)}: not tried, analysis time budget exhausted")
            break
        tools_used: list[str] = []

        async def execute_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
            tools_used.append(name)
            return await registry.execute(name, arguments, cfg, box, summary)

        try:
            provider = build_provider(pcfg, box)
            if len(candidates) > 1:
                recorder.event("ai_provider", provider=provider.label, name=pcfg.get("name", ""),
                               attempt=index + 1, of=len(candidates),
                               routing=pool.routing_mode(cfg))
            with pool.ROUTER.slot(pcfg["id"]):
                text = await asyncio.wait_for(
                    provider.run(
                        effective_system_prompt(cfg["ai"]),
                        user,
                        tools,
                        execute_tool,
                        recorder,
                        log_prompts=bool(cfg["logging"].get("log_prompts", True)),
                        verdict_tool=verdict_tool,
                        wrap_tool_result=lambda text: wrap("TOOL_RESULT", text, nonce),
                    ),
                    timeout=remaining / attempts_left,
                )
            return parse_verdict(text, provider.label, sorted(set(tools_used)), valid_labels)
        except Exception as exc:  # noqa: BLE001 -- any provider failure -> try the next one
            detail = f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__
            errors.append(f"{pool.label(pcfg)}: {detail}")
            if attempts_left > 1:
                recorder.event("ai_provider_failed", provider=pool.label(pcfg),
                               name=pcfg.get("name", ""), error=detail, failover=True)
            elif len(candidates) == 1:
                raise

    raise RuntimeError("all LLM providers failed -- " + " | ".join(errors))


class ListRecorder:
    """Collects events for the admin UI Test button (same interface as MessageTrace)."""

    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []

    def event(self, kind: str, **fields: Any) -> None:
        self.events.append({"kind": kind, **fields})


async def run_provider_test(provider_id: str | None = None) -> dict[str, Any]:
    """Connectivity check + full sample-email analysis, with the complete
    technical exchange, for the admin UI 'Test' button. Tests exactly one
    provider (the first enabled one when no id is given), never a fallback --
    a test that silently passed on the backup would hide a broken primary."""
    cfg = SETTINGS.all()
    box = SecretsBox(ENV.secrets_key)
    result: dict[str, Any] = {"provider": None, "ping": None, "analysis": None}

    pcfg = pool.find(cfg, provider_id) if provider_id else next(iter(pool.enabled_providers(cfg)), None)
    if pcfg is None:
        result["ping"] = {"ok": False, "error": "provider not found (or none enabled)"}
        return result
    try:
        provider = build_provider(pcfg, box)
    except Exception as exc:  # noqa: BLE001 -- e.g. custom provider without a base URL
        result["provider"] = pool.label(pcfg)
        result["ping"] = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        return result
    result["provider"] = provider.label

    try:
        result["ping"] = {"ok": True, **await provider.ping()}
    except Exception as exc:  # noqa: BLE001 — the whole point is showing the error
        result["ping"] = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        return result

    recorder = ListRecorder()
    try:
        verdict = await analyze_message(
            SAMPLE_EMAIL,
            "security-alert@opensea-verify-wallet.xyz",
            ["you@example.com"],
            {"addr": "203.0.113.66", "name": "", "helo": "mail.opensea-verify-wallet.xyz"},
            recorder,
            only_provider_id=pcfg["id"],
        )
        result["analysis"] = {
            "ok": True,
            "verdict": verdict.verdict,
            "confidence": verdict.confidence,
            "category": verdict.category,
            "reason": verdict.reason,
            "tools_used": verdict.tools_used,
            "events": recorder.events,
        }
    except Exception as exc:  # noqa: BLE001
        result["analysis"] = {
            "ok": False,
            "error": f"{type(exc).__name__}: {exc}",
            "events": recorder.events,
        }
    return result
