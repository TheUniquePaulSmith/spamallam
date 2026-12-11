"""Multiple LLM providers: list/migration, routing order, failover in the engine."""
import asyncio

import pytest

from app.ai import engine
from app.config import ENV
from app.providers import pool
from app.providers.anthropic_provider import DEFAULT_MAX_TOKENS
from app.providers.base import ProviderSettings
from app.providers.openai_provider import OpenAIProvider
from app.store.settings import DEFAULTS, SETTINGS

RAW = b"From: a@b.example\r\nTo: u@test.example\r\nSubject: hi\r\n\r\nhello\r\n"


def _cfg(providers=None, mode="failover", legacy=None):
    return {"providers": providers or [], "provider_routing": {"mode": mode},
            "provider": legacy or dict(DEFAULTS["provider"])}


def _p(pid, **kw):
    return {"id": pid, "name": pid, "type": "custom", "model": pid, "base_url": "http://x/v1", **kw}


# ---- list / legacy upgrade ----------------------------------------------------

def test_legacy_single_provider_is_presented_as_list():
    legacy = {**DEFAULTS["provider"], "type": "anthropic", "model": "claude-haiku-5-5"}
    providers = pool.list_providers(_cfg(legacy=legacy))
    assert [p["id"] for p in providers] == [pool.LEGACY_ID]
    assert providers[0]["enabled"] and providers[0]["model"] == "claude-haiku-5-5"
    # the old 1024 default becomes "automatic" for hosted providers...
    assert providers[0]["max_tokens"] is None
    # ...but a deliberate value, and custom endpoints, are left alone
    assert pool.list_providers(_cfg(legacy={**legacy, "max_tokens": 2048}))[0]["max_tokens"] == 2048
    assert pool.list_providers(_cfg(legacy={**legacy, "type": "custom"}))[0]["max_tokens"] == 1024


def test_effective_max_tokens_per_type():
    assert pool.effective_max_tokens({"type": "openai", "max_tokens": None}) is None
    assert pool.effective_max_tokens({"type": "anthropic", "max_tokens": None}) == DEFAULT_MAX_TOKENS
    assert pool.effective_max_tokens({"type": "custom", "max_tokens": None}) == 1024
    assert pool.effective_max_tokens({"type": "openai", "max_tokens": 500}) == 500


async def test_openai_omits_cap_and_uses_right_parameter_name():
    import httpx, json
    bodies = []

    def handler(request):
        bodies.append(json.loads(request.content))
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

    for ptype, cap in (("openai", None), ("openai", 900), ("custom", 900)):
        p = OpenAIProvider(ProviderSettings(type=ptype, model="m", base_url="http://x/v1", max_tokens=cap))
        p._client = lambda: httpx.AsyncClient(transport=httpx.MockTransport(handler))
        await p._request([{"role": "user", "content": "hi"}], [], "sys")
    assert "max_tokens" not in bodies[0] and "max_completion_tokens" not in bodies[0]
    assert bodies[1]["max_completion_tokens"] == 900 and "max_tokens" not in bodies[1]
    assert bodies[2]["max_tokens"] == 900


# ---- routing ------------------------------------------------------------------

def test_failover_order_is_list_order_and_skips_disabled():
    cfg = _cfg([_p("a"), _p("b", enabled=False), _p("c")])
    router = pool.Router()
    assert [p["id"] for p in router.order(cfg)] == ["a", "c"]
    assert [p["id"] for p in router.order(cfg)] == ["a", "c"]   # no rotation in failover


def test_concurrent_rotates_across_providers():
    cfg = _cfg([_p("a"), _p("b"), _p("c")], mode="concurrent")
    router = pool.Router()
    firsts = [router.order(cfg)[0]["id"] for _ in range(6)]
    assert firsts == ["a", "b", "c", "a", "b", "c"]
    assert {p["id"] for p in router.order(cfg)} == {"a", "b", "c"}   # others remain as fallback


def test_concurrent_overflows_when_provider_is_at_its_limit():
    cfg = _cfg([_p("local", max_concurrent=1), _p("cloud")], mode="concurrent")
    router = pool.Router()
    with router.slot("local"):
        # local is busy: every message goes to cloud first, local only as fallback
        for _ in range(4):
            assert [p["id"] for p in router.order(cfg)] == ["cloud", "local"]
    assert router.inflight("local") == 0
    assert {router.order(cfg)[0]["id"] for _ in range(4)} == {"local", "cloud"}


# ---- engine failover ----------------------------------------------------------

class _Rec:
    def __init__(self):
        self.events = []

    def event(self, kind, **fields):
        self.events.append({"kind": kind, **fields})


class _FakeProvider:
    def __init__(self, pcfg, behavior):
        self.label = pool.label(pcfg)
        self._behavior = behavior

    async def run(self, *a, **kw):
        if self._behavior == "fail":
            raise RuntimeError("boom")
        if self._behavior == "hang":
            await asyncio.sleep(3600)
        return '{"verdict": "HAM", "confidence": 0.9, "category": "c", "reason": "r"}'


@pytest.fixture
def settings_file():
    path = ENV.data_dir / "config" / "settings.yml"
    path.unlink(missing_ok=True)
    yield
    path.unlink(missing_ok=True)


def _install(monkeypatch, behaviors):
    built = []

    def fake_build(pcfg, box):
        built.append(pcfg["id"])
        return _FakeProvider(pcfg, behaviors[pcfg["id"]])

    monkeypatch.setattr(engine, "build_provider", fake_build)
    monkeypatch.setattr(pool, "ROUTER", pool.Router())
    return built


async def test_engine_fails_over_to_next_provider(settings_file, monkeypatch):
    SETTINGS.set("providers", [_p("a"), _p("b")])
    built = _install(monkeypatch, {"a": "fail", "b": "ok"})
    rec = _Rec()
    verdict = await engine.analyze_message(RAW, "a@b.example", ["u@test.example"], {}, rec)
    assert verdict.verdict == "HAM" and verdict.model == "custom/b"
    assert built == ["a", "b"]
    failed = [e for e in rec.events if e["kind"] == "ai_provider_failed"]
    assert failed and failed[0]["provider"] == "custom/a" and "boom" in failed[0]["error"]


async def test_engine_reports_all_failures(settings_file, monkeypatch):
    SETTINGS.set("providers", [_p("a"), _p("b")])
    _install(monkeypatch, {"a": "fail", "b": "fail"})
    with pytest.raises(RuntimeError, match="all LLM providers failed.*custom/a.*custom/b"):
        await engine.analyze_message(RAW, "a@b.example", ["u@test.example"], {}, _Rec())


async def test_hung_provider_leaves_time_for_fallback(settings_file, monkeypatch):
    SETTINGS.set("providers", [_p("a"), _p("b")])
    SETTINGS.set("ai.timeout_seconds", 0.4)
    _install(monkeypatch, {"a": "hang", "b": "ok"})
    verdict = await asyncio.wait_for(
        engine.analyze_message(RAW, "a@b.example", ["u@test.example"], {}, _Rec()), timeout=2)
    assert verdict.model == "custom/b"


async def test_pinned_provider_never_falls_back(settings_file, monkeypatch):
    SETTINGS.set("providers", [_p("a"), _p("b")])
    built = _install(monkeypatch, {"a": "fail", "b": "ok"})
    with pytest.raises(RuntimeError, match="boom"):
        await engine.analyze_message(RAW, "a@b.example", ["u@test.example"], {}, _Rec(),
                                     only_provider_id="a")
    assert built == ["a"]


async def test_no_enabled_provider_is_an_error(settings_file, monkeypatch):
    SETTINGS.set("providers", [_p("a", enabled=False)])
    _install(monkeypatch, {})
    with pytest.raises(RuntimeError, match="no LLM provider is enabled"):
        await engine.analyze_message(RAW, "a@b.example", ["u@test.example"], {}, _Rec())
