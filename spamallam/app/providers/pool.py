"""Multiple LLM providers: the configured list, and which one handles a message.

Settings shape (``settings.yml``)::

    providers:                    # ordered -- the order IS the failover priority
      - id: "a1b2c3d4"
        name: "Local AI node"
        enabled: true
        type: custom              # openai | anthropic | custom
        model: "llama3.1:70b"
        ...
    provider_routing:
      mode: failover              # failover | concurrent

Upgrade path: an existing install has only the legacy single ``provider`` block.
While ``providers`` is empty, that block is presented as a one-entry list (id
``default``), resolved on read -- nothing is rewritten until the admin saves.

Routing modes
- ``failover``:   always the first enabled provider; the next one is tried only
                  when it fails.
- ``concurrent``: "share the load". Each message still goes to ONE provider, but
                  mail is spread across every enabled provider. A provider with a
                  ``max_concurrent`` limit that is already busy is skipped in
                  favour of one with free capacity (e.g. a local model that can
                  run 2 analyses at a time, overflowing to a cloud provider).
                  The remaining providers are the fallback order if it fails.
"""
from __future__ import annotations

import contextlib
import copy
import itertools
import secrets
import threading
from typing import Any, Iterator

TYPES = ("openai", "anthropic", "custom")
MODES = ("failover", "concurrent")
LEGACY_ID = "default"
_LEGACY_DEFAULT_MAX_TOKENS = 1024

PROVIDER_DEFAULTS: dict[str, Any] = {
    "id": "",
    "name": "",
    "enabled": True,
    "type": "openai",
    "model": "",
    "base_url": "",              # custom provider only (OpenAI-compatible)
    "api_key": None,             # encrypted blob once set
    "timeout_seconds": 60,       # per HTTP request to the provider
    # None = automatic. OpenAI: no cap is sent. Anthropic (the API requires a
    # value): a generous built-in default. Custom endpoints: 1024, because
    # local runtimes differ too much to guess. Advanced setting for the first
    # two; a normal field for custom.
    "max_tokens": None,
    # concurrent mode only: analyses this provider runs at once before mail
    # overflows to the others. 0 = no limit of its own.
    "max_concurrent": 0,
    "mtls": {
        "enabled": False,
        "pfx": None,             # encrypted blob of the PFX file bytes
        "pfx_password": None,    # encrypted blob
        "skip_verify": False,
    },
}

_TYPE_NAMES = {"openai": "OpenAI", "anthropic": "Claude (Anthropic)", "custom": "Custom provider"}


def new_id() -> str:
    return secrets.token_hex(4)


def normalize(entry: dict[str, Any]) -> dict[str, Any]:
    """Fill a stored provider entry with defaults (stored entries may predate a field)."""
    out = copy.deepcopy(PROVIDER_DEFAULTS)
    for key, value in (entry or {}).items():
        if key == "mtls" and isinstance(value, dict):
            out["mtls"].update(copy.deepcopy(value))
        else:
            out[key] = copy.deepcopy(value)
    out["type"] = str(out.get("type") or "openai").lower()
    if not out.get("name"):
        out["name"] = _TYPE_NAMES.get(out["type"], out["type"])
    return out


def _from_legacy(legacy: dict[str, Any]) -> dict[str, Any]:
    entry = normalize({**(legacy or {}), "id": LEGACY_ID})
    # The old default of 1024 was never a deliberate choice, and it is too small
    # for current hosted models (their thinking counts against it). Treat it as
    # "automatic" for hosted providers; an explicitly different value is kept.
    if entry["type"] in ("openai", "anthropic") and entry.get("max_tokens") == _LEGACY_DEFAULT_MAX_TOKENS:
        entry["max_tokens"] = None
    return entry


def list_providers(cfg: dict[str, Any]) -> list[dict[str, Any]]:
    """Every configured provider, in priority order (normalized copies)."""
    stored = cfg.get("providers") or []
    if stored:
        return [normalize(p) for p in stored if isinstance(p, dict)]
    return [_from_legacy(cfg.get("provider") or {})]


def enabled_providers(cfg: dict[str, Any]) -> list[dict[str, Any]]:
    return [p for p in list_providers(cfg) if p.get("enabled")]


def find(cfg: dict[str, Any], provider_id: str) -> dict[str, Any] | None:
    return next((p for p in list_providers(cfg) if p["id"] == provider_id), None)


def routing_mode(cfg: dict[str, Any]) -> str:
    mode = (cfg.get("provider_routing") or {}).get("mode")
    return mode if mode in MODES else "failover"


def label(p: dict[str, Any]) -> str:
    return f"{p.get('type')}/{p.get('model')}"


def summary(cfg: dict[str, Any]) -> str:
    """One-line description for the dashboard."""
    active = enabled_providers(cfg)
    if not active:
        return "none enabled"
    if len(active) == 1:
        return label(active[0])
    joiner = " → " if routing_mode(cfg) == "failover" else " + "
    return joiner.join(label(p) for p in active) + f" ({routing_mode(cfg)})"


def effective_max_tokens(p: dict[str, Any]) -> int | None:
    """The cap actually used. None means "send no cap" (OpenAI only)."""
    explicit = p.get("max_tokens")
    if explicit:
        return int(explicit)
    return {"anthropic": 16000, "custom": 1024}.get(p.get("type"))


class Router:
    """Chooses the provider order for each message and tracks what is in flight.

    Process-local state only (a rotation counter and per-provider in-flight
    counts); nothing is persisted, so a restart simply starts the rotation over.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._inflight: dict[str, int] = {}
        self._rotation = itertools.count()

    def inflight(self, provider_id: str) -> int:
        with self._lock:
            return self._inflight.get(provider_id, 0)

    @contextlib.contextmanager
    def slot(self, provider_id: str) -> Iterator[None]:
        """Marks one analysis as running on ``provider_id`` for its duration."""
        with self._lock:
            self._inflight[provider_id] = self._inflight.get(provider_id, 0) + 1
        try:
            yield
        finally:
            with self._lock:
                self._inflight[provider_id] = max(0, self._inflight.get(provider_id, 0) - 1)

    def order(self, cfg: dict[str, Any]) -> list[dict[str, Any]]:
        """Providers to try for one message, best first. Empty if none enabled."""
        active = enabled_providers(cfg)
        if len(active) <= 1 or routing_mode(cfg) == "failover":
            return active

        # concurrent: rotate the starting point so load spreads evenly, then put
        # providers that are at their own limit last. They stay in the list --
        # when every provider is busy the least-loaded one still takes the
        # message (the global MAX_CONCURRENT_ANALYSES bound applies regardless),
        # and they remain the failover order behind the chosen one.
        start = next(self._rotation) % len(active)
        rotated = active[start:] + active[:start]
        with self._lock:
            load = {p["id"]: self._inflight.get(p["id"], 0) for p in rotated}

        def at_limit(p: dict[str, Any]) -> bool:
            limit = int(p.get("max_concurrent") or 0)
            return limit > 0 and load[p["id"]] >= limit

        free = [p for p in rotated if not at_limit(p)]
        busy = sorted((p for p in rotated if at_limit(p)), key=lambda p: load[p["id"]])
        return free + busy


ROUTER = Router()
