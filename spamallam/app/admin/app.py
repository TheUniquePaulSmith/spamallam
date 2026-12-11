"""SpamAllam admin web UI (FastAPI + Jinja2, HTTPS-only, passkey-only auth)."""
from __future__ import annotations

import asyncio
import json
import logging
import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from ..ai.engine import run_provider_test
from ..config import ENV
from ..deliver import reinject
from ..pipeline import failure
from ..pipeline import headers as hdr
from ..pipeline import sanitize
from ..providers import pool
from ..store import audit, quarantine, rawlog, tracelog
from ..store import users as users_store
from ..store.secrets import SecretsBox, redact
from ..store.settings import SETTINGS
from ..tools import timezones, webtools
from ..tools.webtools import _host as _url_host
from ..tools.unifi import read_suggestions
from ..version import get_version
from . import security, webauthn_flow

log = logging.getLogger("spamallam.admin")

templates = Jinja2Templates(directory=str(ENV.templates_dir))


def _box() -> SecretsBox:
    return SecretsBox(ENV.secrets_key)


def _is_admin(username: str) -> bool:
    user = users_store.get_user(username)
    return bool(user and user.get("is_admin"))


def _owned_addresses(username: str) -> list[str]:
    user = users_store.get_user(username) or {}
    return list(user.get("addresses", []) or [])


def _can_see_entry(username: str, entry: dict[str, Any]) -> bool:
    """Admins see every quarantined message; a non-admin sees only those
    addressed to one of their assigned e-mail addresses."""
    if _is_admin(username):
        return True
    return users_store.user_can_see_address(
        users_store.get_user(username), entry.get("rcpt_tos", [])
    )


def _flash_url(url: str, flash: str, msg: str = "") -> str:
    parts = urlsplit(url)
    q = dict(parse_qsl(parts.query))
    q["flash"] = flash
    if msg:
        q["msg"] = msg
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(q), parts.fragment))


# Form-POST path -> page to redirect back to on a validation/auth failure, with an
# error flash, instead of the exception handler's default raw-JSON response.
_HTML_ERROR_REDIRECT = {
    "/settings/ai": "/settings/ai",
    "/settings/failure": "/settings/failure",
    "/settings/provider": "/settings/provider",
    "/settings/provider/delete": "/settings/provider",
    "/settings/provider/move": "/settings/provider",
    "/settings/provider/routing": "/settings/provider",
    "/settings/context": "/settings/context",
    "/settings/context/recipient": "/settings/context",
    "/settings/tools": "/settings/tools",
    "/settings/overrides": "/settings/overrides",
    "/settings/marking": "/settings/marking",
    "/settings/classification": "/settings/classification",
    "/settings/classification/label": "/settings/classification",
    "/settings/logging": "/logs",
    "/settings/quarantine": "/quarantine",
    "/quarantine/release": "/quarantine",
    "/quarantine/delete": "/quarantine",
    "/users/invite": "/users",
    "/users/delete": "/users",
    "/users/addresses": "/users",
    "/users/timezone": "/users",
    "/users/passkey/delete": "/users",
}


def render(request: Request, name: str, username: str | None = None, **ctx: Any) -> HTMLResponse:
    user = users_store.get_user(username) if username else None
    tz_name = timezones.normalize((user or {}).get("timezone"))
    return templates.TemplateResponse(request, name, {
        "username": username,
        "is_admin": bool(user and user.get("is_admin")),
        "csrf": security.csrf_token(username) if username else "",
        "version": get_version(),
        "tz_name": tz_name,
        # Every screen renders stored UTC timestamps through this, so a user's
        # time-zone preference reaches all friendly dates from one place.
        "fmt_dt": lambda value: timezones.friendly(value, tz_name),
        **ctx,
    })


def _set_session(response, username: str) -> None:
    response.set_cookie(
        security.SESSION_COOKIE,
        security.make_session_cookie(username),
        max_age=security.SESSION_TTL,
        httponly=True,
        secure=True,
        samesite="strict",
        path="/",
    )


def create_app() -> FastAPI:
    app = FastAPI(title="SpamAllam Admin", docs_url=None, redoc_url=None, openapi_url=None)
    app.mount("/static", StaticFiles(directory=str(ENV.static_dir)), name="static")

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        # setdefault: a route may serve its own hardened CSP / frame policy (the
        # quarantine preview does — a locked-down sandboxed document rendered in
        # a same-origin iframe).
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'",
        )
        return response

    @app.exception_handler(HTTPException)
    async def http_exc(request: Request, exc: HTTPException):
        accept = request.headers.get("accept", "")
        if exc.status_code == 401 and "text/html" in accept:
            return RedirectResponse("/login", status_code=303)
        target = _HTML_ERROR_REDIRECT.get(request.url.path)
        if target and request.method == "POST" and "text/html" in accept:
            return RedirectResponse(_flash_url(target, "error", str(exc.detail)), status_code=303)
        return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)

    @app.exception_handler(RequestValidationError)
    async def validation_exc(request: Request, exc: RequestValidationError):
        accept = request.headers.get("accept", "")
        target = _HTML_ERROR_REDIRECT.get(request.url.path)
        if target and request.method == "POST" and "text/html" in accept:
            return RedirectResponse(_flash_url(target, "error", "invalid input"), status_code=303)
        return JSONResponse({"detail": exc.errors()}, status_code=422)

    # ------------------------------------------------------------------ auth
    @app.get("/login", response_class=HTMLResponse)
    async def login_page(request: Request):
        return render(request, "login.html")

    @app.post("/api/auth/options")
    async def auth_options():
        options, sealed = webauthn_flow.authentication_options()
        return {"options": json.loads(options), "sealed": sealed}

    @app.post("/api/auth/verify")
    async def auth_verify(request: Request):
        body = await request.json()
        username = webauthn_flow.verify_authentication(request, body)
        audit.record(username, "auth.login", {"ip": request.client.host if request.client else ""})
        response = JSONResponse({"ok": True, "redirect": "/"})
        _set_session(response, username)
        return response

    @app.post("/logout")
    async def logout(request: Request, csrf: str = Form("")):
        # POST + CSRF so a third-party page cannot sign the admin out.
        username = security.read_session(request)
        if username:
            security.check_csrf(username, csrf)
            audit.record(username, "auth.logout", {})
        response = RedirectResponse("/login", status_code=303)
        response.delete_cookie(security.SESSION_COOKIE, path="/")
        return response

    # ------------------------------------------------------- enrollment/setup
    @app.get("/setup", response_class=HTMLResponse)
    async def setup_page(request: Request, token: str = ""):
        record = users_store.peek_token(token) if token else None
        return render(request, "setup.html", token=token,
                      valid=record is not None,
                      fixed_username=(record or {}).get("username"))

    @app.post("/api/setup/options")
    async def setup_options(request: Request):
        body = await request.json()
        record = users_store.peek_token(body.get("token", ""))
        if record is None:
            raise HTTPException(status_code=403, detail="invalid or expired enrollment token")
        username = (record.get("username") or body.get("username") or "").strip().lower()
        if not username or not username.replace("-", "").replace("_", "").replace(".", "").isalnum():
            raise HTTPException(status_code=400, detail="choose a username (letters/digits/._-)")
        existing = users_store.get_user(username)
        if existing and existing.get("credentials") and record.get("username") != username:
            raise HTTPException(status_code=400, detail="username already taken")
        options, sealed = webauthn_flow.registration_options(username)
        return {"options": json.loads(options), "sealed": sealed, "username": username}

    @app.post("/api/setup/verify")
    async def setup_verify(request: Request):
        body = await request.json()
        record = users_store.consume_token(body.get("token", ""))
        if record is None:
            raise HTTPException(status_code=403, detail="invalid or expired enrollment token")
        username = (record.get("username") or body.get("username") or "").strip().lower()
        if users_store.get_user(username) is None:
            users_store.create_user(username, body.get("display", username),
                                    is_admin=bool(record.get("is_admin")),
                                    addresses=record.get("addresses"))
        webauthn_flow.verify_registration(request, username, body,
                                          body.get("label", "first passkey"))
        audit.record(username, "auth.enrolled", {"is_admin": bool(record.get("is_admin"))})
        response = JSONResponse({"ok": True, "redirect": "/"})
        _set_session(response, username)
        return response

    # -------------------------------------------------------------- dashboard
    @app.get("/", response_class=HTMLResponse)
    async def dashboard(request: Request):
        username = security.require_user(request)
        # Non-admins have no dashboard — their whole surface is quarantine.
        if not _is_admin(username):
            return RedirectResponse("/quarantine", status_code=303)
        cfg = SETTINGS.all()
        traces = tracelog.read_recent_summary(limit=10, tz_name=users_store.get_timezone(username))
        return render(request, "dashboard.html", username,
                      cfg=cfg, provider_label=pool.summary(cfg),
                      failure_policy={c: failure.resolve(cfg, c)
                                      for c in (*failure.CONTROLS, "all_down")},
                      users=users_store.all_users(), traces=traces)

    @app.get("/api/traces/recent")
    async def api_traces_recent(request: Request):
        username = security.require_admin(request)
        return {"traces": tracelog.read_recent_summary(
            limit=10, tz_name=users_store.get_timezone(username))}

    # ------------------------------------------------------------ settings: AI
    @app.get("/settings/ai", response_class=HTMLResponse)
    async def ai_page(request: Request):
        from ..ai.prompt import system_prompt

        username = security.require_admin(request)
        cfg = SETTINGS.all()
        return render(request, "ai.html", username, cfg=cfg,
                      effective_prompt=system_prompt(cfg["ai"]),
                      prompt_customized=bool((cfg["ai"].get("system_prompt") or "").strip()),
                      env_timeout_seconds=ENV.ai_timeout_seconds)

    @app.post("/settings/ai")
    async def ai_save(request: Request, csrf: str = Form(...),
                      enabled: str = Form("off"),
                      drop_threshold: float = Form(0.95), timeout_seconds: str = Form(""),
                      system_prompt: str = Form(""), pipeline_order: str = Form("ai_first"),
                      rspamd_bypass_on_reject: str = Form("")):
        from ..ai.prompt import DEFAULT_SYSTEM_PROMPT

        username = security.require_admin(request)
        security.check_csrf(username, csrf)
        # ai.failure_mode is no longer written here: /settings/failure owns it
        # (as failure_policy.ai). The legacy key is still READ as the fallback
        # for deployments that have never opened the new page.
        if pipeline_order not in ("ai_first", "rspamd_first"):
            pipeline_order = "ai_first"
        # Blank -> None (fall back to the AI_TIMEOUT_SECONDS environment default)
        timeout_raw = timeout_seconds.strip()
        if timeout_raw:
            try:
                timeout_val: float | None = max(5.0, float(timeout_raw))
            except ValueError:
                raise HTTPException(status_code=400, detail="timeout must be a number")
        else:
            timeout_val = None
        # Normalize: an empty box or unchanged default is stored as "" (use built-in)
        prompt_text = system_prompt.replace("\r\n", "\n").strip()
        if prompt_text == DEFAULT_SYSTEM_PROMPT.strip():
            prompt_text = ""
        changes = SETTINGS.update({
            "ai.enabled": enabled == "on",
            "ai.drop_threshold": max(0.5, min(1.0, drop_threshold)),
            "ai.timeout_seconds": timeout_val,
            "ai.system_prompt": prompt_text,
            "ai.pipeline_order": pipeline_order,
            "ai.rspamd_bypass_on_reject": rspamd_bypass_on_reject == "on",
        })
        audit.record_changes(username, changes)
        return RedirectResponse(_flash_url("/settings/ai", "saved", "Saved."), status_code=303)

    # ------------------------------------------------------ settings: provider
    def _save_providers(providers: list[dict[str, Any]]) -> None:
        """Persist the whole list. The first save on an upgraded install is what
        moves the legacy single `provider` block into `providers`."""
        SETTINGS.set("providers", providers)

    @app.get("/settings/provider", response_class=HTMLResponse)
    async def provider_page(request: Request):
        username = security.require_admin(request)
        cfg = SETTINGS.all()
        providers = pool.list_providers(cfg)
        return render(request, "provider.html", username, cfg=cfg,
                      providers=[{**redact(p), "label": pool.label(p),
                                  "inflight": pool.ROUTER.inflight(p["id"])} for p in providers],
                      routing_mode=pool.routing_mode(cfg),
                      enabled_count=sum(1 for p in providers if p["enabled"]))

    @app.get("/settings/provider/edit", response_class=HTMLResponse)
    async def provider_edit_page(request: Request, id: str = ""):
        username = security.require_admin(request)
        cfg = SETTINGS.all()
        if id:
            entry = pool.find(cfg, id)
            if entry is None:
                return RedirectResponse(
                    _flash_url("/settings/provider", "error", "provider not found"), status_code=303)
        else:
            entry = pool.normalize({"id": "", "name": "", "type": "anthropic"})
        return render(request, "provider_edit.html", username, cfg=cfg,
                      provider=redact(entry), is_new=not id,
                      routing_mode=pool.routing_mode(cfg))

    @app.post("/settings/provider")
    async def provider_save(request: Request, csrf: str = Form(...),
                            id: str = Form(""), name: str = Form(""),
                            enabled: str = Form("off"),
                            ptype: str = Form(...), model: str = Form(...),
                            base_url: str = Form(""), api_key: str = Form(""),
                            api_key_changed: str = Form("0"),
                            timeout_seconds: int = Form(60), max_tokens: str = Form(""),
                            max_concurrent: int = Form(0),
                            mtls_enabled: str = Form("off"),
                            pfx: UploadFile | None = File(None),
                            pfx_password: str = Form(""),
                            pfx_password_changed: str = Form("0"),
                            skip_verify: str = Form("off"),
                            mtls_clear: str = Form("")):
        username = security.require_admin(request)
        security.check_csrf(username, csrf)
        if ptype not in pool.TYPES:
            raise HTTPException(status_code=400, detail="bad provider type")
        if ptype == "custom" and not base_url.strip():
            raise HTTPException(status_code=400, detail="custom provider requires a base URL")
        # Blank = automatic (see pool.effective_max_tokens).
        max_tokens_value: int | None = None
        if max_tokens.strip():
            try:
                max_tokens_value = max(64, min(128000, int(max_tokens.strip())))
            except ValueError:
                raise HTTPException(status_code=400, detail="max tokens must be a number or blank")

        box = _box()
        providers = pool.list_providers(SETTINGS.all())
        entry = next((p for p in providers if p["id"] == id), None) if id else None
        if id and entry is None:
            raise HTTPException(status_code=400, detail="provider not found")
        if entry is None:
            entry = pool.normalize({"id": pool.new_id()})
            providers.append(entry)

        entry.update({
            "name": name.strip()[:60],
            "enabled": enabled == "on",
            "type": ptype,
            "model": model.strip(),
            "base_url": base_url.strip(),
            "timeout_seconds": max(5, min(600, timeout_seconds)),
            "max_tokens": max_tokens_value,
            "max_concurrent": max(0, min(64, max_concurrent)),
        })
        if not entry["name"]:
            entry["name"] = pool.normalize({"type": ptype})["name"]
        entry["mtls"]["enabled"] = mtls_enabled == "on"
        entry["mtls"]["skip_verify"] = skip_verify == "on"
        if api_key_changed == "1":  # untouched (sentinel still present) -> keep existing
            entry["api_key"] = box.encrypt(api_key.strip()) if api_key.strip() else None

        if mtls_clear == "on":
            entry["mtls"].update({"pfx": None, "pfx_password": None, "enabled": False})
        else:
            if pfx is not None and pfx.filename:
                data = await pfx.read()
                if len(data) > 512 * 1024:
                    raise HTTPException(status_code=400, detail="PFX too large")
                entry["mtls"]["pfx"] = box.encrypt(data)
            if pfx_password_changed == "1":
                entry["mtls"]["pfx_password"] = box.encrypt(pfx_password) if pfx_password else None

        _save_providers(providers)
        audit.record(username, "provider.save", {
            "id": entry["id"], "name": entry["name"], "type": ptype, "model": entry["model"],
            "enabled": entry["enabled"], "new": not id,
            "api_key_changed": api_key_changed == "1"})
        return RedirectResponse(_flash_url("/settings/provider", "saved", "Saved."), status_code=303)

    @app.post("/settings/provider/delete")
    async def provider_delete(request: Request, csrf: str = Form(...), id: str = Form(...)):
        username = security.require_admin(request)
        security.check_csrf(username, csrf)
        providers = pool.list_providers(SETTINGS.all())
        remaining = [p for p in providers if p["id"] != id]
        if len(remaining) == len(providers):
            raise HTTPException(status_code=400, detail="provider not found")
        if not remaining:
            raise HTTPException(status_code=400,
                                detail="cannot delete the only provider; edit it instead")
        _save_providers(remaining)
        audit.record(username, "provider.delete", {"id": id})
        return RedirectResponse(_flash_url("/settings/provider", "saved", "Deleted."), status_code=303)

    @app.post("/settings/provider/move")
    async def provider_move(request: Request, csrf: str = Form(...), id: str = Form(...),
                            direction: str = Form(...)):
        username = security.require_admin(request)
        security.check_csrf(username, csrf)
        providers = pool.list_providers(SETTINGS.all())
        index = next((i for i, p in enumerate(providers) if p["id"] == id), None)
        if index is None or direction not in ("up", "down"):
            raise HTTPException(status_code=400, detail="bad move")
        target = index - 1 if direction == "up" else index + 1
        if 0 <= target < len(providers):
            providers[index], providers[target] = providers[target], providers[index]
            _save_providers(providers)
            audit.record(username, "provider.move", {"id": id, "direction": direction})
        return RedirectResponse("/settings/provider", status_code=303)

    @app.post("/settings/provider/routing")
    async def provider_routing_save(request: Request, csrf: str = Form(...),
                                    mode: str = Form(...)):
        username = security.require_admin(request)
        security.check_csrf(username, csrf)
        if mode not in pool.MODES:
            raise HTTPException(status_code=400, detail="bad routing mode")
        audit.record_changes(username, SETTINGS.update({"provider_routing.mode": mode}))
        return RedirectResponse(_flash_url("/settings/provider", "saved", "Saved."), status_code=303)

    # ------------------------------------------------- settings: failure policy
    @app.get("/settings/failure", response_class=HTMLResponse)
    async def failure_page(request: Request):
        username = security.require_admin(request)
        cfg = SETTINGS.all()
        # Resolved (not raw) so a radio is always pre-selected even when the
        # stored value is null and inherits the legacy ai.failure_mode.
        resolved = {c: failure.resolve(cfg, c) for c in (*failure.CONTROLS, "all_down")}
        return render(request, "failure.html", username, cfg=cfg, resolved=resolved,
                      fail_symbols=cfg["failure_policy"]["antivirus_fail_symbols"])

    @app.post("/settings/failure")
    async def failure_save(request: Request, csrf: str = Form(...),
                           ai: str = Form(failure.DELIVER_TAGGED),
                           rspamd: str = Form(failure.DELIVER_TAGGED),
                           antivirus: str = Form(failure.DELIVER_TAGGED),
                           all_down: str = Form(failure.DELIVER_TAGGED)):
        username = security.require_admin(request)
        security.check_csrf(username, csrf)
        values = {"ai": ai, "rspamd": rspamd, "antivirus": antivirus, "all_down": all_down}
        for key, value in values.items():
            if value not in failure.VALID:
                raise HTTPException(status_code=400, detail=f"bad {key} policy {value!r}")
        changes = SETTINGS.update({f"failure_policy.{k}": v for k, v in values.items()})
        audit.record_changes(username, changes)
        return RedirectResponse(_flash_url("/settings/failure", "saved", "Saved."), status_code=303)

    @app.post("/api/provider/test")
    async def provider_test(request: Request):
        username = security.require_admin(request)
        security.check_csrf_header(username, request)
        try:
            body = await request.json()
        except Exception:  # noqa: BLE001 -- empty body = first enabled provider
            body = {}
        provider_id = str((body or {}).get("id") or "") or None
        audit.record(username, "provider.test", {"id": provider_id})
        return await run_provider_test(provider_id)

    @app.post("/api/provider/models")
    async def provider_models(request: Request):
        from ..providers.anthropic_provider import AnthropicProvider
        from ..providers.base import ProviderSettings
        from ..providers.factory import build_mtls_context
        from ..providers.openai_provider import OpenAIProvider

        username = security.require_admin(request)
        security.check_csrf_header(username, request)
        body = await request.json()
        ptype = str(body.get("ptype", "")).lower()
        base_url = str(body.get("base_url", "")).strip()
        api_key = str(body.get("api_key", "")).strip()
        if ptype not in ("openai", "anthropic", "custom"):
            raise HTTPException(status_code=400, detail="bad provider type")
        if ptype == "custom" and not base_url:
            raise HTTPException(status_code=400, detail="custom provider requires a base_url")

        if base_url and await webtools._resolves_to_unsafe_address(_url_host(base_url)):
            raise HTTPException(status_code=400,
                                detail="base_url resolves to a private/internal address")

        box = _box()
        # The provider being edited ("" while adding a new one: nothing stored yet).
        saved = pool.find(SETTINGS.all(), str(body.get("id") or "")) or {}
        if not api_key:
            # Blank key in the (unsaved) form = use whatever is already stored --
            # but only when the form still points at the endpoint that key was
            # saved for. Otherwise this route decrypts the stored LLM key and
            # sends it as a bearer token to an operator-supplied host.
            same_endpoint = (saved.get("base_url") or "").strip() == base_url
            if (saved.get("type") == ptype and same_endpoint
                    and SecretsBox.is_encrypted(saved.get("api_key"))):
                api_key = box.decrypt_str(saved["api_key"])

        ssl_ctx = None
        mtls_cfg = saved.get("mtls") or {}
        if ptype == "custom" and mtls_cfg.get("enabled") and mtls_cfg.get("pfx"):
            # mTLS is stored (not something the fetch-models form re-uploads),
            # so always apply the currently-saved client cert + skip_verify.
            try:
                ssl_ctx = build_mtls_context(box, mtls_cfg)
            except Exception as exc:  # noqa: BLE001
                raise HTTPException(status_code=400,
                                    detail=f"mTLS setup failed: {type(exc).__name__}: {exc}")

        ps = ProviderSettings(type=ptype, model="", api_key=api_key, base_url=base_url,
                              ssl_context=ssl_ctx)
        provider = AnthropicProvider(ps) if ptype == "anthropic" else OpenAIProvider(ps)
        try:
            models = await provider.list_models()
        except Exception as exc:  # noqa: BLE001 — surfaced to the admin as-is
            raise HTTPException(status_code=502, detail=f"{type(exc).__name__}: {exc}")
        audit.record(username, "provider.models_fetch", {"ptype": ptype, "count": len(models)})
        return {"models": models}

    # ------------------------------------------------------- settings: context
    @app.get("/settings/context", response_class=HTMLResponse)
    async def context_page(request: Request):
        username = security.require_user(request)
        cfg = SETTINGS.all()
        owned = _owned_addresses(username)
        if not _is_admin(username):
            # Non-admins only see/manage per-recipient context for their own
            # addresses; the org-wide context form is hidden in the template.
            per = cfg["context"].get("per_recipient", {}) or {}
            owned_set = {users_store.normalize_address(a) for a in owned}
            cfg["context"]["per_recipient"] = {
                e: t for e, t in per.items()
                if users_store.normalize_address(e) in owned_set
            }
        return render(request, "context.html", username, cfg=cfg, owned_addresses=owned)

    @app.post("/settings/context")
    async def context_save(request: Request, csrf: str = Form(...),
                           organization: str = Form(""), expected_mail: str = Form("")):
        username = security.require_admin(request)
        security.check_csrf(username, csrf)
        changes = SETTINGS.update({
            "context.organization": organization.strip(),
            "context.expected_mail": expected_mail.strip(),
        })
        audit.record_changes(username, changes)
        return RedirectResponse(_flash_url("/settings/context", "saved", "Saved."), status_code=303)

    @app.post("/settings/context/recipient")
    async def context_recipient(request: Request, csrf: str = Form(...),
                                email: str = Form(...), text: str = Form(""),
                                delete: str = Form("")):
        username = security.require_user(request)
        security.check_csrf(username, csrf)
        email_norm = email.strip().lower()
        if not _is_admin(username):
            owned = {users_store.normalize_address(a) for a in _owned_addresses(username)}
            if users_store.normalize_address(email_norm) not in owned:
                raise HTTPException(status_code=403, detail="not one of your addresses")
        per = SETTINGS.get("context.per_recipient", {}) or {}
        if delete == "on":
            per.pop(email_norm, None)
        else:
            per[email_norm] = text.strip()
        changes = SETTINGS.update({"context.per_recipient": per})
        audit.record_changes(username, changes)
        msg = "Recipient removed." if delete == "on" else "Recipient context saved."
        return RedirectResponse(_flash_url("/settings/context", "saved", msg), status_code=303)

    # --------------------------------------------------------- settings: tools
    @app.get("/settings/tools", response_class=HTMLResponse)
    async def tools_page(request: Request):
        username = security.require_admin(request)
        cfg = SETTINGS.all()
        return render(request, "tools.html", username, cfg=cfg, tools=redact(cfg["tools"]))

    @app.post("/settings/tools")
    async def tools_save(request: Request):
        username = security.require_admin(request)
        form = await request.form()
        security.check_csrf(username, str(form.get("csrf", "")))
        box = _box()

        def on(name: str) -> bool:
            return form.get(name) == "on"

        values: dict[str, Any] = {
            "tools.ip_lookup.enabled": on("ip_lookup_enabled"),
            "tools.ip_lookup.non_us_note": on("ip_lookup_non_us"),
            "tools.ip_ownership.enabled": on("ip_ownership_enabled"),
            "tools.ip_ownership.max_ips": int(form.get("ip_ownership_max_ips", 4) or 4),
            "tools.domain_age.enabled": on("domain_age_enabled"),
            "tools.domain_age.young_domain_days": int(form.get("young_domain_days", 90) or 90),
            "tools.dns_verify.enabled": on("dns_verify_enabled"),
            "tools.web_search.enabled": on("web_search_enabled"),
            "tools.web_search.backend": str(form.get("web_search_backend", "brave")),
            "tools.web_search.endpoint": str(form.get("web_search_endpoint", "")).strip(),
            "tools.web_fetch.enabled": on("web_fetch_enabled"),
            "tools.web_fetch.backend": str(form.get("web_fetch_backend", "curl")),
            "tools.web_fetch.endpoint": str(form.get("web_fetch_endpoint", "")).strip(),
            "tools.shared_provider_check.enabled": on("shared_provider_enabled"),
            "tools.unifi_block.enabled": on("unifi_enabled"),
            "tools.unifi_block.policy": ("auto" if form.get("unifi_policy") == "auto" else "suggest"),
            "tools.unifi_block.url": str(form.get("unifi_url", "")).strip(),
            "tools.unifi_block.network_list": str(form.get("unifi_network_list", "spamallam-blocked")).strip(),
            "tools.unifi_block.site": str(form.get("unifi_site", "default")).strip() or "default",
            "tools.unifi_block.max_prefix": max(16, min(32, int(form.get("unifi_max_prefix", 24) or 24))),
            "tools.unifi_block.skip_verify": on("unifi_skip_verify"),
        }
        ws_key = str(form.get("web_search_api_key", "")).strip()
        if ws_key:
            values["tools.web_search.api_key"] = box.encrypt(ws_key)
        unifi_key = str(form.get("unifi_api_key", "")).strip()
        if unifi_key:
            values["tools.unifi_block.api_key"] = box.encrypt(unifi_key)

        changes = SETTINGS.update(values)
        audit.record_changes(username, changes)
        return RedirectResponse(_flash_url("/settings/tools", "saved", "Saved."), status_code=303)

    # ----------------------------------------------------- settings: overrides
    @app.get("/settings/overrides", response_class=HTMLResponse)
    async def overrides_page(request: Request):
        username = security.require_admin(request)
        return render(request, "overrides.html", username, cfg=SETTINGS.all())

    @app.post("/settings/overrides")
    async def overrides_save(request: Request, csrf: str = Form(...),
                             whitelist_domains: str = Form(""),
                             whitelist_recipients: str = Form(""),
                             blocklist_domains: str = Form(""),
                             require_auth_for_whitelist: str = Form("")):
        username = security.require_admin(request)
        security.check_csrf(username, csrf)

        def lines(text: str) -> list[str]:
            return sorted({l.strip().lower() for l in text.splitlines() if l.strip()})

        changes = SETTINGS.update({
            "overrides.whitelist_domains": lines(whitelist_domains),
            "overrides.whitelist_recipients": lines(whitelist_recipients),
            "overrides.blocklist_domains": lines(blocklist_domains),
            "overrides.require_auth_for_whitelist": require_auth_for_whitelist == "on",
        })
        audit.record_changes(username, changes)
        return RedirectResponse(_flash_url("/settings/overrides", "saved", "Saved."), status_code=303)

    # ------------------------------------------------------- settings: marking
    @app.get("/settings/marking", response_class=HTMLResponse)
    async def marking_page(request: Request):
        username = security.require_admin(request)
        return render(request, "marking.html", username, cfg=SETTINGS.all())

    @app.post("/settings/marking")
    async def marking_save(request: Request, csrf: str = Form(...),
                           enabled: str = Form(""),
                           trigger_spam: str = Form(""),
                           trigger_phishing: str = Form(""),
                           trigger_malicious: str = Form(""),
                           banner_template: str = Form(""),
                           convert_plaintext_to_html: str = Form(""),
                           break_images_scope: str = Form("off"),
                           footer_template: str = Form(""),
                           trigger_on_rspamd_spam: str = Form("")):
        username = security.require_admin(request)
        security.check_csrf(username, csrf)

        triggers = []
        if trigger_spam == "on":
            triggers.append("SPAM")
        if trigger_phishing == "on":
            triggers.append("PHISHING")
        if trigger_malicious == "on":
            triggers.append("MALICIOUS")
        if break_images_scope not in ("off", "spam_only", "all_mail"):
            break_images_scope = "off"

        changes = SETTINGS.update({
            "marking.enabled": enabled == "on",
            "marking.trigger_verdicts": triggers,
            "marking.banner_template": banner_template,
            "marking.convert_plaintext_to_html": convert_plaintext_to_html == "on",
            "marking.break_images.scope": break_images_scope,
            "marking.footer_template": footer_template,
            "marking.trigger_on_rspamd_spam": trigger_on_rspamd_spam == "on",
        })
        audit.record_changes(username, changes)
        return RedirectResponse(_flash_url("/settings/marking", "saved", "Saved."), status_code=303)

    # ------------------------------------------------ settings: classification
    @app.get("/settings/classification", response_class=HTMLResponse)
    async def classification_page(request: Request):
        username = security.require_admin(request)
        return render(request, "classification.html", username, cfg=SETTINGS.all())

    @app.post("/settings/classification")
    async def classification_save(request: Request, csrf: str = Form(...),
                                  enabled: str = Form(""), placement: str = Form("header")):
        username = security.require_admin(request)
        security.check_csrf(username, csrf)
        if placement not in ("header", "footer", "both"):
            placement = "header"
        changes = SETTINGS.update({
            "classification.enabled": enabled == "on",
            "classification.placement": placement,
        })
        audit.record_changes(username, changes)
        return RedirectResponse(_flash_url("/settings/classification", "saved", "Saved."), status_code=303)

    @app.post("/settings/classification/label")
    async def classification_label(request: Request, csrf: str = Form(...),
                                   key: str = Form(...), name: str = Form(""),
                                   description: str = Form(""), label_enabled: str = Form(""),
                                   delete: str = Form("")):
        username = security.require_admin(request)
        security.check_csrf(username, csrf)
        key = key.strip().lower()
        labels = [dict(l) for l in SETTINGS.get("classification.labels", [])]
        labels = [l for l in labels if l["key"] != key]
        if delete != "on" and key:
            labels.append({
                "key": key,
                "name": name.strip() or key,
                "description": description.strip(),
                "enabled": label_enabled == "on",
            })
        labels.sort(key=lambda l: l["key"])
        changes = SETTINGS.update({"classification.labels": labels})
        audit.record_changes(username, changes)
        msg = "Label removed." if delete == "on" else "Label saved."
        return RedirectResponse(_flash_url("/settings/classification", "saved", msg), status_code=303)

    # -------------------------------------------------------------- test message
    @app.get("/test", response_class=HTMLResponse)
    async def test_page(request: Request):
        username = security.require_admin(request)
        return render(request, "test.html", username)

    @app.post("/api/test/message")
    async def test_message(request: Request, csrf: str = Form(...),
                           raw_text: str = Form(""), envelope_from: str = Form(""),
                           rcpt_tos: str = Form(""), client_ip: str = Form(""),
                           client_helo: str = Form(""),
                           eml: UploadFile | None = File(None)):
        from ..pipeline.analyzer import process_test

        username = security.require_admin(request)
        security.check_csrf(username, csrf)

        if eml is not None and eml.filename:
            data = await eml.read()
        else:
            data = raw_text.encode("utf-8")
        if not data.strip():
            raise HTTPException(status_code=400, detail="paste an e-mail or upload a .eml file")
        if len(data) > 10 * 1024 * 1024:
            raise HTTPException(status_code=400, detail="message too large (10 MiB limit)")

        rcpts = [r.strip() for r in rcpt_tos.split(",") if r.strip()] or ["test@example.com"]
        client = {"addr": client_ip.strip() or "203.0.113.10", "helo": client_helo.strip(), "name": ""}
        result = await process_test(data, envelope_from.strip() or "test@example.com", rcpts, client)
        audit.record(username, "test.message",
                     {"envelope_from": envelope_from, "action": result["action"]})
        return result

    # ------------------------------------------------------------------- logs
    @app.get("/logs", response_class=HTMLResponse)
    async def logs_page(request: Request, day: str = "", q: str = ""):
        username = security.require_admin(request)
        traces = tracelog.read_recent(limit=200, day=day or None)
        if q:
            needle = q.lower()
            traces = [t for t in traces if needle in json.dumps(t).lower()]
        return render(request, "logs.html", username, traces=traces, day=day, q=q,
                      retention=SETTINGS.get("logging.retention_days"))

    _DAY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
    _TRACE_ID_RE = re.compile(r"^[0-9a-f]{1,32}$")

    @app.get("/logs/raw/{day}/{trace_id}")
    async def logs_raw(request: Request, day: str, trace_id: str):
        username = security.require_admin(request)
        if not _DAY_RE.match(day) or not _TRACE_ID_RE.match(trace_id):
            raise HTTPException(status_code=400, detail="bad id")
        data = rawlog.read(trace_id, day)
        if data is None:
            raise HTTPException(status_code=404, detail="not found")
        audit.record(username, "logs.raw_download", {"id": trace_id, "day": day})
        # Forced download, never rendered inline: this is a dropped phishing/
        # malicious message and may still contain live links/tracking pixels
        # in its text/html part.
        return Response(
            content=data,
            media_type="application/octet-stream",
            headers={"Content-Disposition": f'attachment; filename="dropped-{trace_id}.eml"'},
        )

    @app.post("/settings/logging")
    async def logging_save(request: Request, csrf: str = Form(...),
                           retention_days: int = Form(30), log_prompts: str = Form("off")):
        username = security.require_admin(request)
        security.check_csrf(username, csrf)
        changes = SETTINGS.update({
            "logging.retention_days": max(1, min(3650, retention_days)),
            "logging.log_prompts": log_prompts == "on",
        })
        audit.record_changes(username, changes)
        return RedirectResponse(_flash_url("/logs", "saved", "Saved."), status_code=303)

    @app.get("/logs/audit", response_class=HTMLResponse)
    async def audit_page(request: Request):
        username = security.require_admin(request)
        return render(request, "audit.html", username, entries=audit.tail())

    @app.get("/logs/blocks", response_class=HTMLResponse)
    async def blocks_page(request: Request):
        username = security.require_admin(request)
        return render(request, "blocks.html", username, suggestions=read_suggestions())

    # ------------------------------------------------------------- quarantine
    def _load_entry_for_action(request: Request, day: str, entry_id: str):
        """Shared guard for preview/release/delete: auth, id validation, and
        the per-user visibility check. Returns (username, entry_meta)."""
        username = security.require_user(request)
        if not _DAY_RE.match(day) or not _TRACE_ID_RE.match(entry_id):
            raise HTTPException(status_code=400, detail="bad id")
        entry = quarantine.get_meta(entry_id, day)
        if entry is None:
            raise HTTPException(status_code=404, detail="not in quarantine")
        if not _can_see_entry(username, entry):
            raise HTTPException(status_code=403, detail="not your message")
        return username, entry

    @app.get("/quarantine", response_class=HTMLResponse)
    async def quarantine_page(request: Request, q: str = "", day: str = "", show: str = ""):
        username = security.require_user(request)
        if day and not _DAY_RE.match(day):
            raise HTTPException(status_code=400, detail="bad day")
        is_admin = _is_admin(username)
        show_all = is_admin and show == "all"
        entries = quarantine.list_entries(
            limit=1000, day=day or None, include_tombstones=show_all
        )
        if not is_admin:
            # Resolve the user once rather than per entry: _can_see_entry re-reads
            # and re-parses users.yml on every call, under a global lock, on the
            # event loop shared with the SMTP filter.
            user = users_store.get_user(username)
            visible = []
            for e in entries:
                owned = users_store.owned_recipients(user, e.get("rcpt_tos", []))
                if owned:
                    # What Release will actually deliver to (see quarantine_release).
                    e["release_rcpts"] = owned
                    visible.append(e)
            entries = visible
        if q:
            needle = q.lower()
            entries = [
                e for e in entries
                if needle in (e.get("subject", "") + " " + e.get("from_header", "")
                              + " " + e.get("envelope_from", "")
                              + " " + " ".join(e.get("rcpt_tos", []))).lower()
            ]
        cfg = SETTINGS.all()
        return render(request, "quarantine.html", username,
                      entries=entries, q=q, day=day, show_all=show_all,
                      quarantine_cfg=cfg["quarantine"])

    @app.get("/quarantine/{day}/{entry_id}/preview", response_class=HTMLResponse)
    async def quarantine_preview(request: Request, day: str, entry_id: str):
        username, entry = _load_entry_for_action(request, day, entry_id)
        raw = quarantine.get_original(entry_id, day)
        if raw is None:
            raise HTTPException(status_code=404, detail="message body no longer available")
        # Reading a quarantined body is the most sensitive read in the product;
        # without this the audit trail covers mutations only.
        audit.record(username, "quarantine.preview", {
            "id": entry_id, "day": day, "envelope_from": entry.get("envelope_from", ""),
        })
        # Its own locked-down policy (middleware uses setdefault, so these win):
        # no script, no network, safe to render attacker HTML in a sandboxed,
        # same-origin iframe.
        return HTMLResponse(
            sanitize.preview_document(raw),
            headers={
                "Content-Security-Policy": (
                    "default-src 'none'; img-src data:; style-src 'unsafe-inline'; font-src data:"
                ),
                "X-Frame-Options": "SAMEORIGIN",
                "Referrer-Policy": "no-referrer",
            },
        )

    @app.post("/quarantine/release")
    async def quarantine_release(request: Request, csrf: str = Form(...),
                                 entry_id: str = Form(...), day: str = Form(...),
                                 whitelist_sender: str = Form("")):
        username, entry = _load_entry_for_action(request, day, entry_id)
        security.check_csrf(username, csrf)
        is_admin = _is_admin(username)
        raw = quarantine.get_original(entry_id, day)
        if raw is None:
            raise HTTPException(status_code=404, detail="message body no longer available")

        # A non-admin may see a multi-recipient message because ONE of its
        # recipients is theirs; releasing it must not deliver to the others.
        # Without this, any user could push attacker-authored mail the gateway
        # already classified as malicious into a co-recipient's mailbox.
        all_rcpts = entry.get("rcpt_tos") or []
        rcpts = all_rcpts if is_admin else users_store.owned_recipients(
            users_store.get_user(username), all_rcpts
        )
        if not rcpts:
            raise HTTPException(status_code=400, detail="no recipients recorded for this message")
        mail_from = entry.get("envelope_from") or ""
        released_note = " ".join(
            f"by {username}; original-verdict={entry.get('ai_verdict', '')}; "
            f"reason={entry.get('drop_reason', '')}".split()
        )[:900]
        stamped = hdr.prepend_headers(raw, [("X-SpamAllam-Released", released_note)])
        try:
            await asyncio.get_running_loop().run_in_executor(
                None, reinject, mail_from, list(rcpts), stamped
            )
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(status_code=502, detail=f"re-injection failed: {exc}")

        quarantine.mark(entry_id, day, quarantine.STATUS_RELEASED, username)

        wl_added = ""
        # overrides.whitelist_domains is GLOBAL and a total filter override (it
        # suppresses the AI drop, the rspamd reject and therefore ClamAV), so it
        # stays admin-only here exactly as it is on /settings/overrides.
        if whitelist_sender == "on" and is_admin:
            from ..pipeline.overrides import _domain_of
            dom = _domain_of(mail_from) or _domain_of(entry.get("from_header", ""))
            if dom:
                current = SETTINGS.get("overrides.whitelist_domains", []) or []
                merged = sorted({*(d.lower().strip() for d in current), dom})
                if merged != sorted(current):
                    changes = SETTINGS.update({"overrides.whitelist_domains": merged})
                    audit.record_changes(username, changes)
                wl_added = dom

        audit.record(username, "quarantine.release", {
            "id": entry_id, "day": day, "envelope_from": mail_from,
            "rcpt_tos": rcpts, "whitelisted_domain": wl_added,
        })
        msg = "Message released for delivery."
        if wl_added:
            msg += f" Whitelisted {wl_added}."
        return RedirectResponse(_flash_url("/quarantine", "saved", msg), status_code=303)

    @app.post("/quarantine/delete")
    async def quarantine_delete(request: Request, csrf: str = Form(...),
                                entry_id: str = Form(...), day: str = Form(...)):
        username, entry = _load_entry_for_action(request, day, entry_id)
        security.check_csrf(username, csrf)
        quarantine.mark(entry_id, day, quarantine.STATUS_DELETED, username)
        audit.record(username, "quarantine.delete", {
            "id": entry_id, "day": day, "envelope_from": entry.get("envelope_from", ""),
        })
        return RedirectResponse(
            _flash_url("/quarantine", "saved", "Message permanently deleted."), status_code=303)

    @app.post("/settings/quarantine")
    async def quarantine_settings_save(request: Request, csrf: str = Form(...),
                                       enabled: str = Form("off"),
                                       retention_days: int = Form(90)):
        username = security.require_admin(request)
        security.check_csrf(username, csrf)
        changes = SETTINGS.update({
            "quarantine.enabled": enabled == "on",
            "quarantine.retention_days": max(1, min(3650, retention_days)),
        })
        audit.record_changes(username, changes)
        return RedirectResponse(_flash_url("/quarantine", "saved", "Saved."), status_code=303)

    # ------------------------------------------------------------------ users
    @app.get("/users", response_class=HTMLResponse)
    async def users_page(request: Request, invite_token: str = ""):
        username = security.require_user(request)
        all_users = users_store.all_users()
        # A non-admin only manages their own account here (passkeys) — no roster.
        users = all_users if _is_admin(username) else {
            k: v for k, v in all_users.items() if k == username
        }
        return render(request, "users.html", username,
                      users=users, invite_token=invite_token,
                      timezones=timezones.TIMEZONES,
                      my_timezone=users_store.get_timezone(username),
                      invite_url=ENV.admin_external_url(f"/setup?token={invite_token}") if invite_token else "")

    @app.post("/users/timezone")
    async def users_timezone(request: Request, csrf: str = Form(...),
                             timezone_name: str = Form(...)):
        username = security.require_user(request)
        security.check_csrf(username, csrf)
        if not timezones.is_valid(timezone_name):
            raise HTTPException(status_code=400, detail="unknown time zone")
        if users_store.set_timezone(username, timezone_name):
            audit.record(username, "user.timezone", {"timezone": timezone_name})
        return RedirectResponse(_flash_url("/users", "saved", "Time zone saved."), status_code=303)

    @app.post("/users/invite")
    async def users_invite(request: Request, csrf: str = Form(...),
                           new_username: str = Form(...), is_admin: str = Form("off"),
                           addresses: str = Form("")):
        username = security.require_admin(request)
        security.check_csrf(username, csrf)
        addr_list = [a.strip() for a in addresses.splitlines() if a.strip()]
        token = users_store.create_token(
            new_username.strip().lower() or None, is_admin == "on", addr_list)
        audit.record(username, "user.invite",
                     {"username": new_username, "is_admin": is_admin == "on",
                      "addresses": users_store.normalize_addresses(addr_list)})
        url = _flash_url(f"/users?invite_token={token}", "saved", "Invite link created.")
        return RedirectResponse(url, status_code=303)

    @app.post("/users/addresses")
    async def users_addresses(request: Request, csrf: str = Form(...),
                              target: str = Form(...), addresses: str = Form("")):
        username = security.require_admin(request)
        security.check_csrf(username, csrf)
        if users_store.get_user(target) is None:
            raise HTTPException(status_code=404, detail="no such user")
        addr_list = [a.strip() for a in addresses.splitlines() if a.strip()]
        users_store.set_addresses(target, addr_list)
        audit.record(username, "user.addresses",
                     {"username": target, "addresses": users_store.normalize_addresses(addr_list)})
        return RedirectResponse(_flash_url("/users", "saved", "Addresses updated."), status_code=303)

    @app.post("/users/delete")
    async def users_delete(request: Request, csrf: str = Form(...), target: str = Form(...)):
        username = security.require_admin(request)
        security.check_csrf(username, csrf)
        if target == username:
            raise HTTPException(status_code=400, detail="cannot delete yourself")
        if users_store.delete_user(target):
            audit.record(username, "user.delete", {"username": target})
        return RedirectResponse(_flash_url("/users", "saved", "User deleted."), status_code=303)

    @app.post("/api/passkey/options")
    async def passkey_options(request: Request):
        username = security.require_user(request)
        security.check_csrf_header(username, request)
        options, sealed = webauthn_flow.registration_options(username)
        return {"options": json.loads(options), "sealed": sealed}

    @app.post("/api/passkey/verify")
    async def passkey_verify(request: Request):
        username = security.require_user(request)
        security.check_csrf_header(username, request)
        body = await request.json()
        webauthn_flow.verify_registration(request, username, body,
                                          body.get("label", "passkey"))
        audit.record(username, "user.passkey_added", {"label": body.get("label", "")})
        return {"ok": True}

    @app.post("/users/passkey/delete")
    async def passkey_delete(request: Request, csrf: str = Form(...),
                             cred_id: str = Form(...)):
        username = security.require_user(request)
        security.check_csrf(username, csrf)
        user = users_store.get_user(username) or {}
        if len(user.get("credentials", [])) <= 1:
            raise HTTPException(status_code=400,
                                detail="cannot remove your last passkey — add another first")
        if users_store.remove_credential(username, cred_id):
            audit.record(username, "user.passkey_removed", {"credential": cred_id[:16]})
        return RedirectResponse(_flash_url("/users", "saved", "Passkey removed."), status_code=303)

    return app
