"""Route tests for the multi-provider settings pages."""
import pytest
from starlette.testclient import TestClient

from app.admin import app as admin_app
from app.admin import security
from app.config import ENV
from app.providers import pool
from app.store import users as users_store
from app.store.secrets import SecretsBox
from app.store.settings import SETTINGS


@pytest.fixture
def env():
    for name in ("users.yml", "tokens.yml", "settings.yml"):
        (ENV.data_dir / "config" / name).unlink(missing_ok=True)
    users_store.create_user("adm", "Adm", is_admin=True)
    users_store.create_user("paul", "Paul", is_admin=False, addresses=["paul@test.example"])
    yield TestClient(admin_app.create_app(), follow_redirects=False)
    for name in ("users.yml", "tokens.yml", "settings.yml"):
        (ENV.data_dir / "config" / name).unlink(missing_ok=True)


def _login(client, user):
    client.cookies.set(security.SESSION_COOKIE, security.make_session_cookie(user))
    return security.csrf_token(user)


def _form(csrf, **kw):
    base = {"csrf": csrf, "id": "", "name": "", "enabled": "on", "ptype": "anthropic",
            "model": "claude-haiku-5-5", "base_url": "", "api_key": "", "api_key_changed": "0",
            "timeout_seconds": "60", "max_tokens": "", "max_concurrent": "0"}
    base.update(kw)
    return base


def test_pages_render_for_upgraded_install(env):
    _login(env, "adm")
    r = env.get("/settings/provider")
    assert r.status_code == 200 and "Share the load" in r.text
    assert f"/settings/provider/edit?id={pool.LEGACY_ID}" in r.text
    assert env.get(f"/settings/provider/edit?id={pool.LEGACY_ID}").status_code == 200
    assert env.get("/settings/provider/edit").status_code == 200          # add form
    assert env.get("/settings/provider/edit?id=nope").status_code == 303


def test_edit_legacy_then_add_second_provider(env):
    csrf = _login(env, "adm")
    # editing the legacy entry migrates it into the providers list, keeping its id
    r = env.post("/settings/provider", data=_form(csrf, id=pool.LEGACY_ID, name="Claude",
                                                  api_key="sk-test", api_key_changed="1"))
    assert r.status_code == 303
    r = env.post("/settings/provider", data=_form(
        csrf, name="Local", ptype="custom", model="llama3", base_url="http://ai.lan:11434/v1",
        max_tokens="2048", max_concurrent="2"))
    assert r.status_code == 303

    providers = pool.list_providers(SETTINGS.all())
    assert [p["name"] for p in providers] == ["Claude", "Local"]
    claude, local = providers
    assert claude["id"] == pool.LEGACY_ID and claude["max_tokens"] is None
    assert SecretsBox.is_encrypted(claude["api_key"])
    assert SecretsBox(ENV.secrets_key).decrypt_str(claude["api_key"]) == "sk-test"
    assert local["max_tokens"] == 2048 and local["max_concurrent"] == 2 and local["id"]

    # the key is never rendered back
    page = env.get(f"/settings/provider/edit?id={pool.LEGACY_ID}").text
    assert "sk-test" not in page and "__SA_SECRET_UNCHANGED__" in page

    # saving again without touching the key keeps it
    env.post("/settings/provider", data=_form(csrf, id=pool.LEGACY_ID, name="Claude 2"))
    again = pool.find(SETTINGS.all(), pool.LEGACY_ID)
    assert again["name"] == "Claude 2"
    assert SecretsBox(ENV.secrets_key).decrypt_str(again["api_key"]) == "sk-test"


def test_move_delete_and_routing(env):
    csrf = _login(env, "adm")
    env.post("/settings/provider", data=_form(csrf, id=pool.LEGACY_ID, name="A"))
    env.post("/settings/provider", data=_form(csrf, name="B"))
    b_id = pool.list_providers(SETTINGS.all())[1]["id"]

    env.post("/settings/provider/move", data={"csrf": csrf, "id": b_id, "direction": "up"})
    assert [p["name"] for p in pool.list_providers(SETTINGS.all())] == ["B", "A"]

    r = env.post("/settings/provider/routing", data={"csrf": csrf, "mode": "concurrent"})
    assert r.status_code == 303 and pool.routing_mode(SETTINGS.all()) == "concurrent"
    assert env.post("/settings/provider/routing",
                    data={"csrf": csrf, "mode": "bogus"}).status_code == 400

    env.post("/settings/provider/delete", data={"csrf": csrf, "id": b_id})
    assert [p["name"] for p in pool.list_providers(SETTINGS.all())] == ["A"]
    # the last provider cannot be deleted
    r = env.post("/settings/provider/delete", data={"csrf": csrf, "id": pool.LEGACY_ID})
    assert r.status_code == 400
    assert len(pool.list_providers(SETTINGS.all())) == 1


def test_validation_and_access_control(env):
    csrf = _login(env, "adm")
    assert env.post("/settings/provider", data=_form(csrf, ptype="custom", base_url="")).status_code == 400
    assert env.post("/settings/provider", data=_form(csrf, max_tokens="lots")).status_code == 400
    assert env.post("/settings/provider", data=_form(csrf, id="nope")).status_code == 400
    assert env.post("/settings/provider", data=_form("wrong")).status_code in (400, 403)

    csrf_user = _login(env, "paul")
    assert env.get("/settings/provider").status_code in (303, 403)
    assert env.post("/settings/provider", data=_form(csrf_user)).status_code in (303, 403)
    assert env.post("/settings/provider/delete",
                    data={"csrf": csrf_user, "id": pool.LEGACY_ID}).status_code in (303, 403)
