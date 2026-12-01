import time

import jwt
import pytest

from app.config import ConfigError, Settings
from conftest import ADMIN_PW, ATTACKER, login


def test_health(client):
    assert client.get("/health").json() == {"status": "ok"}


def test_no_default_users(tmp_path):
    from app.db import Database
    from app.main import _bootstrap_admin
    s = Settings(); s.db_path = tmp_path / "d.sqlite"; s.bootstrap_admin_user = ""
    db = Database(s.db_path)
    _bootstrap_admin(s, db)
    assert db.count_users() == 0  # old code silently created admin/adminpass


def test_login_and_me(client):
    h = login(client)
    assert client.get("/auth/me", headers=h).json() == {"username": "admin", "role": "admin"}


def test_bad_password_and_unknown_user(client):
    assert client.post("/auth/login", json={"username": "admin", "password": "nope"}).status_code == 401
    assert client.post("/auth/login", json={"username": "ghost", "password": "nope"}).status_code == 401


def test_login_rate_limited(client):
    for _ in range(3):
        client.post("/auth/login", json={"username": "admin", "password": "wrong"})
    r = client.post("/auth/login", json={"username": "admin", "password": ADMIN_PW})
    assert r.status_code == 429


def test_requires_auth(client):
    for path in ["/api/alerts", "/api/stats", "/api/proposals", "/api/config", "/auth/me"]:
        assert client.get(path).status_code == 401, path
    assert client.post("/api/simulate", json={}).status_code == 401
    assert client.post("/api/proposals", json={"address": ATTACKER}).status_code == 401


def test_expired_and_forged_tokens(client, settings):
    expired = jwt.encode({"sub": "admin", "role": "admin", "exp": int(time.time()) - 10}, settings.jwt_secret, "HS256")
    forged = jwt.encode({"sub": "admin", "role": "admin", "exp": int(time.time()) + 600}, "wrong-secret" * 4, "HS256")
    for t in (expired, forged, "garbage"):
        assert client.get("/auth/me", headers={"Authorization": f"Bearer {t}"}).status_code == 401


def test_role_enforcement(client):
    admin = login(client)
    r = client.post("/api/users", json={"username": "vic", "password": "viewer-password-1", "role": "viewer"}, headers=admin)
    assert r.status_code == 201
    viewer = login(client, "vic", "viewer-password-1")
    assert client.get("/api/alerts", headers=viewer).status_code == 200
    assert client.post("/api/proposals", json={"address": ATTACKER}, headers=viewer).status_code == 403
    assert client.get("/api/users", headers=viewer).status_code == 403
    assert client.post("/api/simulate", json={}, headers=viewer).status_code == 403


def test_weak_password_rejected(client):
    r = client.post("/api/users", json={"username": "bob", "password": "short", "role": "viewer"}, headers=login(client))
    assert r.status_code == 422


def test_manual_ban_proposal_and_dedupe(client, chain):
    h = login(client)
    r = client.post("/api/proposals", json={"action": "ban", "address": ATTACKER.upper().replace("0X", "0x")}, headers=h)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "submitted"
    # operator auto-confirmed (1 of 2) -> not executed yet
    assert chain.proposals[0].confirmations == 1 and not chain.proposals[0].executed
    r2 = client.post("/api/proposals", json={"action": "ban", "address": ATTACKER}, headers=h)
    assert r2.json()["status"] == "exists"
    props = client.get("/api/proposals", headers=h).json()
    assert len(props) == 1 and props[0]["action"] == "ban"


def test_invalid_address(client):
    r = client.post("/api/proposals", json={"address": "0x123"}, headers=login(client))
    assert r.status_code == 422


def test_simulation_disabled_by_default(client):
    assert client.post("/api/simulate", json={"type": "approval_drain"}, headers=login(client)).status_code == 403


def test_security_headers(client):
    r = client.get("/health")
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"


@pytest.mark.parametrize("field,value", [("jwt_secret", ""), ("jwt_secret", "short"), ("threshold", 1.5), ("review_threshold", 0.0),
                                         ("mempool_source", "x")])
def test_config_validation(field, value):
    s = Settings(); s.app_env = "production"; s.jwt_secret = "y" * 40
    setattr(s, field, value)
    with pytest.raises(ConfigError):
        s.validate()


def test_dev_generates_ephemeral_secret():
    s = Settings(); s.app_env = "development"; s.jwt_secret = ""
    s.validate()
    assert len(s.jwt_secret) >= 32


def test_demo_login_disabled_by_default(client):
    assert client.get("/auth/options").json() == {"demo": False}
    assert client.post("/auth/demo").status_code == 404


def test_demo_mode(settings, chain, scorer):
    from fastapi.testclient import TestClient
    from app.main import create_app
    settings.demo_mode = True
    with TestClient(create_app(settings, chain=chain, scorer=scorer, start_monitor=False)) as c:
        assert c.get("/auth/options").json() == {"demo": True}
        r = c.post("/auth/demo")
        assert r.status_code == 200 and r.json()["role"] == "operator"
        h = {"Authorization": f"Bearer {r.json()['token']}"}
        assert c.get("/auth/me", headers=h).json()["username"] == "demo"
        assert c.get("/api/users", headers=h).status_code == 403          # no user management
        assert c.post("/api/proposals", json={"address": ATTACKER}, headers=h).status_code == 200
        # simulation reaches the local-chain/keys check (not the role check) for demo users
        assert c.post("/api/simulate", json={}, headers=h).json()["detail"].startswith("simulation disabled")


def test_serves_static_ui(settings, chain, scorer, tmp_path):
    from fastapi.testclient import TestClient
    from app.main import create_app
    (tmp_path / "ui").mkdir()
    (tmp_path / "ui" / "index.html").write_text("<h1>ui</h1>")
    settings.static_dir = str(tmp_path / "ui")
    with TestClient(create_app(settings, chain=chain, scorer=scorer, start_monitor=False)) as c:
        assert "<h1>ui</h1>" in c.get("/").text
        assert c.get("/health").json() == {"status": "ok"}           # API routes still win
