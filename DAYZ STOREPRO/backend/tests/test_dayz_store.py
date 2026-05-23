"""DayZ Store PRO — Backend integration tests (auth + content CRUD)."""
import os
import copy
import pytest
import requests

BASE_URL = os.environ["REACT_APP_BACKEND_URL"].rstrip("/") if os.environ.get("REACT_APP_BACKEND_URL") else None
if not BASE_URL:
    # Fallback: read frontend .env
    from pathlib import Path
    env_file = Path("/app/frontend/.env")
    for line in env_file.read_text().splitlines():
        if line.startswith("REACT_APP_BACKEND_URL="):
            BASE_URL = line.split("=", 1)[1].strip().rstrip("/")
            break

API = f"{BASE_URL}/api"


@pytest.fixture(scope="module")
def client():
    s = requests.Session()
    s.headers.update({"Content-Type": "application/json"})
    return s


@pytest.fixture(scope="module")
def token(client):
    r = client.post(f"{API}/auth/login", json={"username": "admin", "password": "dayz2026"})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


@pytest.fixture(scope="module")
def auth_client(client, token):
    s = requests.Session()
    s.headers.update({"Content-Type": "application/json", "Authorization": f"Bearer {token}"})
    return s


# ---- Health ----
def test_root(client):
    r = client.get(f"{API}/")
    assert r.status_code == 200
    data = r.json()
    assert data.get("status") == "ok"


# ---- Auth ----
def test_login_success(client):
    r = client.post(f"{API}/auth/login", json={"username": "admin", "password": "dayz2026"})
    assert r.status_code == 200
    data = r.json()
    assert "access_token" in data and isinstance(data["access_token"], str) and len(data["access_token"]) > 20
    assert data.get("token_type") == "bearer"


def test_login_wrong_password(client):
    r = client.post(f"{API}/auth/login", json={"username": "admin", "password": "wrong"})
    assert r.status_code == 401


def test_login_wrong_user(client):
    r = client.post(f"{API}/auth/login", json={"username": "ghost", "password": "dayz2026"})
    assert r.status_code == 401


def test_me_with_token(auth_client):
    r = auth_client.get(f"{API}/auth/me")
    assert r.status_code == 200
    data = r.json()
    assert data.get("username") == "admin"
    assert data.get("role") == "admin"


def test_me_without_token(client):
    r = client.get(f"{API}/auth/me")
    assert r.status_code == 401


def test_me_invalid_token():
    r = requests.get(f"{API}/auth/me", headers={"Authorization": "Bearer notavalidtoken"})
    assert r.status_code == 401


# ---- Content ----
def test_get_content_public(client):
    r = client.get(f"{API}/content")
    assert r.status_code == 200
    data = r.json()
    for key in ["discord_url", "hero", "stats", "categories", "testimonials", "faq"]:
        assert key in data, f"missing {key}"
    assert isinstance(data["categories"], list) and len(data["categories"]) > 0
    assert isinstance(data["stats"], list)
    assert isinstance(data["testimonials"], list)
    assert isinstance(data["faq"], list)
    # discord default
    assert data["discord_url"].startswith("https://discord.gg/")


def test_put_content_requires_auth(client):
    r = client.put(f"{API}/content", json={
        "discord_url": "x", "hero": {}, "stats": [], "categories": [], "testimonials": [], "faq": [],
    })
    assert r.status_code in (401, 403)


def test_put_content_updates_and_persists(client, auth_client):
    # GET current
    current = client.get(f"{API}/content").json()
    modified = copy.deepcopy(current)
    original_title = modified["hero"].get("title_line1", "")
    modified["hero"]["title_line1"] = "TEST_DAYZ_TITLE"

    # PUT
    r = auth_client.put(f"{API}/content", json=modified)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body.get("ok") is True
    assert body["content"]["hero"]["title_line1"] == "TEST_DAYZ_TITLE"

    # GET to verify persisted
    after = client.get(f"{API}/content").json()
    assert after["hero"]["title_line1"] == "TEST_DAYZ_TITLE"

    # restore via reset (idempotent cleanup)
    rr = auth_client.post(f"{API}/content/reset")
    assert rr.status_code == 200
    # confirm
    final = client.get(f"{API}/content").json()
    assert final["hero"]["title_line1"] != "TEST_DAYZ_TITLE"


def test_reset_requires_auth(client):
    r = client.post(f"{API}/content/reset")
    assert r.status_code in (401, 403)


def test_reset_restores_default(auth_client, client):
    r = auth_client.post(f"{API}/content/reset")
    assert r.status_code == 200
    data = r.json()
    assert data.get("ok") is True
    # Check discord default URL
    after = client.get(f"{API}/content").json()
    assert after["discord_url"] == "https://discord.gg/2pqxB9XbAT"
