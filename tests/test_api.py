from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from client.main import SecureClient
from cryptolib import sign
from server import app as server


@pytest.fixture
def http():
    server.sessions.clear()
    with TestClient(server.app) as client:
        yield client


def test_ten_key_pairs_on_start(http):
    assert len(server.rsa_keys) >= 10


def test_generate_and_get_public_key(http):
    key_id = http.post("/api/crypto-keys/generate/rsa-keys").json()["id"]
    response = http.get(f"/api/crypto-keys/rsa-public-key/{key_id}")
    assert response.status_code == 200
    assert response.json()["publicKey"] == server.rsa_keys[key_id].public_key


def test_unknown_public_key_is_404(http):
    assert http.get("/api/crypto-keys/rsa-public-key/99999").status_code == 404


def test_full_secure_exchange(http):
    client = SecureClient(http)
    reply = client.send("Hello")
    assert reply.startswith("Hello. Received: ")
    assert client.session.session_id in server.sessions


def test_expired_session_returns_440_and_client_recovers(http):
    client = SecureClient(http)
    client.send("first")
    old_id = client.session.session_id
    server.sessions[old_id].expired_at -= timedelta(hours=1)
    assert client._post_message("direct").status_code == 440
    assert client.send("second").startswith("second. Received: ")
    assert client.session.session_id != old_id


def test_tampered_message_is_rejected(http):
    client = SecureClient(http)
    session = client.open_session()
    body = {"data": client.aes.encrypt(session.aes_key, "pay 1000"), "hash": sign(session.aes_key.key, "pay 10")}
    response = http.post("/api/messages", json=body, headers={"x-session-id": session.session_id})
    assert response.status_code == 400


def test_sessions_endpoint_shows_state(http):
    client = SecureClient(http)
    client.send("a")
    expired_id = client.session.session_id
    server.sessions[expired_id].expired_at -= timedelta(hours=1)
    client.open_session()
    states = {s["sessionId"]: s["state"] for s in http.get("/api/sessions").json()}
    assert states[expired_id] == "invalid"
    assert states[client.session.session_id] == "valid"


def test_openapi_is_published(http):
    assert "/api/messages" in http.get("/openapi.json").json()["paths"]
