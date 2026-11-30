"""End-to-end OAuth flow with an OIDC upstream (Authentik-like), all in-process.

MCP client registers (DCR) → /authorize → redirect to the provider → provider
calls back /oauth/callback → MCP auth code → /token (PKCE) → /mcp with the JWT.
The provider's HTTP endpoints (discovery, token, userinfo) are an httpx.MockTransport.
"""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
from urllib.parse import parse_qs, urlparse

import pytest
from fastapi import FastAPI
from starlette.testclient import TestClient

from atlas_mcp_auth import MCPAuthConfig, setup_mcp_auth

from tests.unit.test_upstream import DISCOVERY, ISSUER, oidc_transport

BASE = "https://mcp.example.com"
CLIENT_REDIRECT = "https://claude.ai/api/mcp/auth_callback"


async def _echo_mcp(scope, receive, send):
    if scope["type"] != "http":
        return
    body = json.dumps({"mcp_user": scope.get("mcp_user")}).encode()
    await send({"type": "http.response.start", "status": 200,
                "headers": [[b"content-type", b"application/json"]]})
    await send({"type": "http.response.body", "body": body})


def _app(tmp_path, email: str, allowed_domain) -> TestClient:
    cfg = MCPAuthConfig(
        base_url=BASE,
        allowed_domain=allowed_domain,
        oidc_issuer=ISSUER,
        oidc_client_id="cid",
        oidc_client_secret="csecret",
        jwt_secret="j" * 32,
        db_path=tmp_path / "oauth.db",
    )
    setup = setup_mcp_auth(_echo_mcp, cfg)
    setup.oauth_provider.upstream._transport = oidc_transport(email=email)
    app = FastAPI()
    setup.apply(app)
    return TestClient(app, base_url=BASE, follow_redirects=False)


def _pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


def _login(client: TestClient) -> tuple[str, str, str, object]:
    """Register + /authorize. Returns (client_id, verifier, upstream_state, provider redirect)."""
    reg = client.post("/register", json={
        "redirect_uris": [CLIENT_REDIRECT],
        "token_endpoint_auth_method": "none",
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "client_name": "test",
    })
    assert reg.status_code == 201, reg.text
    client_id = reg.json()["client_id"]
    verifier, challenge = _pkce()
    resp = client.get("/authorize", params={
        "response_type": "code", "client_id": client_id, "redirect_uri": CLIENT_REDIRECT,
        "code_challenge": challenge, "code_challenge_method": "S256", "state": "client-state",
        "scope": "mcp",
    })
    assert resp.status_code == 302, resp.text
    location = urlparse(resp.headers["location"])
    return client_id, verifier, parse_qs(location.query)["state"][0], location


def test_metadata_and_callback_route(tmp_path):
    with _app(tmp_path, "ana@a.com", None) as client:
        meta = client.get("/.well-known/oauth-authorization-server").json()
        assert meta["authorization_endpoint"] == f"{BASE}/authorize"
        assert "none" in meta["token_endpoint_auth_methods_supported"]
        # Google's callback is not mounted in OIDC mode
        assert client.get("/oauth/google/callback?code=x&state=y").status_code == 404


def test_full_flow(tmp_path):
    with _app(tmp_path, "Ana@B.mx", "a.com,b.mx") as client:
        client_id, verifier, upstream_state, location = _login(client)
        assert f"{location.scheme}://{location.netloc}{location.path}" == DISCOVERY["authorization_endpoint"]
        qs = parse_qs(location.query)
        assert qs["redirect_uri"] == [f"{BASE}/oauth/callback"]
        assert qs["client_id"] == ["cid"]

        back = client.get("/oauth/callback", params={"code": "good", "state": upstream_state})
        assert back.status_code == 302, back.text
        final = urlparse(back.headers["location"])
        assert final.geturl().startswith(CLIENT_REDIRECT)
        fq = parse_qs(final.query)
        assert fq["state"] == ["client-state"]

        tok = client.post("/token", data={
            "grant_type": "authorization_code", "code": fq["code"][0], "client_id": client_id,
            "redirect_uri": CLIENT_REDIRECT, "code_verifier": verifier,
        })
        assert tok.status_code == 200, tok.text
        access = tok.json()["access_token"]

        mcp = client.post("/mcp/", headers={"Authorization": f"Bearer {access}"}, json={})
        assert mcp.status_code == 200
        assert mcp.json()["mcp_user"] == "ana@b.mx"

        assert client.post("/mcp/", json={}).status_code == 401


def test_domain_outside_list_denied(tmp_path):
    with _app(tmp_path, "eve@evil.com", "a.com") as client:
        _, _, upstream_state, _ = _login(client)
        resp = client.get("/oauth/callback", params={"code": "good", "state": upstream_state})
        assert resp.status_code == 403
        assert "eve@evil.com" in resp.text


def test_provider_error_param(tmp_path):
    with _app(tmp_path, "ana@a.com", None) as client:
        resp = client.get("/oauth/callback", params={"error": "access_denied", "state": "x"})
        assert resp.status_code == 400


def test_bad_code_is_502(tmp_path):
    with _app(tmp_path, "ana@a.com", None) as client:
        _, _, upstream_state, _ = _login(client)
        resp = client.get("/oauth/callback", params={"code": "bad", "state": upstream_state})
        assert resp.status_code == 502


@pytest.mark.parametrize("state", ["unknown"])
def test_unknown_state(tmp_path, state):
    with _app(tmp_path, "ana@a.com", None) as client:
        resp = client.get("/oauth/callback", params={"code": "good", "state": state})
        assert resp.status_code == 400
