"""End-to-end OAuth flow with an OIDC upstream (Authentik-like), all in-process.

MCP client registers (DCR) → /authorize → redirect to the provider → provider
calls back /oauth/callback → MCP auth code → /token (PKCE) → /mcp with the JWT.
The provider's HTTP endpoints (discovery, token, userinfo) are an httpx.MockTransport.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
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


def _app(tmp_path, email: str, allowed_domain, **extra) -> TestClient:
    cfg = MCPAuthConfig(
        base_url=BASE,
        allowed_domain=allowed_domain,
        oidc_issuer=ISSUER,
        oidc_client_id="cid",
        oidc_client_secret="csecret",
        jwt_secret="j" * 32,
        db_path=tmp_path / "oauth.db",
        resource_name="brain",
        **extra,
    )
    setup = setup_mcp_auth(_echo_mcp, cfg)
    setup.oauth_provider.upstream._transport = oidc_transport(email=email)
    app = FastAPI()
    app.state._atlas_provider = setup.oauth_provider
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


def _ticket(page) -> str:
    assert page.status_code == 200, page.text
    return re.search(r"name=ticket value='([^']+)'", page.text).group(1)


def _consent(client: TestClient, upstream_state: str, decision: str = "allow"):
    page = client.get("/oauth/callback", params={"code": "good", "state": upstream_state})
    return page, client.post("/oauth/consent", data={"ticket": _ticket(page), "decision": decision})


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

        page, back = _consent(client, upstream_state)
        # The page names the client, the resource, the user and where the code goes
        assert "<b>test</b> wants to use <b>brain</b> as <b>ana@b.mx</b>" in page.text
        assert "<code>claude.ai</code>" in page.text
        assert page.headers["x-frame-options"] == "DENY"
        assert "frame-ancestors 'none'" in page.headers["content-security-policy"]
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


def test_consent_denied(tmp_path):
    with _app(tmp_path, "ana@a.com", None) as client:
        _, _, upstream_state, _ = _login(client)
        _, back = _consent(client, upstream_state, decision="deny")
        assert back.status_code == 302
        q = parse_qs(urlparse(back.headers["location"]).query)
        assert q == {"error": ["access_denied"], "state": ["client-state"]}


def test_consent_ticket_single_use(tmp_path):
    with _app(tmp_path, "ana@a.com", None) as client:
        _, _, upstream_state, _ = _login(client)
        page, back = _consent(client, upstream_state)
        assert back.status_code == 302
        again = client.post("/oauth/consent", data={"ticket": _ticket(page), "decision": "allow"})
        assert again.status_code == 400


def test_forged_or_foreign_tickets_rejected(tmp_path):
    with _app(tmp_path, "ana@a.com", None) as client:
        _, _, upstream_state, _ = _login(client)
        provider = client.app.state._atlas_provider
        # An access token is not a consent ticket…
        access = provider._issue_jwt("ana@a.com", ["mcp"])
        assert client.post("/oauth/consent", data={"ticket": access, "decision": "allow"}).status_code == 400
        assert client.post("/oauth/consent", data={"ticket": "junk", "decision": "allow"}).status_code == 400
        # …and a consent ticket is not an access token.
        ticket = provider.consent_ticket(upstream_state, "ana@a.com")
        assert client.post("/mcp/", headers={"Authorization": f"Bearer {ticket}"}, json={}).status_code == 401


def test_without_consent_redirects_directly(tmp_path):
    with _app(tmp_path, "ana@a.com", None, require_consent=False) as client:
        _, _, upstream_state, _ = _login(client)
        back = client.get("/oauth/callback", params={"code": "good", "state": upstream_state})
        assert back.status_code == 302
        assert "code" in parse_qs(urlparse(back.headers["location"]).query)
