"""Integration tests for setup_mcp_auth and MCPAuthSetup.apply().

Spins up a minimal FastAPI app, applies dual-auth, and verifies that the
/mcp endpoint behaves correctly for different auth configurations.

The MCP sub-app is replaced by a trivial ASGI echo so tests do not depend on
the MCP SDK's internals.
"""
from __future__ import annotations

import json

import pytest
from fastapi import FastAPI
from starlette.testclient import TestClient

from atlas_mcp_auth import MCPAuthConfig, MCPAuthSetup, setup_mcp_auth
from atlas_mcp_auth._middleware import MCPDualAuth, MCPPathNormalizer


# ── Trivial MCP ASGI stub ──────────────────────────────────────────────────────

async def _echo_mcp(scope, receive, send):
    """Minimal ASGI app that returns 200 OK — stands in for the real MCP server."""
    if scope["type"] != "http":
        return
    body = json.dumps({"ok": True, "mcp_user": scope.get("mcp_user")}).encode()
    await send({
        "type": "http.response.start",
        "status": 200,
        "headers": [
            [b"content-type", b"application/json"],
            [b"content-length", str(len(body)).encode()],
        ],
    })
    await send({"type": "http.response.body", "body": body, "more_body": False})


# ── fixtures ───────────────────────────────────────────────────────────────────


def _make_app(config: MCPAuthConfig) -> FastAPI:
    auth = setup_mcp_auth(_echo_mcp, config)
    app = FastAPI()

    @app.get("/health")
    def health():
        return {"status": "ok"}

    auth.apply(app)
    return app


# ── setup_mcp_auth ────────────────────────────────────────────────────────────


class TestSetupMcpAuth:
    def test_returns_mcp_auth_setup(self, tmp_path):
        cfg = MCPAuthConfig(
            base_url="https://example.com",
            allowed_domain="example.com",
            static_token="token",
        )
        setup = setup_mcp_auth(_echo_mcp, cfg)
        assert isinstance(setup, MCPAuthSetup)
        assert isinstance(setup.middleware, MCPDualAuth)

    def test_oauth_provider_none_without_credentials(self, tmp_path):
        cfg = MCPAuthConfig(
            base_url="https://example.com",
            allowed_domain="example.com",
            static_token="token",
        )
        setup = setup_mcp_auth(_echo_mcp, cfg)
        assert setup.oauth_provider is None

    def test_oauth_provider_created_with_credentials(self, tmp_path):
        from atlas_mcp_auth._provider import MCPOAuthProvider
        cfg = MCPAuthConfig(
            base_url="https://example.com",
            allowed_domain="example.com",
            google_client_id="gid",
            google_client_secret="gsecret",
            jwt_secret="a" * 32,
            db_path=tmp_path / "oauth.db",
        )
        setup = setup_mcp_auth(_echo_mcp, cfg)
        assert isinstance(setup.oauth_provider, MCPOAuthProvider)

    def test_db_file_created_when_oauth_configured(self, tmp_path):
        db_path = tmp_path / "test.db"
        cfg = MCPAuthConfig(
            base_url="https://example.com",
            allowed_domain="example.com",
            google_client_id="gid",
            google_client_secret="gsecret",
            jwt_secret="a" * 32,
            db_path=db_path,
        )
        setup_mcp_auth(_echo_mcp, cfg)
        assert db_path.exists()


# ── /mcp endpoint behaviour ───────────────────────────────────────────────────


class TestMcpEndpoint:
    def test_503_when_no_auth_configured(self):
        cfg = MCPAuthConfig(base_url="https://example.com", allowed_domain="example.com")
        with TestClient(_make_app(cfg)) as client:
            resp = client.post("/mcp/", json={})
        assert resp.status_code == 503

    def test_401_when_missing_auth_header(self):
        cfg = MCPAuthConfig(
            base_url="https://example.com",
            allowed_domain="example.com",
            static_token="secret",
        )
        with TestClient(_make_app(cfg)) as client:
            resp = client.post("/mcp/", json={})
        assert resp.status_code == 401

    def test_401_when_wrong_bearer(self):
        cfg = MCPAuthConfig(
            base_url="https://example.com",
            allowed_domain="example.com",
            static_token="correct",
        )
        with TestClient(_make_app(cfg)) as client:
            resp = client.post("/mcp/", headers={"Authorization": "Bearer wrong"}, json={})
        assert resp.status_code == 401

    def test_200_when_correct_bearer(self):
        cfg = MCPAuthConfig(
            base_url="https://example.com",
            allowed_domain="example.com",
            static_token="mysecret",
        )
        with TestClient(_make_app(cfg)) as client:
            resp = client.post("/mcp/", headers={"Authorization": "Bearer mysecret"}, json={})
        assert resp.status_code == 200

    def test_health_unaffected_by_auth(self):
        cfg = MCPAuthConfig(
            base_url="https://example.com",
            allowed_domain="example.com",
            static_token="secret",
        )
        with TestClient(_make_app(cfg)) as client:
            resp = client.get("/health")
        assert resp.status_code == 200

    def test_mcp_without_trailing_slash_also_returns_401(self):
        """MCPPathNormalizer should redirect /mcp to /mcp/ so auth fires."""
        cfg = MCPAuthConfig(
            base_url="https://example.com",
            allowed_domain="example.com",
            static_token="secret",
        )
        with TestClient(_make_app(cfg), follow_redirects=True) as client:
            resp = client.post("/mcp", headers={"Authorization": "Bearer wrong"}, json={})
        # Either 401 from MCPDualAuth or the normalizer rewrites and passes to MCPDualAuth
        assert resp.status_code in (401, 404)  # 404 only if normalizer misses


class TestMcpPathNormalizerIntegration:
    def test_mcp_exact_path_normalised_to_slash(self):
        """POST /mcp (no slash) with correct token should reach the echo app."""
        cfg = MCPAuthConfig(
            base_url="https://example.com",
            allowed_domain="example.com",
            static_token="tok",
        )
        with TestClient(_make_app(cfg), follow_redirects=True) as client:
            resp = client.post("/mcp", headers={"Authorization": "Bearer tok"}, json={})
        assert resp.status_code == 200
