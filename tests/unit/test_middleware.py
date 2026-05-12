"""Unit tests for MCPDualAuth and MCPPathNormalizer."""
from __future__ import annotations

import json
from unittest.mock import AsyncMock, MagicMock

import pytest

from atlas_mcp_auth._middleware import MCPDualAuth, MCPPathNormalizer


# ── helpers ────────────────────────────────────────────────────────────────────

def _make_http_scope(auth_header: str | None = None) -> dict:
    headers = []
    if auth_header:
        headers.append([b"authorization", auth_header.encode()])
    return {"type": "http", "headers": headers, "path": "/mcp/"}


async def _collect_response(middleware, scope) -> tuple[int, dict]:
    """Run middleware and return (status_code, body_dict)."""
    events: list[dict] = []

    async def receive():
        return {}

    async def send(event):
        events.append(event)

    await middleware(scope, receive, send)

    start = next(e for e in events if e["type"] == "http.response.start")
    body_event = next(e for e in events if e["type"] == "http.response.body")
    return start["status"], json.loads(body_event["body"])


# ── MCPDualAuth ───────────────────────────────────────────────────────────────


class TestMCPDualAuth:
    async def test_503_when_no_auth_configured(self):
        inner = AsyncMock()
        mw = MCPDualAuth(inner, static_token=None, oauth_provider=None)
        status, body = await _collect_response(mw, _make_http_scope())
        assert status == 503
        assert body["error"] == "MCP not available"

    async def test_401_when_no_bearer_header(self):
        inner = AsyncMock()
        mw = MCPDualAuth(inner, static_token="secret")
        status, body = await _collect_response(mw, _make_http_scope())
        assert status == 401
        assert body["error"] == "Unauthorized"

    async def test_401_when_wrong_bearer(self):
        inner = AsyncMock()
        mw = MCPDualAuth(inner, static_token="correct")
        status, body = await _collect_response(mw, _make_http_scope("Bearer wrong"))
        assert status == 401

    async def test_pass_through_with_correct_static_bearer(self):
        inner = AsyncMock()
        mw = MCPDualAuth(inner, static_token="mysecret")
        scope = _make_http_scope("Bearer mysecret")
        receive = AsyncMock()
        send = AsyncMock()
        await mw(scope, receive, send)
        inner.assert_called_once_with(scope, receive, send)

    async def test_non_http_scope_bypasses_auth(self):
        inner = AsyncMock()
        mw = MCPDualAuth(inner, static_token=None, oauth_provider=None)
        scope = {"type": "lifespan"}
        receive = AsyncMock()
        send = AsyncMock()
        await mw(scope, receive, send)
        inner.assert_called_once_with(scope, receive, send)

    async def test_401_includes_resource_metadata_when_configured(self):
        inner = AsyncMock()
        mw = MCPDualAuth(
            inner,
            static_token="s",
            resource_metadata_url="https://example.com/.well-known/oauth-protected-resource/mcp",
        )
        events: list[dict] = []
        await mw(
            _make_http_scope("Bearer wrong"),
            AsyncMock(),
            lambda e: events.append(e) or _noop(),
        )
        start = next(e for e in events if e["type"] == "http.response.start")
        www_auth = dict(start["headers"]).get(b"www-authenticate", b"").decode()
        assert "resource_metadata=" in www_auth

    async def test_pass_through_with_valid_oauth_jwt(self):
        inner = AsyncMock()
        mock_provider = MagicMock()
        from mcp.server.auth.provider import AccessToken
        mock_provider.load_access_token = AsyncMock(
            return_value=AccessToken(
                token="jwt",
                client_id="user@example.com",
                scopes=["mcp"],
                expires_at=9999999999,
            )
        )
        mw = MCPDualAuth(inner, static_token=None, oauth_provider=mock_provider)
        scope = _make_http_scope("Bearer some.jwt.token")
        receive = AsyncMock()
        send = AsyncMock()
        await mw(scope, receive, send)
        assert scope["mcp_user"] == "user@example.com"
        inner.assert_called_once()

    async def test_401_when_oauth_jwt_invalid(self):
        inner = AsyncMock()
        mock_provider = MagicMock()
        mock_provider.load_access_token = AsyncMock(return_value=None)
        mw = MCPDualAuth(inner, static_token=None, oauth_provider=mock_provider)
        status, body = await _collect_response(mw, _make_http_scope("Bearer bad.jwt"))
        assert status == 401
        inner.assert_not_called()

    async def test_static_takes_precedence_over_oauth(self):
        """If a request matches static_token, oauth_provider is never called."""
        inner = AsyncMock()
        mock_provider = MagicMock()
        mock_provider.load_access_token = AsyncMock()
        mw = MCPDualAuth(inner, static_token="svc-token", oauth_provider=mock_provider)
        scope = _make_http_scope("Bearer svc-token")
        await mw(scope, AsyncMock(), AsyncMock())
        mock_provider.load_access_token.assert_not_called()


# ── MCPPathNormalizer ──────────────────────────────────────────────────────────


class TestMCPPathNormalizer:
    async def test_rewrites_exact_mcp_path(self):
        received_scope: list[dict] = []

        async def inner(scope, receive, send):
            received_scope.append(scope)

        normalizer = MCPPathNormalizer(inner, mcp_path="/mcp")
        await normalizer({"type": "http", "path": "/mcp"}, AsyncMock(), AsyncMock())
        assert received_scope[0]["path"] == "/mcp/"

    async def test_does_not_rewrite_mcp_with_slash(self):
        received_scope: list[dict] = []

        async def inner(scope, receive, send):
            received_scope.append(scope)

        normalizer = MCPPathNormalizer(inner, mcp_path="/mcp")
        await normalizer({"type": "http", "path": "/mcp/"}, AsyncMock(), AsyncMock())
        assert received_scope[0]["path"] == "/mcp/"

    async def test_does_not_rewrite_other_paths(self):
        received_scope: list[dict] = []

        async def inner(scope, receive, send):
            received_scope.append(scope)

        normalizer = MCPPathNormalizer(inner, mcp_path="/mcp")
        await normalizer({"type": "http", "path": "/health"}, AsyncMock(), AsyncMock())
        assert received_scope[0]["path"] == "/health"

    async def test_custom_mcp_path(self):
        received_scope: list[dict] = []

        async def inner(scope, receive, send):
            received_scope.append(scope)

        normalizer = MCPPathNormalizer(inner, mcp_path="/api/mcp")
        await normalizer({"type": "http", "path": "/api/mcp"}, AsyncMock(), AsyncMock())
        assert received_scope[0]["path"] == "/api/mcp/"

    async def test_non_http_scope_passes_unchanged(self):
        received_scope: list[dict] = []

        async def inner(scope, receive, send):
            received_scope.append(scope)

        normalizer = MCPPathNormalizer(inner)
        await normalizer({"type": "lifespan"}, AsyncMock(), AsyncMock())
        assert received_scope[0]["type"] == "lifespan"


# ── helper ─────────────────────────────────────────────────────────────────────

async def _noop():
    pass
