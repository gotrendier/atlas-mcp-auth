from __future__ import annotations

import json
import logging
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from atlas_mcp_auth._provider import MCPOAuthProvider

logger = logging.getLogger(__name__)


class MCPDualAuth:
    """ASGI middleware enforcing dual-path auth on an MCP sub-app.

    Accepts two token forms:
      1. Static Bearer — exact match against static_token (service-to-service
         clients: Claude Code/Desktop, war-room, scripts).
      2. OAuth JWT — HS256 token issued by MCPOAuthProvider (claude.ai web).

    On failure: 401 with WWW-Authenticate pointing to the protected-resource
    metadata URL so claude.ai can discover the OAuth server.

    If both static_token and oauth_provider are None: 503 (MCP disabled).
    Non-HTTP scopes (lifespan) pass through unchanged.

    Identified user is stored in scope["mcp_user"] = email for OAuth requests.

    Typical usage:
        protected = MCPDualAuth(mcp_asgi_app, static_token=...,
                                oauth_provider=..., resource_metadata_url=...)
        app.mount("/mcp", protected)
    """

    def __init__(
        self,
        app: Any,
        static_token: str | None,
        oauth_provider: "MCPOAuthProvider | None" = None,
        resource_metadata_url: str | None = None,
    ) -> None:
        self._app = app
        self._static_token = static_token
        self._oauth_provider = oauth_provider
        self._resource_metadata_url = resource_metadata_url

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return

        if not self._static_token and self._oauth_provider is None:
            await _send_json(send, 503, {"error": "MCP not available"})
            return

        headers = {k.lower(): v for k, v in scope.get("headers", ())}
        raw_auth: str = headers.get(b"authorization", b"").decode("latin-1")

        # Path 1: Static Bearer token (service-to-service clients)
        if self._static_token and raw_auth == f"Bearer {self._static_token}":
            await self._app(scope, receive, send)
            return

        # Path 2: OAuth JWT (claude.ai web)
        if self._oauth_provider is not None and raw_auth.startswith("Bearer "):
            token = raw_auth[7:]
            try:
                access_token = await self._oauth_provider.load_access_token(token)
            except Exception:
                logger.exception("load_access_token raised unexpectedly")
                access_token = None
            if access_token is not None:
                scope["mcp_user"] = access_token.client_id  # email
                await self._app(scope, receive, send)
                return

        await _send_401(send, self._resource_metadata_url)


class MCPPathNormalizer:
    """ASGI middleware: rewrites <mcp_path> (exact, no trailing slash) to <mcp_path>/.

    Starlette's Mount("/mcp") regex is ^/mcp/(?P<path>.*)$ so it only matches
    paths starting with "/mcp/". The exact path "/mcp" falls through to the
    catch-all OAuth app at "/" and returns 404. This normaliser runs before
    routing so MCPDualAuth always intercepts those requests.

    Usage with FastAPI/Starlette:
        app.add_middleware(MCPPathNormalizer, mcp_path="/mcp")
    """

    def __init__(self, app: Any, mcp_path: str = "/mcp") -> None:
        self._app = app
        self._path = mcp_path.rstrip("/")

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope.get("type") == "http" and scope.get("path") == self._path:
            scope = {**scope, "path": self._path + "/"}
        await self._app(scope, receive, send)


async def _send_401(send: Any, resource_metadata_url: str | None) -> None:
    www_auth = 'Bearer error="invalid_token", error_description="Authentication required"'
    if resource_metadata_url:
        www_auth += f', resource_metadata="{resource_metadata_url}"'
    body = json.dumps({"error": "Unauthorized"}).encode()
    await send(
        {
            "type": "http.response.start",
            "status": 401,
            "headers": [
                [b"content-type", b"application/json"],
                [b"content-length", str(len(body)).encode()],
                [b"www-authenticate", www_auth.encode()],
            ],
        }
    )
    await send({"type": "http.response.body", "body": body, "more_body": False})


async def _send_json(send: Any, status: int, body: dict) -> None:
    encoded = json.dumps(body).encode()
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                [b"content-type", b"application/json"],
                [b"content-length", str(len(encoded)).encode()],
            ],
        }
    )
    await send({"type": "http.response.body", "body": encoded, "more_body": False})
