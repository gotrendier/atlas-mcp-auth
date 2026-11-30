"""atlas-mcp-auth — dual-auth ASGI middleware for MCP servers.

Quickstart
----------
    from atlas_mcp_auth import MCPAuthConfig, setup_mcp_auth
    import os

    config = MCPAuthConfig(
        base_url=os.environ["MCP_BASE_URL"],
        allowed_domain="mycompany.com",
        static_token=os.getenv("MCP_AUTH_TOKEN"),
        google_client_id=os.getenv("GOOGLE_CLIENT_ID"),
        google_client_secret=os.getenv("GOOGLE_CLIENT_SECRET"),
        jwt_secret=os.getenv("JWT_SECRET"),
    )
    # or, to log in with an OpenID Connect provider (e.g. Authentik) instead of Google:
    #   oidc_issuer="https://auth.example.com/application/o/my-app/",
    #   oidc_client_id=..., oidc_client_secret=...,

    mcp_asgi_app = mcp.streamable_http_app()
    auth = setup_mcp_auth(mcp_asgi_app, config)

    app = FastAPI(lifespan=lifespan)
    auth.apply(app)          # mounts /mcp, OAuth routes, path normalizer
"""
from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

from atlas_mcp_auth._config import MCPAuthConfig
from atlas_mcp_auth._db import OAuthDB
from atlas_mcp_auth._middleware import MCPDualAuth, MCPPathNormalizer
from atlas_mcp_auth._provider import MCPOAuthProvider
from atlas_mcp_auth._routes import mount_oauth_routes
from atlas_mcp_auth._upstream import GoogleUpstream, OIDCUpstream, UpstreamError

if TYPE_CHECKING:
    pass

__all__ = [
    "GoogleUpstream",
    "MCPAuthConfig",
    "MCPAuthSetup",
    "MCPDualAuth",
    "MCPOAuthProvider",
    "MCPPathNormalizer",
    "OAuthDB",
    "OIDCUpstream",
    "UpstreamError",
    "mount_oauth_routes",
    "setup_mcp_auth",
]

logger = logging.getLogger(__name__)


class MCPAuthSetup:
    """Result of setup_mcp_auth(). Call .apply(app) to wire everything in."""

    def __init__(
        self,
        middleware: MCPDualAuth,
        oauth_provider: MCPOAuthProvider | None,
        config: MCPAuthConfig,
    ) -> None:
        self.middleware = middleware
        self.oauth_provider = oauth_provider
        self._config = config

    def apply(self, app: Any) -> None:
        """Mount the auth middleware, OAuth routes, and path normalizer onto app.

        Order matters:
          1. app.mount(mcp_path, middleware)   — MCP sub-app behind dual-auth
          2. mount_oauth_routes(app, ...)      — OAuth/well-known endpoints
          3. app.add_middleware(normalizer)    — /mcp (no slash) → /mcp/

        Steps 1 and 2 must happen before the normalizer middleware is added.
        The OAuth Starlette sub-app mounts at "/" and must come after all
        explicit FastAPI routes.
        """
        app.mount(self._config.mcp_path, self.middleware)
        if self.oauth_provider is not None:
            mount_oauth_routes(app, self.oauth_provider, self._config)
        app.add_middleware(MCPPathNormalizer, mcp_path=self._config.mcp_path)


def setup_mcp_auth(mcp_asgi_app: Any, config: MCPAuthConfig) -> MCPAuthSetup:
    """Create dual-auth for an MCP ASGI sub-app.

    If OAuth credentials are present in config, initialises the SQLite database
    and constructs an MCPOAuthProvider. If only static_token is set, the OAuth
    provider is None and the OAuth routes are not mounted when .apply() is called.

    Returns MCPAuthSetup. Call setup.apply(app) to mount everything.
    """
    oauth_provider: MCPOAuthProvider | None = None

    if config.oauth_enabled:
        db = OAuthDB(config.db_path)
        if config.upstream_kind == "oidc":
            upstream = OIDCUpstream(
                config.oidc_issuer,  # type: ignore[arg-type]
                config.oidc_client_id,  # type: ignore[arg-type]
                config.oidc_client_secret,  # type: ignore[arg-type]
            )
        else:
            upstream = GoogleUpstream(
                config.google_client_id,  # type: ignore[arg-type]
                config.google_client_secret,  # type: ignore[arg-type]
            )
        oauth_provider = MCPOAuthProvider(
            google_client_id=config.google_client_id,  # type: ignore[arg-type]
            google_client_secret=config.google_client_secret,  # type: ignore[arg-type]
            jwt_secret=config.jwt_secret,  # type: ignore[arg-type]
            base_url=config.base_url,
            allowed_domain=config.allowed_domain,
            db=db,
            access_token_ttl=config.access_token_ttl,
            refresh_token_ttl=config.refresh_token_ttl,
            code_ttl=config.code_ttl,
            state_ttl=config.state_ttl,
            upstream=upstream,
            require_consent=config.require_consent,
        )
        logger.info(
            "atlas-mcp-auth: OAuth enabled (login=%s, domains=%s, db=%s)",
            upstream.name,
            ", ".join(oauth_provider.allowed_domains) or "any allowed by the provider",
            config.db_path,
        )
    elif config.static_token:
        logger.info("atlas-mcp-auth: Bearer-only mode (OAuth credentials not set)")
    else:
        logger.warning("atlas-mcp-auth: no auth configured — /mcp will return 503")

    resource_metadata_url = config.resource_metadata_url if config.oauth_enabled else None
    middleware = MCPDualAuth(
        mcp_asgi_app,
        static_token=config.static_token,
        oauth_provider=oauth_provider,
        resource_metadata_url=resource_metadata_url,
    )

    return MCPAuthSetup(
        middleware=middleware,
        oauth_provider=oauth_provider,
        config=config,
    )
