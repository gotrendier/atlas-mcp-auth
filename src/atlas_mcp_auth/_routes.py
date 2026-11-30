"""OAuth 2.1 route assembly for MCP servers.

mount_oauth_routes() wires all RFC-compliant endpoints onto a FastAPI app:
  POST  /register                                 — DCR (RFC 7591)
  GET   /authorize                                — starts OAuth flow → upstream login
  POST  /token                                    — code/refresh → JWT
  POST  /revoke                                   — token revocation
  GET   /oauth/google/callback | /oauth/callback  — upstream callback (Google | OIDC)
  POST  /oauth/consent                            — the user approves or denies the client
  GET   /.well-known/oauth-authorization-server   — AS metadata (RFC 8414)
  GET   /.well-known/oauth-protected-resource/... — PRM (RFC 9728)

Key workarounds carried over from pulse (see ADR-019 for background):
  - Patched AS metadata route adds "none" to token_endpoint_auth_methods_supported
    because the MCP SDK hardcodes only ["client_secret_post", "client_secret_basic"]
    and claude.ai uses public clients (token_endpoint_auth_method="none").
  - Canonical /.well-known path for non-root issuers (RFC 8414 §3).
"""
from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

from pydantic import AnyHttpUrl
from starlette.applications import Starlette
from starlette.routing import Route

if TYPE_CHECKING:
    from atlas_mcp_auth._config import MCPAuthConfig
    from atlas_mcp_auth._provider import MCPOAuthProvider

logger = logging.getLogger(__name__)


def mount_oauth_routes(
    app: Any,
    provider: "MCPOAuthProvider",
    config: "MCPAuthConfig",
) -> None:
    """Mount all OAuth 2.1 + well-known routes onto a FastAPI app.

    Must be called AFTER app.mount("/mcp", ...) so FastAPI's own router wins
    for /mcp, /health, and other application routes.
    """
    from mcp.server.auth.routes import create_auth_routes, create_protected_resource_routes
    from mcp.server.auth.settings import ClientRegistrationOptions, RevocationOptions

    from atlas_mcp_auth._google import make_callback_route, make_consent_route

    base = config.base_url.rstrip("/")
    issuer = AnyHttpUrl(base)
    resource_url = AnyHttpUrl(f"{base}{config.mcp_path}")

    reg_options = ClientRegistrationOptions(
        enabled=True,
        default_scopes=config.scopes,
        valid_scopes=config.scopes,
    )
    rev_options = RevocationOptions(enabled=True)

    auth_routes: list[Route] = create_auth_routes(
        provider=provider,
        issuer_url=issuer,
        client_registration_options=reg_options,
        revocation_options=rev_options,
    )

    # RFC 8414 §3: add canonical well-known path for non-root issuers.
    _add_canonical_well_known(app, auth_routes, issuer)

    pr_routes: list[Route] = create_protected_resource_routes(
        resource_url=resource_url,
        authorization_servers=[issuer],
        scopes_supported=config.scopes,
        resource_name=config.resource_name,
    )

    callback_route = make_callback_route(provider, provider.upstream, base, config.resource_name)
    consent_route = make_consent_route(provider, config.resource_name)

    # Prepend patched AS metadata route so it wins over the SDK's version.
    # The SDK hardcodes token_endpoint_auth_methods_supported without "none";
    # claude.ai requires "none" to be advertised.
    patched_as_metadata_route = _build_patched_as_metadata_route(
        issuer, reg_options, rev_options
    )

    all_routes = [patched_as_metadata_route] + auth_routes + pr_routes + [callback_route, consent_route]

    # Mount via a Starlette sub-app at "/". Must come after all explicit
    # FastAPI routes so they take priority.
    oauth_app = Starlette(routes=all_routes)
    app.mount("/", oauth_app)


def _add_canonical_well_known(
    app: Any,
    auth_routes: list[Route],
    issuer: AnyHttpUrl,
) -> None:
    """Add /.well-known/oauth-authorization-server/<issuer-path> for non-root issuers.

    RFC 8414 §3: when the issuer has a path component the canonical metadata URL
    is /.well-known/oauth-authorization-server/<issuer-path>. The SDK only
    generates the root path. For a root issuer this is a no-op.
    """
    parsed = urlparse(str(issuer))
    issuer_path = parsed.path.strip("/")
    if not issuer_path:
        return

    well_known_route = next(
        (r for r in auth_routes if "/.well-known/oauth-authorization-server" in getattr(r, "path", "")),
        None,
    )
    if well_known_route is None:
        return

    canonical_path = f"/.well-known/oauth-authorization-server/{issuer_path}"
    app.add_route(canonical_path, well_known_route.endpoint, methods=["GET", "OPTIONS"])


def _build_patched_as_metadata_route(
    issuer: AnyHttpUrl,
    reg_options: Any,
    rev_options: Any,
) -> Route:
    """Return a /.well-known/oauth-authorization-server route that adds "none" to
    token_endpoint_auth_methods_supported.

    The MCP SDK's build_metadata hardcodes only ["client_secret_post",
    "client_secret_basic"]. Claude.ai registers as a public client
    (token_endpoint_auth_method="none"), so we must advertise "none".
    By prepending this route the Starlette router picks it over the SDK's version.
    """
    from mcp.server.auth.handlers.metadata import MetadataHandler
    from mcp.server.auth.routes import build_metadata, cors_middleware

    metadata = build_metadata(issuer, None, reg_options, rev_options)
    metadata.token_endpoint_auth_methods_supported = [
        "client_secret_post",
        "client_secret_basic",
        "none",
    ]
    if rev_options.enabled:
        metadata.revocation_endpoint_auth_methods_supported = [
            "client_secret_post",
            "client_secret_basic",
            "none",
        ]
    return Route(
        "/.well-known/oauth-authorization-server",
        endpoint=cors_middleware(MetadataHandler(metadata).handle, ["GET", "OPTIONS"]),
        methods=["GET", "OPTIONS"],
    )
