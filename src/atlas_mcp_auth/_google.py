"""Callback route of the upstream identity provider.

GET <upstream.callback_path>   (/oauth/google/callback for Google, /oauth/callback for OIDC)
  - Exchanges the upstream code for the user's email (upstream.fetch_email)
  - Checks the email against the allowed domains, if any are configured
  - Calls provider.complete_authorization() to issue an MCP auth code
  - Redirects back to the MCP client's redirect_uri

The module keeps its v0.1 name; make_google_callback_route() is kept for
backwards compatibility.
"""
from __future__ import annotations

import html
import logging
from typing import TYPE_CHECKING
from urllib.parse import urlencode

from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response
from starlette.routing import Route

from atlas_mcp_auth._upstream import GoogleUpstream, UpstreamError

if TYPE_CHECKING:
    from atlas_mcp_auth._provider import MCPOAuthProvider
    from atlas_mcp_auth._upstream import _BaseUpstream

logger = logging.getLogger(__name__)


def _page(title: str, message: str, status: int) -> HTMLResponse:
    return HTMLResponse(
        f"<h1>{html.escape(title)}</h1><p>{html.escape(message)}</p>", status_code=status
    )


def make_callback_route(
    provider: "MCPOAuthProvider",
    upstream: "_BaseUpstream",
    base_url: str,
) -> Route:
    """Return the Starlette Route for GET <upstream.callback_path>."""

    callback_uri = f"{base_url.rstrip('/')}{upstream.callback_path}"

    async def handle(request: Request) -> Response:
        error = request.query_params.get("error")
        if error:
            logger.warning("%s OAuth error: %s", upstream.name, error)
            return _page("Authentication error", f"{upstream.name} reported: {error}", 400)

        code = request.query_params.get("code")
        state = request.query_params.get("state")  # the upstream ("google_") state
        if not code or not state:
            return _page("Invalid request", "Missing code or state parameters.", 400)

        try:
            email = await upstream.fetch_email(code, callback_uri)
        except UpstreamError as exc:
            return _page("Authentication error", str(exc), 502)

        if not provider.email_allowed(email):
            logger.warning("Auth denied for %s (allowed domains: %s)", email, provider.allowed_domains)
            return _page(
                "Access denied",
                f"Your account ({email}) is not authorised. "
                f"Allowed domains: {', '.join('@' + d for d in provider.allowed_domains)}.",
                403,
            )

        try:
            redirect_uri, auth_code, client_state = provider.complete_authorization(
                google_state=state,
                user_email=email,
            )
        except ValueError as exc:
            logger.warning("complete_authorization failed: %s", exc)
            return _page("Authorization error", str(exc), 400)

        qs_params: dict = {"code": auth_code}
        if client_state:
            qs_params["state"] = client_state

        sep = "&" if "?" in redirect_uri else "?"
        final_url = f"{redirect_uri}{sep}{urlencode(qs_params)}"
        logger.info("Auth complete for %s → %s", email, redirect_uri)
        return RedirectResponse(url=final_url, status_code=302)

    return Route(upstream.callback_path, endpoint=handle, methods=["GET"])


def make_google_callback_route(
    provider: "MCPOAuthProvider",
    google_client_id: str,
    google_client_secret: str,
    base_url: str,
    allowed_domain: str,
) -> Route:
    """v0.1 signature: the Google callback route. `allowed_domain` is ignored
    (the provider's own allowed domains apply)."""
    return make_callback_route(
        provider, GoogleUpstream(google_client_id, google_client_secret), base_url
    )
