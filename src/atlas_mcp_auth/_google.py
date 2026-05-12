"""Google OAuth 2.0 callback route for MCP OAuth servers.

GET /oauth/google/callback
  - Exchanges Google's code for an ID token
  - Validates the user's email against the configured allowed domain
  - Calls provider.complete_authorization() to issue an MCP auth code
  - Redirects back to the MCP client's redirect_uri
"""
from __future__ import annotations

import logging
from typing import TYPE_CHECKING
from urllib.parse import urlencode

import httpx
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response
from starlette.routing import Route

if TYPE_CHECKING:
    from atlas_mcp_auth._provider import MCPOAuthProvider

logger = logging.getLogger(__name__)

_GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
_GOOGLE_USERINFO_URL = "https://www.googleapis.com/oauth2/v3/userinfo"


def make_google_callback_route(
    provider: "MCPOAuthProvider",
    google_client_id: str,
    google_client_secret: str,
    base_url: str,
    allowed_domain: str,
) -> Route:
    """Return the Starlette Route for GET /oauth/google/callback."""

    async def handle(request: Request) -> Response:
        error = request.query_params.get("error")
        if error:
            logger.warning("Google OAuth error: %s", error)
            return HTMLResponse(
                f"<h1>Authentication error</h1><p>Google reported: {error}</p>",
                status_code=400,
            )

        code = request.query_params.get("code")
        state = request.query_params.get("state")  # this is the google_state

        if not code or not state:
            return HTMLResponse(
                "<h1>Invalid request</h1><p>Missing code or state parameters.</p>",
                status_code=400,
            )

        callback_uri = f"{base_url.rstrip('/')}/oauth/google/callback"

        async with httpx.AsyncClient() as client:
            resp = await client.post(
                _GOOGLE_TOKEN_URL,
                data={
                    "code": code,
                    "client_id": google_client_id,
                    "client_secret": google_client_secret,
                    "redirect_uri": callback_uri,
                    "grant_type": "authorization_code",
                },
                headers={"Accept": "application/json"},
            )

        if resp.status_code != 200:
            logger.error("Google token exchange failed: %s %s", resp.status_code, resp.text)
            return HTMLResponse(
                "<h1>Authentication error</h1><p>Google token exchange failed.</p>",
                status_code=502,
            )

        token_data = resp.json()
        access_token = token_data.get("access_token")
        if not access_token:
            return HTMLResponse(
                "<h1>Authentication error</h1><p>Google did not return an access_token.</p>",
                status_code=502,
            )

        async with httpx.AsyncClient() as client:
            userinfo_resp = await client.get(
                _GOOGLE_USERINFO_URL,
                headers={"Authorization": f"Bearer {access_token}"},
            )

        if userinfo_resp.status_code != 200:
            logger.error("Google userinfo failed: %s", userinfo_resp.status_code)
            return HTMLResponse(
                "<h1>Authentication error</h1><p>Could not retrieve user profile.</p>",
                status_code=502,
            )

        userinfo = userinfo_resp.json()
        email: str = userinfo.get("email", "").lower()

        if not email.endswith(f"@{allowed_domain}"):
            logger.warning("Auth denied for %s (not @%s)", email, allowed_domain)
            return HTMLResponse(
                f"<h1>Access denied</h1>"
                f"<p>Only @{allowed_domain} accounts are allowed. "
                f"Your account ({email}) is not authorised.</p>",
                status_code=403,
            )

        try:
            redirect_uri, auth_code, client_state = provider.complete_authorization(
                google_state=state,
                user_email=email,
            )
        except ValueError as exc:
            logger.warning("complete_authorization failed: %s", exc)
            return HTMLResponse(
                f"<h1>Authorization error</h1><p>{exc}</p>",
                status_code=400,
            )

        qs_params: dict = {"code": auth_code}
        if client_state:
            qs_params["state"] = client_state

        final_url = f"{redirect_uri}?{urlencode(qs_params)}"
        logger.info("Auth complete for %s → %s", email, redirect_uri)
        return RedirectResponse(url=final_url, status_code=302)

    return Route("/oauth/google/callback", endpoint=handle, methods=["GET"])
