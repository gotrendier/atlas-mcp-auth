"""Callback and consent routes of the upstream login.

GET  <upstream.callback_path>   (/oauth/google/callback for Google, /oauth/callback for OIDC)
  - Exchanges the upstream code for the user's email (upstream.fetch_email)
  - Checks the email against the allowed domains, if any are configured
  - With require_consent (default): shows a page naming the MCP client and the
    host it will send the code to, with Allow / Deny buttons (POST /oauth/consent)
  - Without it: issues the MCP auth code and redirects back to the client

POST /oauth/consent
  - Allow: provider.complete_authorization() → redirect to the client with the code
  - Deny:  redirect to the client with error=access_denied

Why the consent page: the upstream login (Google, or Authentik with implicit
consent) is silent when the user already has a session, and any client can
register itself (DCR). Without it, a link to /authorize from a malicious client
would hand that client a token for whoever clicks it.

The module keeps its v0.1 name; make_google_callback_route() is kept for
backwards compatibility.
"""
from __future__ import annotations

import html
import logging
from typing import TYPE_CHECKING
from urllib.parse import urlencode, urlparse

from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response
from starlette.routing import Route

from atlas_mcp_auth._upstream import GoogleUpstream, UpstreamError

if TYPE_CHECKING:
    from atlas_mcp_auth._provider import MCPOAuthProvider
    from atlas_mcp_auth._upstream import _BaseUpstream

logger = logging.getLogger(__name__)

CONSENT_PATH = "/oauth/consent"

_SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    # No form-action: the POST answers with a 302 to the client, which
    # Chrome and Safari would block under form-action 'self'.
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
}

_STYLE = (
    "body{font-family:system-ui,sans-serif;max-width:32rem;margin:4rem auto;padding:0 1rem;line-height:1.5}"
    "code{background:#eee;padding:0 .25rem;border-radius:3px}"
    "button{font-size:1rem;padding:.5rem 1.25rem;margin-right:.5rem;cursor:pointer}"
)


def _page(title: str, body_html: str, status: int) -> HTMLResponse:
    return HTMLResponse(
        f"<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width'>"
        f"<title>{html.escape(title)}</title><style>{_STYLE}</style>"
        f"<h1>{html.escape(title)}</h1>{body_html}",
        status_code=status,
        headers=_SECURITY_HEADERS,
    )


def _message(title: str, message: str, status: int) -> HTMLResponse:
    return _page(title, f"<p>{html.escape(message)}</p>", status)


def _back_to_client(redirect_uri: str, params: dict) -> RedirectResponse:
    sep = "&" if "?" in redirect_uri else "?"
    return RedirectResponse(url=f"{redirect_uri}{sep}{urlencode(params)}", status_code=302)


def _issue_code(provider: "MCPOAuthProvider", state: str, email: str) -> Response:
    try:
        redirect_uri, auth_code, client_state = provider.complete_authorization(
            google_state=state,
            user_email=email,
        )
    except ValueError as exc:
        logger.warning("complete_authorization failed: %s", exc)
        return _message("Authorization error", str(exc), 400)

    params: dict = {"code": auth_code}
    if client_state:
        params["state"] = client_state
    logger.info("Auth complete for %s → %s", email, redirect_uri)
    return _back_to_client(redirect_uri, params)


def make_callback_route(
    provider: "MCPOAuthProvider",
    upstream: "_BaseUpstream",
    base_url: str,
    resource_name: str = "MCP server",
) -> Route:
    """Return the Starlette Route for GET <upstream.callback_path>."""

    callback_uri = f"{base_url.rstrip('/')}{upstream.callback_path}"

    async def handle(request: Request) -> Response:
        error = request.query_params.get("error")
        if error:
            logger.warning("%s OAuth error: %s", upstream.name, error)
            return _message("Authentication error", f"{upstream.name} reported: {error}", 400)

        code = request.query_params.get("code")
        state = request.query_params.get("state")  # the upstream ("google_") state
        if not code or not state:
            return _message("Invalid request", "Missing code or state parameters.", 400)

        try:
            email = await upstream.fetch_email(code, callback_uri)
        except UpstreamError as exc:
            return _message("Authentication error", str(exc), 502)

        if not provider.email_allowed(email):
            logger.warning("Auth denied for %s (allowed domains: %s)", email, provider.allowed_domains)
            return _message(
                "Access denied",
                f"Your account ({email}) is not authorised. "
                f"Allowed domains: {', '.join('@' + d for d in provider.allowed_domains)}.",
                403,
            )

        if not provider.require_consent:
            return _issue_code(provider, state, email)

        pending = provider.pending_request(state)
        if pending is None:
            return _message("Authorization error", "Unknown or expired authorization request.", 400)
        return _consent_page(provider, state, email, pending, resource_name)

    return Route(upstream.callback_path, endpoint=handle, methods=["GET"])


def _consent_page(
    provider: "MCPOAuthProvider", state: str, email: str, pending: dict, resource_name: str
) -> HTMLResponse:
    host = urlparse(pending["redirect_uri"]).netloc or pending["redirect_uri"]
    client = pending["client_name"] or "An unnamed application"
    ticket = provider.consent_ticket(state, email)
    e = html.escape
    body = (
        f"<p><b>{e(client)}</b> wants to use <b>{e(resource_name)}</b> as <b>{e(email)}</b>.</p>"
        f"<p>If you allow it, access is sent to <code>{e(host)}</code>. "
        f"Only allow it if you have just added this connector yourself "
        f"(Claude sends it to <code>claude.ai</code>, Claude Code to <code>localhost</code>).</p>"
        f"<form method=post action='{CONSENT_PATH}'>"
        f"<input type=hidden name=ticket value='{e(ticket, quote=True)}'>"
        f"<button name=decision value=allow>Allow</button>"
        f"<button name=decision value=deny>Deny</button>"
        f"</form>"
    )
    return _page(f"Allow access to {resource_name}?", body, 200)


def make_consent_route(provider: "MCPOAuthProvider", resource_name: str = "MCP server") -> Route:
    """Return the Starlette Route for POST /oauth/consent."""

    async def handle(request: Request) -> Response:
        form = await request.form()
        read = provider.read_consent_ticket(str(form.get("ticket") or ""))
        if read is None:
            return _message("Authorization error", "This page has expired. Connect again.", 400)
        state, email = read

        if form.get("decision") == "allow":
            return _issue_code(provider, state, email)

        denied = provider.deny_authorization(state)
        if denied is None:
            return _message("Authorization error", "Unknown or expired authorization request.", 400)
        redirect_uri, client_state = denied
        logger.info("Consent denied by %s for %s", email, redirect_uri)
        params = {"error": "access_denied"}
        if client_state:
            params["state"] = client_state
        return _back_to_client(redirect_uri, params)

    return Route(CONSENT_PATH, endpoint=handle, methods=["POST"])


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
