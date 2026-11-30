"""MCPOAuthProvider — OAuth 2.1 authorization server for MCP servers.

Implements OAuthAuthorizationServerProvider (MCP SDK protocol).
Access tokens are HS256 JWTs (verified locally, not stored).
Refresh tokens and auth codes are stored in an OAuthDB instance.

Identity provider: an upstream (GoogleUpstream or OIDCUpstream, e.g. Authentik)
→ optional email-domain restriction.
DCR: enabled — claude.ai registers automatically on first connect.
"""
from __future__ import annotations

import logging
import secrets
import time
from collections.abc import Iterable
from typing import Any

import jwt
from pydantic import AnyUrl

from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    RefreshToken,
    RegistrationError,
    TokenError,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken

from atlas_mcp_auth._db import OAuthDB
from atlas_mcp_auth._upstream import GoogleUpstream, UpstreamError, _BaseUpstream

logger = logging.getLogger(__name__)

_CONSENT_AUDIENCE = "atlas-mcp-auth:consent"
_CONSENT_TTL = 300


def normalize_domains(allowed_domain: str | Iterable[str] | None) -> tuple[str, ...]:
    """"a.com" / ["a.com", "@b.com"] / "a.com, b.com" / None → ("a.com", "b.com") / ()."""
    if allowed_domain is None:
        return ()
    items = allowed_domain.split(",") if isinstance(allowed_domain, str) else allowed_domain
    return tuple(d.strip().lower().lstrip("@") for d in items if d and d.strip())


class MCPOAuthProvider:
    """OAuth 2.1 authorization server backed by an upstream login + SQLite.

    Args:
        google_client_id:     Google OAuth2 app client ID (ignored if `upstream` is given).
        google_client_secret: Google OAuth2 app client secret (ignored if `upstream` is given).
        jwt_secret:           HS256 signing secret (min 32 bytes).
        base_url:             Public base URL of this server (no trailing slash).
        allowed_domain:       Email domain(s) to accept: "a.com", ["a.com", "b.com"] or
                              "a.com,b.com". None or empty = any email the upstream lets
                              through (only with an OIDCUpstream, whose own policy decides).
        db:                   OAuthDB instance for persistence.
        access_token_ttl:     Seconds. Default 3600.
        refresh_token_ttl:    Seconds. Default 2592000 (30 days).
        code_ttl:             Seconds. Default 300.
        state_ttl:            Seconds. Default 600.
        upstream:             Identity provider. Default: GoogleUpstream with the
                              google_* credentials.
        require_consent:      After the upstream login, ask the user to approve the
                              MCP client (its name and redirect host) before issuing
                              a code. Default True (MCP security best practices:
                              a proxy with one upstream client must get consent for
                              each dynamically registered client).
    """

    def __init__(
        self,
        google_client_id: str | None,
        google_client_secret: str | None,
        jwt_secret: str,
        base_url: str,
        allowed_domain: str | Iterable[str] | None,
        db: OAuthDB,
        access_token_ttl: int = 3600,
        refresh_token_ttl: int = 30 * 86400,
        code_ttl: int = 300,
        state_ttl: int = 600,
        upstream: _BaseUpstream | None = None,
        require_consent: bool = True,
    ) -> None:
        if upstream is None:
            upstream = GoogleUpstream(google_client_id or "", google_client_secret or "")
        self.upstream = upstream
        self.require_consent = require_consent
        self.allowed_domains = normalize_domains(allowed_domain)
        if not self.allowed_domains and isinstance(upstream, GoogleUpstream):
            # Any Google account in the world could log in.
            raise ValueError("allowed_domain is required with Google login")
        self._google_client_id = google_client_id
        self._google_client_secret = google_client_secret
        self._jwt_secret = jwt_secret
        self._base_url = base_url.rstrip("/")
        self._allowed_domain = allowed_domain  # v0.1 attribute, kept for compatibility
        self._db = db
        self._access_token_ttl = access_token_ttl
        self._refresh_token_ttl = refresh_token_ttl
        self._code_ttl = code_ttl
        self._state_ttl = state_ttl

    # ── DCR: client registration ──────────────────────────────────────────────

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        row = self._db.get_client(client_id)
        if row is None:
            return None
        return OAuthClientInformationFull(
            client_id=row["client_id"],
            client_secret=row["client_secret"],
            redirect_uris=[AnyUrl(u) for u in row["redirect_uris"]],
            client_name=row.get("client_name"),
            scope=row.get("scope"),
            token_endpoint_auth_method=row.get("token_endpoint_auth_method"),
        )

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        if not client_info.redirect_uris:
            raise RegistrationError(
                "invalid_redirect_uri", "At least one redirect URI is required"
            )
        self._db.save_client(
            client_id=client_info.client_id,
            client_secret=client_info.client_secret,  # None for public clients
            redirect_uris=[str(u) for u in client_info.redirect_uris],
            client_name=client_info.client_name,
            scope=client_info.scope,
            token_endpoint_auth_method=client_info.token_endpoint_auth_method,
            created_at=int(time.time()),
        )
        logger.info("DCR: registered client %s (%s)", client_info.client_id, client_info.client_name)

    def email_allowed(self, email: str) -> bool:
        """True if no domains are configured or the email ends in one of them."""
        if not self.allowed_domains:
            return bool(email)
        email = email.lower()
        return any(email.endswith(f"@{d}") for d in self.allowed_domains)

    # ── authorization: redirect to the upstream login ────────────────────────

    async def authorize(
        self, client: OAuthClientInformationFull, params: AuthorizationParams
    ) -> str:
        google_state = secrets.token_urlsafe(32)
        now = int(time.time())
        self._db.save_state(
            state=params.state or google_state,
            client_id=client.client_id,
            redirect_uri=str(params.redirect_uri),
            code_challenge=params.code_challenge,
            redirect_uri_provided_explicitly=params.redirect_uri_provided_explicitly,
            resource=params.resource,
            scopes=params.scopes,
            google_state=google_state,
            expires_at=now + self._state_ttl,
        )
        callback_uri = f"{self._base_url}{self.upstream.callback_path}"
        try:
            return await self.upstream.authorization_url(google_state, callback_uri)
        except UpstreamError as exc:
            raise AuthorizeError("temporarily_unavailable", str(exc)) from exc

    # ── code loading & exchange ───────────────────────────────────────────────

    async def load_authorization_code(
        self,
        client: OAuthClientInformationFull,
        authorization_code: str,
    ) -> AuthorizationCode | None:
        row = self._db.get_code(authorization_code)
        if row is None:
            return None
        if row["client_id"] != client.client_id:
            return None
        if row["expires_at"] < int(time.time()):
            self._db.delete_code(authorization_code)
            return None
        return AuthorizationCode(
            code=row["code"],
            client_id=row["client_id"],
            scopes=row["scopes"] or [],
            expires_at=float(row["expires_at"]),
            code_challenge=row["code_challenge"],
            redirect_uri=AnyUrl(row["redirect_uri"]),
            redirect_uri_provided_explicitly=row["redirect_uri_provided_explicitly"],
            resource=row.get("resource"),
        )

    async def exchange_authorization_code(
        self,
        client: OAuthClientInformationFull,
        authorization_code: AuthorizationCode,
    ) -> OAuthToken:
        row = self._db.get_code(authorization_code.code)
        if row is None:
            raise TokenError("invalid_grant", "Authorization code not found or already used")

        self._db.delete_code(authorization_code.code)

        user_email: str = row["user_email"]
        scopes: list[str] = row["scopes"] or []

        access_token = self._issue_jwt(user_email, scopes)
        refresh_token = secrets.token_hex(32)

        self._db.save_refresh_token(
            token=refresh_token,
            client_id=client.client_id,
            user_email=user_email,
            scopes=scopes,
            expires_at=int(time.time()) + self._refresh_token_ttl,
        )

        logger.info("Token issued for %s (client=%s)", user_email, client.client_id)
        return OAuthToken(
            access_token=access_token,
            token_type="bearer",
            expires_in=self._access_token_ttl,
            refresh_token=refresh_token,
            scope=" ".join(scopes) if scopes else None,
        )

    # ── refresh token ─────────────────────────────────────────────────────────

    async def load_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: str
    ) -> RefreshToken | None:
        row = self._db.get_refresh_token(refresh_token)
        if row is None:
            return None
        if row["client_id"] != client.client_id:
            return None
        if row["expires_at"] is not None and row["expires_at"] < int(time.time()):
            self._db.delete_refresh_token(refresh_token)
            return None
        return RefreshToken(
            token=row["token"],
            client_id=row["client_id"],
            scopes=row["scopes"],
            expires_at=row["expires_at"],
        )

    async def exchange_refresh_token(
        self,
        client: OAuthClientInformationFull,
        refresh_token: RefreshToken,
        scopes: list[str],
    ) -> OAuthToken:
        row = self._db.get_refresh_token(refresh_token.token)
        if row is None:
            raise TokenError("invalid_grant", "Refresh token not found or already used")

        effective_scopes = scopes if scopes else row["scopes"]
        if not all(s in row["scopes"] for s in effective_scopes):
            raise TokenError("invalid_scope", "Cannot expand scopes via refresh")

        user_email: str = row["user_email"]
        new_access_token = self._issue_jwt(user_email, effective_scopes)

        return OAuthToken(
            access_token=new_access_token,
            token_type="bearer",
            expires_in=self._access_token_ttl,
            refresh_token=refresh_token.token,
            scope=" ".join(effective_scopes) if effective_scopes else None,
        )

    # ── revocation ────────────────────────────────────────────────────────────

    async def revoke_token(
        self,
        client: OAuthClientInformationFull,
        token: str,
        token_type_hint: str | None,
    ) -> None:
        self._db.delete_refresh_token(token)

    # ── access token validation (used by MCPDualAuth) ─────────────────────────

    async def load_access_token(self, token: str) -> AccessToken | None:
        try:
            payload = jwt.decode(
                token,
                self._jwt_secret,
                algorithms=["HS256"],
                options={"require": ["sub", "exp"]},
            )
        except jwt.ExpiredSignatureError:
            return None
        except jwt.InvalidTokenError:
            return None

        email: str = payload.get("sub", "")
        if not self.email_allowed(email):
            return None

        return AccessToken(
            token=token,
            client_id=email,
            scopes=payload.get("scopes", []),
            expires_at=payload.get("exp"),
        )

    # ── upstream callback helper ──────────────────────────────────────────────

    def complete_authorization(
        self,
        google_state: str,
        user_email: str,
    ) -> tuple[str, str, str]:
        """Called by the upstream callback handler after a successful login.
        (`google_state` is the state sent to the upstream; v0.1 name.)

        Looks up the pending OAuth state, issues an authorization code, and
        returns (redirect_uri, code, original_client_state).

        Raises ValueError if google_state is unknown or expired.
        """
        state_row = self._db.get_state_by_google_state(google_state)
        if state_row is None:
            raise ValueError("Unknown or expired google_state")

        if state_row["expires_at"] < int(time.time()):
            self._db.delete_state(state_row["state"])
            raise ValueError("Authorization state expired")

        code = secrets.token_urlsafe(32)
        self._db.save_code(
            code=code,
            client_id=state_row["client_id"],
            user_email=user_email,
            redirect_uri=state_row["redirect_uri"],
            code_challenge=state_row["code_challenge"],
            redirect_uri_provided_explicitly=state_row["redirect_uri_provided_explicitly"],
            resource=state_row.get("resource"),
            scopes=state_row.get("scopes"),
            expires_at=int(time.time()) + self._code_ttl,
        )
        self._db.delete_state(state_row["state"])

        return state_row["redirect_uri"], code, state_row["state"] or ""

    # ── consent (between the upstream login and the MCP code) ─────────────────

    def pending_request(self, google_state: str) -> dict | None:
        """The waiting authorization for this upstream state: client_id, client_name,
        redirect_uri. None if unknown or expired."""
        row = self._db.get_state_by_google_state(google_state)
        if row is None or row["expires_at"] < int(time.time()):
            return None
        client = self._db.get_client(row["client_id"]) or {}
        return {
            "client_id": row["client_id"],
            "client_name": client.get("client_name") or "",
            "redirect_uri": row["redirect_uri"],
        }

    def consent_ticket(self, google_state: str, user_email: str) -> str:
        """Short-lived signed proof that `user_email` logged in for this state.
        It has an audience, so it is never accepted as an access token."""
        now = int(time.time())
        return jwt.encode(
            {"st": google_state, "em": user_email, "aud": _CONSENT_AUDIENCE,
             "iat": now, "exp": now + _CONSENT_TTL},
            self._jwt_secret, algorithm="HS256",
        )

    def read_consent_ticket(self, ticket: str) -> tuple[str, str] | None:
        try:
            payload = jwt.decode(
                ticket, self._jwt_secret, algorithms=["HS256"], audience=_CONSENT_AUDIENCE,
                options={"require": ["st", "em", "exp", "aud"]},
            )
        except jwt.InvalidTokenError:
            return None
        return payload["st"], payload["em"]

    def deny_authorization(self, google_state: str) -> tuple[str, str] | None:
        """The user said no: drop the waiting request. Returns (redirect_uri, client_state)."""
        row = self._db.get_state_by_google_state(google_state)
        if row is None:
            return None
        self._db.delete_state(row["state"])
        return row["redirect_uri"], row["state"] or ""

    # ── helpers ───────────────────────────────────────────────────────────────

    def _issue_jwt(self, user_email: str, scopes: list[str]) -> str:
        now = int(time.time())
        payload = {
            "sub": user_email,
            "email": user_email,
            "scopes": scopes,
            "iat": now,
            "exp": now + self._access_token_ttl,
        }
        return jwt.encode(payload, self._jwt_secret, algorithm="HS256")
