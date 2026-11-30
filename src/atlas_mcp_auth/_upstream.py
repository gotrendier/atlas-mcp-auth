"""Upstream identity providers: who actually logs the user in.

The MCP OAuth server (MCPOAuthProvider) issues its own tokens to MCP clients,
but delegates the user login to an upstream identity provider:

  - GoogleUpstream: Google OAuth 2.0 (the original behaviour, v0.1).
  - OIDCUpstream:   any OpenID Connect provider found by discovery
                    (Authentik, Keycloak, Okta…). Access policy lives in the
                    provider: a user it does not let through never comes back.

Both expose the same two calls:
  authorization_url(state, redirect_uri) -> URL to send the browser to
  fetch_email(code, redirect_uri)        -> the logged-in user's email
and the path of the callback route (callback_path).
"""
from __future__ import annotations

import asyncio
import logging
from urllib.parse import urlencode

import httpx

logger = logging.getLogger(__name__)

_GOOGLE_AUTHORIZE_URL = "https://accounts.google.com/o/oauth2/v2/auth"
_GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
_GOOGLE_USERINFO_URL = "https://www.googleapis.com/oauth2/v3/userinfo"

_TIMEOUT = 15.0


class UpstreamError(Exception):
    """The upstream provider failed or returned something unusable."""


class _BaseUpstream:
    name = "upstream"
    callback_path = "/oauth/callback"

    def __init__(
        self,
        client_id: str,
        client_secret: str,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        if not client_id or not client_secret:
            raise ValueError(f"{type(self).__name__} needs client_id and client_secret")
        self.client_id = client_id
        self.client_secret = client_secret
        self._transport = transport  # tests inject httpx.MockTransport

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=self._transport, timeout=_TIMEOUT)

    async def _endpoints(self) -> tuple[str, str, str]:
        """(authorization_endpoint, token_endpoint, userinfo_endpoint)."""
        raise NotImplementedError

    def _extra_authorize_params(self) -> dict[str, str]:
        return {}

    async def authorization_url(self, state: str, redirect_uri: str) -> str:
        authorize, _, _ = await self._endpoints()
        params = {
            "client_id": self.client_id,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": "openid email profile",
            "state": state,
            **self._extra_authorize_params(),
        }
        sep = "&" if "?" in authorize else "?"
        return f"{authorize}{sep}{urlencode(params)}"

    async def fetch_email(self, code: str, redirect_uri: str) -> str:
        _, token_url, userinfo_url = await self._endpoints()
        async with self._client() as client:
            resp = await client.post(
                token_url,
                data={
                    "code": code,
                    "client_id": self.client_id,
                    "client_secret": self.client_secret,
                    "redirect_uri": redirect_uri,
                    "grant_type": "authorization_code",
                },
                headers={"Accept": "application/json"},
            )
            if resp.status_code != 200:
                logger.error("%s token exchange failed: %s %s", self.name, resp.status_code, resp.text)
                raise UpstreamError(f"{self.name} token exchange failed")
            access_token = resp.json().get("access_token")
            if not access_token:
                raise UpstreamError(f"{self.name} did not return an access_token")

            info = await client.get(userinfo_url, headers={"Authorization": f"Bearer {access_token}"})
            if info.status_code != 200:
                logger.error("%s userinfo failed: %s", self.name, info.status_code)
                raise UpstreamError(f"Could not retrieve the user profile from {self.name}")

        email = str(info.json().get("email") or "").strip().lower()
        if not email:
            raise UpstreamError(f"{self.name} did not return an email")
        return email


class GoogleUpstream(_BaseUpstream):
    """Google OAuth 2.0. Callback at /oauth/google/callback (as in v0.1)."""

    name = "Google"
    callback_path = "/oauth/google/callback"

    async def _endpoints(self) -> tuple[str, str, str]:
        return _GOOGLE_AUTHORIZE_URL, _GOOGLE_TOKEN_URL, _GOOGLE_USERINFO_URL

    def _extra_authorize_params(self) -> dict[str, str]:
        return {"access_type": "online", "prompt": "select_account"}


class OIDCUpstream(_BaseUpstream):
    """Any OpenID Connect provider, configured from its issuer URL.

    The endpoints come from <issuer>/.well-known/openid-configuration, fetched
    on the first login and cached for the life of the process (a failed
    discovery is retried on the next login). Callback at /oauth/callback.

    For Authentik the issuer is the provider's "OpenID Configuration Issuer",
    e.g. https://auth.example.com/application/o/<application-slug>/
    """

    name = "OIDC provider"

    def __init__(
        self,
        issuer: str,
        client_id: str,
        client_secret: str,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        super().__init__(client_id, client_secret, transport)
        if not issuer:
            raise ValueError("OIDCUpstream needs an issuer URL")
        self.issuer = issuer.rstrip("/")
        self._cached: tuple[str, str, str] | None = None
        self._lock = asyncio.Lock()

    @property
    def discovery_url(self) -> str:
        return f"{self.issuer}/.well-known/openid-configuration"

    async def _endpoints(self) -> tuple[str, str, str]:
        if self._cached is not None:
            return self._cached
        async with self._lock:
            if self._cached is None:
                self._cached = await self._discover()
        return self._cached

    async def _discover(self) -> tuple[str, str, str]:
        try:
            async with self._client() as client:
                resp = await client.get(self.discovery_url, headers={"Accept": "application/json"})
        except httpx.HTTPError as exc:
            logger.error("OIDC discovery failed (%s): %s", self.discovery_url, exc)
            raise UpstreamError("OIDC discovery failed") from exc
        if resp.status_code != 200:
            logger.error("OIDC discovery failed (%s): %s", self.discovery_url, resp.status_code)
            raise UpstreamError("OIDC discovery failed")
        doc = resp.json()
        try:
            endpoints = (
                doc["authorization_endpoint"],
                doc["token_endpoint"],
                doc["userinfo_endpoint"],
            )
        except KeyError as exc:
            raise UpstreamError(f"OIDC discovery document has no {exc.args[0]}") from exc
        logger.info("OIDC discovery ok: %s", self.issuer)
        return endpoints
