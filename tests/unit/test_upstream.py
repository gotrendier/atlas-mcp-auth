"""Unit tests for the upstream identity providers and the domain rules."""
from __future__ import annotations

from urllib.parse import parse_qs, urlparse

import httpx
import pytest

from atlas_mcp_auth._config import MCPAuthConfig
from atlas_mcp_auth._db import OAuthDB
from atlas_mcp_auth._provider import MCPOAuthProvider, normalize_domains
from atlas_mcp_auth._upstream import GoogleUpstream, OIDCUpstream, UpstreamError

ISSUER = "https://auth.example.com/application/o/my-app/"
DISCOVERY = {
    "issuer": ISSUER,
    "authorization_endpoint": "https://auth.example.com/application/o/authorize/",
    "token_endpoint": "https://auth.example.com/application/o/token/",
    "userinfo_endpoint": "https://auth.example.com/application/o/userinfo/",
}


def oidc_transport(email: str = "Ana@Example.com", calls: list | None = None) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        if calls is not None:
            calls.append(str(request.url))
        url = str(request.url)
        if url.endswith("/.well-known/openid-configuration"):
            return httpx.Response(200, json=DISCOVERY)
        if url == DISCOVERY["token_endpoint"]:
            body = parse_qs(request.content.decode())
            if body.get("code") != ["good"] or body.get("client_secret") != ["csecret"]:
                return httpx.Response(400, json={"error": "invalid_grant"})
            return httpx.Response(200, json={"access_token": "at", "token_type": "Bearer"})
        if url == DISCOVERY["userinfo_endpoint"]:
            assert request.headers["authorization"] == "Bearer at"
            return httpx.Response(200, json={"email": email, "sub": "x"})
        return httpx.Response(404)

    return httpx.MockTransport(handler)


class TestOIDCUpstream:
    async def test_authorization_url_from_discovery(self):
        up = OIDCUpstream(ISSUER, "cid", "csecret", transport=oidc_transport())
        url = await up.authorization_url("st", "https://mcp.example.com/oauth/callback")
        parsed = urlparse(url)
        assert f"{parsed.scheme}://{parsed.netloc}{parsed.path}" == DISCOVERY["authorization_endpoint"]
        qs = parse_qs(parsed.query)
        assert qs["client_id"] == ["cid"]
        assert qs["state"] == ["st"]
        assert qs["redirect_uri"] == ["https://mcp.example.com/oauth/callback"]
        assert qs["scope"] == ["openid email profile"]
        assert "prompt" not in qs  # Google-only parameters are not sent

    async def test_discovery_cached(self):
        calls: list = []
        up = OIDCUpstream(ISSUER, "cid", "csecret", transport=oidc_transport(calls=calls))
        await up.authorization_url("a", "https://x/cb")
        await up.authorization_url("b", "https://x/cb")
        assert sum(c.endswith("openid-configuration") for c in calls) == 1
        assert calls[0] == "https://auth.example.com/application/o/my-app/.well-known/openid-configuration"

    async def test_failed_discovery_raises_and_retries(self):
        n = {"calls": 0}

        def handler(request):
            n["calls"] += 1
            return httpx.Response(500) if n["calls"] == 1 else httpx.Response(200, json=DISCOVERY)

        up = OIDCUpstream(ISSUER, "cid", "csecret", transport=httpx.MockTransport(handler))
        with pytest.raises(UpstreamError):
            await up.authorization_url("a", "https://x/cb")
        assert (await up.authorization_url("a", "https://x/cb")).startswith(DISCOVERY["authorization_endpoint"])

    async def test_discovery_missing_endpoint(self):
        doc = {k: v for k, v in DISCOVERY.items() if k != "userinfo_endpoint"}
        up = OIDCUpstream(ISSUER, "cid", "csecret",
                          transport=httpx.MockTransport(lambda r: httpx.Response(200, json=doc)))
        with pytest.raises(UpstreamError, match="userinfo_endpoint"):
            await up.authorization_url("a", "https://x/cb")

    async def test_fetch_email_lowercased(self):
        up = OIDCUpstream(ISSUER, "cid", "csecret", transport=oidc_transport())
        assert await up.fetch_email("good", "https://x/cb") == "ana@example.com"

    async def test_fetch_email_bad_code(self):
        up = OIDCUpstream(ISSUER, "cid", "csecret", transport=oidc_transport())
        with pytest.raises(UpstreamError, match="token exchange"):
            await up.fetch_email("bad", "https://x/cb")

    async def test_fetch_email_without_email(self):
        up = OIDCUpstream(ISSUER, "cid", "csecret", transport=oidc_transport(email=""))
        with pytest.raises(UpstreamError, match="email"):
            await up.fetch_email("good", "https://x/cb")

    def test_requires_credentials(self):
        with pytest.raises(ValueError):
            OIDCUpstream(ISSUER, "cid", "")
        with pytest.raises(ValueError):
            OIDCUpstream("", "cid", "s")

    def test_callback_paths(self):
        assert OIDCUpstream(ISSUER, "c", "s").callback_path == "/oauth/callback"
        assert GoogleUpstream("c", "s").callback_path == "/oauth/google/callback"


class TestGoogleUpstream:
    async def test_authorization_url_unchanged_from_v01(self):
        url = await GoogleUpstream("gid", "gs").authorization_url("st", "https://x/oauth/google/callback")
        assert url.startswith("https://accounts.google.com/o/oauth2/v2/auth?")
        qs = parse_qs(urlparse(url).query)
        assert qs["prompt"] == ["select_account"]
        assert qs["access_type"] == ["online"]


class TestDomains:
    @pytest.mark.parametrize(
        "value, expected",
        [
            ("a.com", ("a.com",)),
            ("a.com, @B.com", ("a.com", "b.com")),
            (["a.com", "b.com"], ("a.com", "b.com")),
            (None, ()),
            ("", ()),
        ],
    )
    def test_normalize(self, value, expected):
        assert normalize_domains(value) == expected

    def _provider(self, tmp_path, allowed, upstream=None):
        return MCPOAuthProvider(
            google_client_id="g", google_client_secret="s", jwt_secret="x" * 32,
            base_url="https://e.com", allowed_domain=allowed, db=OAuthDB(tmp_path / "o.db"),
            upstream=upstream,
        )

    def test_several_domains(self, tmp_path):
        p = self._provider(tmp_path, "a.com,a.com.co")
        assert p.email_allowed("x@a.com")
        assert p.email_allowed("x@A.com.co")
        assert not p.email_allowed("x@b.com")
        assert not p.email_allowed("x@evil-a.com")

    def test_no_domains_with_oidc_allows_any(self, tmp_path):
        p = self._provider(tmp_path, None, upstream=OIDCUpstream(ISSUER, "c", "s"))
        assert p.email_allowed("x@anything.org")
        assert not p.email_allowed("")

    def test_no_domains_with_google_refused(self, tmp_path):
        with pytest.raises(ValueError, match="allowed_domain"):
            self._provider(tmp_path, None)

    async def test_access_token_checked_against_all_domains(self, tmp_path):
        p = self._provider(tmp_path, ["a.com", "b.mx"])
        assert await p.load_access_token(p._issue_jwt("u@b.mx", ["mcp"])) is not None
        assert await p.load_access_token(p._issue_jwt("u@c.com", ["mcp"])) is None


class TestConfigOIDC:
    def test_oidc_enabled(self):
        cfg = MCPAuthConfig(base_url="https://x", allowed_domain=None, oidc_issuer=ISSUER,
                            oidc_client_id="c", oidc_client_secret="s", jwt_secret="j")
        assert cfg.oauth_enabled and cfg.upstream_kind == "oidc"

    def test_oidc_incomplete(self):
        cfg = MCPAuthConfig(base_url="https://x", allowed_domain=None, oidc_issuer=ISSUER,
                            oidc_client_id="c", jwt_secret="j")
        assert not cfg.oauth_enabled and cfg.upstream_kind is None

    def test_google_and_oidc_refused(self):
        with pytest.raises(ValueError, match="not both"):
            MCPAuthConfig(base_url="https://x", allowed_domain="x.com", google_client_id="g",
                          google_client_secret="gs", oidc_issuer=ISSUER, oidc_client_id="c",
                          oidc_client_secret="s")
