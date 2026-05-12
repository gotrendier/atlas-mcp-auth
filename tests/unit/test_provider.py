"""Unit tests for MCPOAuthProvider."""
from __future__ import annotations

import time

import jwt
import pytest

from atlas_mcp_auth._db import OAuthDB
from atlas_mcp_auth._provider import MCPOAuthProvider


_JWT_SECRET = "test-secret-at-least-32-bytes-long!!"
_ALLOWED_DOMAIN = "example.com"


@pytest.fixture
def db(tmp_path) -> OAuthDB:
    return OAuthDB(tmp_path / "oauth.db")


@pytest.fixture
def provider(db) -> MCPOAuthProvider:
    return MCPOAuthProvider(
        google_client_id="gid",
        google_client_secret="gsecret",
        jwt_secret=_JWT_SECRET,
        base_url="https://example.com",
        allowed_domain=_ALLOWED_DOMAIN,
        db=db,
    )


# ── load_access_token ─────────────────────────────────────────────────────────


class TestLoadAccessToken:
    async def test_returns_access_token_for_valid_jwt(self, provider):
        token = provider._issue_jwt(f"user@{_ALLOWED_DOMAIN}", ["mcp"])
        result = await provider.load_access_token(token)
        assert result is not None
        assert result.client_id == f"user@{_ALLOWED_DOMAIN}"

    async def test_returns_none_for_expired_jwt(self, provider):
        now = int(time.time())
        payload = {
            "sub": f"user@{_ALLOWED_DOMAIN}",
            "email": f"user@{_ALLOWED_DOMAIN}",
            "scopes": ["mcp"],
            "iat": now - 7200,
            "exp": now - 3600,
        }
        token = jwt.encode(payload, _JWT_SECRET, algorithm="HS256")
        result = await provider.load_access_token(token)
        assert result is None

    async def test_returns_none_for_wrong_domain(self, provider):
        token = provider._issue_jwt("user@other.com", ["mcp"])
        result = await provider.load_access_token(token)
        assert result is None

    async def test_returns_none_for_invalid_signature(self, provider):
        token = provider._issue_jwt(f"user@{_ALLOWED_DOMAIN}", ["mcp"])
        tampered = token[:-4] + "xxxx"
        result = await provider.load_access_token(tampered)
        assert result is None

    async def test_returns_none_for_garbage_token(self, provider):
        result = await provider.load_access_token("not.a.jwt")
        assert result is None

    async def test_scopes_preserved(self, provider):
        token = provider._issue_jwt(f"user@{_ALLOWED_DOMAIN}", ["mcp", "read"])
        result = await provider.load_access_token(token)
        assert result.scopes == ["mcp", "read"]


# ── complete_authorization ────────────────────────────────────────────────────


class TestCompleteAuthorization:
    def test_raises_for_unknown_google_state(self, provider):
        with pytest.raises(ValueError, match="Unknown or expired"):
            provider.complete_authorization("noexist", f"user@{_ALLOWED_DOMAIN}")

    def test_raises_for_expired_state(self, provider, db):
        db.save_state(
            state="state1",
            client_id="c1",
            redirect_uri="https://client.example.com/cb",
            code_challenge="challenge",
            redirect_uri_provided_explicitly=True,
            resource=None,
            scopes=["mcp"],
            google_state="gs1",
            expires_at=int(time.time()) - 1,  # already expired
        )
        with pytest.raises(ValueError, match="expired"):
            provider.complete_authorization("gs1", f"user@{_ALLOWED_DOMAIN}")

    def test_returns_redirect_uri_code_and_state(self, provider, db):
        db.save_state(
            state="state2",
            client_id="c1",
            redirect_uri="https://client.example.com/cb",
            code_challenge="challenge",
            redirect_uri_provided_explicitly=True,
            resource=None,
            scopes=["mcp"],
            google_state="gs2",
            expires_at=int(time.time()) + 600,
        )
        redirect_uri, code, client_state = provider.complete_authorization(
            "gs2", f"user@{_ALLOWED_DOMAIN}"
        )
        assert redirect_uri == "https://client.example.com/cb"
        assert len(code) > 0
        assert client_state == "state2"

    def test_state_deleted_after_use(self, provider, db):
        db.save_state(
            state="state3",
            client_id="c1",
            redirect_uri="https://client.example.com/cb",
            code_challenge="ch",
            redirect_uri_provided_explicitly=False,
            resource=None,
            scopes=["mcp"],
            google_state="gs3",
            expires_at=int(time.time()) + 600,
        )
        provider.complete_authorization("gs3", f"user@{_ALLOWED_DOMAIN}")
        assert db.get_state_by_google_state("gs3") is None

    def test_code_saved_to_db(self, provider, db):
        db.save_state(
            state="state4",
            client_id="c1",
            redirect_uri="https://client.example.com/cb",
            code_challenge="ch",
            redirect_uri_provided_explicitly=False,
            resource=None,
            scopes=["mcp"],
            google_state="gs4",
            expires_at=int(time.time()) + 600,
        )
        _, code, _ = provider.complete_authorization("gs4", f"user@{_ALLOWED_DOMAIN}")
        row = db.get_code(code)
        assert row is not None
        assert row["user_email"] == f"user@{_ALLOWED_DOMAIN}"


# ── _issue_jwt ────────────────────────────────────────────────────────────────


class TestIssueJwt:
    def test_sub_and_email_match(self, provider):
        email = f"test@{_ALLOWED_DOMAIN}"
        token = provider._issue_jwt(email, ["mcp"])
        payload = jwt.decode(token, _JWT_SECRET, algorithms=["HS256"])
        assert payload["sub"] == email
        assert payload["email"] == email

    def test_exp_is_in_future(self, provider):
        token = provider._issue_jwt(f"u@{_ALLOWED_DOMAIN}", [])
        payload = jwt.decode(token, _JWT_SECRET, algorithms=["HS256"])
        assert payload["exp"] > int(time.time())

    def test_custom_ttl_respected(self, db):
        prov = MCPOAuthProvider(
            google_client_id="g",
            google_client_secret="gs",
            jwt_secret=_JWT_SECRET,
            base_url="https://example.com",
            allowed_domain=_ALLOWED_DOMAIN,
            db=db,
            access_token_ttl=60,
        )
        before = int(time.time())
        token = prov._issue_jwt(f"u@{_ALLOWED_DOMAIN}", [])
        payload = jwt.decode(token, _JWT_SECRET, algorithms=["HS256"])
        assert payload["exp"] <= before + 65  # allow 5s clock tolerance
