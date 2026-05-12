"""Unit tests for MCPAuthConfig."""
from __future__ import annotations

from pathlib import Path

import pytest

from atlas_mcp_auth._config import MCPAuthConfig


class TestOAuthEnabled:
    def test_true_when_all_three_set(self):
        cfg = MCPAuthConfig(
            base_url="https://x.com",
            allowed_domain="x.com",
            google_client_id="gid",
            google_client_secret="gsecret",
            jwt_secret="jwtsecret",
        )
        assert cfg.oauth_enabled is True

    def test_false_when_client_id_missing(self):
        cfg = MCPAuthConfig(
            base_url="https://x.com",
            allowed_domain="x.com",
            google_client_secret="gsecret",
            jwt_secret="jwtsecret",
        )
        assert cfg.oauth_enabled is False

    def test_false_when_client_secret_missing(self):
        cfg = MCPAuthConfig(
            base_url="https://x.com",
            allowed_domain="x.com",
            google_client_id="gid",
            jwt_secret="jwtsecret",
        )
        assert cfg.oauth_enabled is False

    def test_false_when_jwt_secret_missing(self):
        cfg = MCPAuthConfig(
            base_url="https://x.com",
            allowed_domain="x.com",
            google_client_id="gid",
            google_client_secret="gsecret",
        )
        assert cfg.oauth_enabled is False

    def test_false_when_none_set(self):
        cfg = MCPAuthConfig(base_url="https://x.com", allowed_domain="x.com")
        assert cfg.oauth_enabled is False


class TestResourceMetadataUrl:
    def test_default_mcp_path(self):
        cfg = MCPAuthConfig(base_url="https://my-server.fly.dev", allowed_domain="x.com")
        assert cfg.resource_metadata_url == (
            "https://my-server.fly.dev/.well-known/oauth-protected-resource/mcp"
        )

    def test_custom_mcp_path(self):
        cfg = MCPAuthConfig(
            base_url="https://my-server.fly.dev",
            allowed_domain="x.com",
            mcp_path="/api/mcp",
        )
        assert cfg.resource_metadata_url == (
            "https://my-server.fly.dev/.well-known/oauth-protected-resource/api/mcp"
        )

    def test_trailing_slash_stripped_from_base_url(self):
        cfg = MCPAuthConfig(base_url="https://x.com/", allowed_domain="x.com")
        assert not cfg.resource_metadata_url.startswith("https://x.com//")

    def test_default_db_path(self):
        cfg = MCPAuthConfig(base_url="https://x.com", allowed_domain="x.com")
        assert cfg.db_path == Path("oauth.db")

    def test_default_scopes(self):
        cfg = MCPAuthConfig(base_url="https://x.com", allowed_domain="x.com")
        assert cfg.scopes == ["mcp"]

    def test_default_ttls(self):
        cfg = MCPAuthConfig(base_url="https://x.com", allowed_domain="x.com")
        assert cfg.access_token_ttl == 3600
        assert cfg.refresh_token_ttl == 30 * 86400
        assert cfg.code_ttl == 300
        assert cfg.state_ttl == 600
