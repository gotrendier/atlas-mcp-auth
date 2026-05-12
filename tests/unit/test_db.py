"""Unit tests for OAuthDB — SQLite persistence layer."""
from __future__ import annotations

import time

import pytest

from atlas_mcp_auth._db import OAuthDB


@pytest.fixture
def db(tmp_path) -> OAuthDB:
    return OAuthDB(tmp_path / "oauth.db")


# ── schema ────────────────────────────────────────────────────────────────────


class TestSchema:
    def test_creates_clients_table(self, db, tmp_path):
        import sqlite3
        conn = sqlite3.connect(str(tmp_path / "oauth.db"))
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        conn.close()
        assert "oauth_clients" in tables
        assert "oauth_states" in tables
        assert "oauth_codes" in tables
        assert "oauth_refresh_tokens" in tables

    def test_migration_adds_scope_column(self, tmp_path):
        """Existing DB without scope column gets it on init."""
        import sqlite3
        path = tmp_path / "old.db"
        conn = sqlite3.connect(str(path))
        conn.execute(
            "CREATE TABLE oauth_clients ("
            "client_id TEXT PRIMARY KEY, client_secret TEXT NOT NULL,"
            "redirect_uris TEXT NOT NULL, client_name TEXT,"
            "token_endpoint_auth_method TEXT, created_at INTEGER NOT NULL)"
        )
        conn.commit()
        conn.close()

        db = OAuthDB(path)
        cols = db._get_client_columns()
        assert "scope" in cols

    def test_migration_adds_auth_method_column(self, tmp_path):
        import sqlite3
        path = tmp_path / "old2.db"
        conn = sqlite3.connect(str(path))
        conn.execute(
            "CREATE TABLE oauth_clients ("
            "client_id TEXT PRIMARY KEY, client_secret TEXT NOT NULL,"
            "redirect_uris TEXT NOT NULL, client_name TEXT,"
            "scope TEXT, created_at INTEGER NOT NULL)"
        )
        conn.commit()
        conn.close()

        db = OAuthDB(path)
        cols = db._get_client_columns()
        assert "token_endpoint_auth_method" in cols


# ── clients ───────────────────────────────────────────────────────────────────


class TestClients:
    def test_save_and_get(self, db):
        db.save_client(
            client_id="c1",
            client_secret="secret",
            redirect_uris=["https://example.com/cb"],
            client_name="Test",
            scope="mcp",
            token_endpoint_auth_method="client_secret_post",
            created_at=1000,
        )
        row = db.get_client("c1")
        assert row is not None
        assert row["client_id"] == "c1"
        assert row["redirect_uris"] == ["https://example.com/cb"]
        assert row["scope"] == "mcp"

    def test_get_returns_none_for_missing(self, db):
        assert db.get_client("nonexistent") is None

    def test_public_client_secret_roundtrip(self, db):
        """None secret stored as '' and returned as None (public client)."""
        db.save_client(
            client_id="pub",
            client_secret=None,
            redirect_uris=["https://example.com/cb"],
            client_name=None,
            scope="mcp",
            token_endpoint_auth_method="none",
            created_at=1000,
        )
        row = db.get_client("pub")
        assert row["client_secret"] is None

    def test_replace_existing(self, db):
        for secret in ("s1", "s2"):
            db.save_client("c1", secret, ["https://a.com"], None, "mcp", "none", 1000)
        row = db.get_client("c1")
        assert row["client_secret"] == "s2"


# ── states ────────────────────────────────────────────────────────────────────


class TestStates:
    def test_save_and_get_by_google_state(self, db):
        db.save_state(
            state="s1",
            client_id="c1",
            redirect_uri="https://example.com/cb",
            code_challenge="ch",
            redirect_uri_provided_explicitly=True,
            resource=None,
            scopes=["mcp"],
            google_state="gs1",
            expires_at=int(time.time()) + 600,
        )
        row = db.get_state_by_google_state("gs1")
        assert row is not None
        assert row["state"] == "s1"
        assert row["scopes"] == ["mcp"]
        assert row["redirect_uri_provided_explicitly"] is True

    def test_get_returns_none_for_missing(self, db):
        assert db.get_state_by_google_state("noexist") is None

    def test_delete(self, db):
        db.save_state("s1", "c1", "https://x.com", "ch", False, None, None, "gs1", 9999)
        db.delete_state("s1")
        assert db.get_state_by_google_state("gs1") is None

    def test_null_scopes_roundtrip(self, db):
        db.save_state("s2", "c1", "https://x.com", "ch", False, None, None, "gs2", 9999)
        row = db.get_state_by_google_state("gs2")
        assert row["scopes"] is None


# ── codes ─────────────────────────────────────────────────────────────────────


class TestCodes:
    def test_save_and_get(self, db):
        db.save_code(
            code="code1",
            client_id="c1",
            user_email="user@example.com",
            redirect_uri="https://example.com/cb",
            code_challenge="ch",
            redirect_uri_provided_explicitly=False,
            resource=None,
            scopes=["mcp"],
            expires_at=int(time.time()) + 300,
        )
        row = db.get_code("code1")
        assert row is not None
        assert row["user_email"] == "user@example.com"
        assert row["scopes"] == ["mcp"]

    def test_get_returns_none_for_missing(self, db):
        assert db.get_code("noexist") is None

    def test_delete(self, db):
        db.save_code("c1", "cl1", "u@e.com", "https://x.com", "ch", True, None, None, 9999)
        db.delete_code("c1")
        assert db.get_code("c1") is None


# ── refresh tokens ────────────────────────────────────────────────────────────


class TestRefreshTokens:
    def test_save_and_get(self, db):
        db.save_refresh_token(
            token="rt1",
            client_id="c1",
            user_email="user@example.com",
            scopes=["mcp"],
            expires_at=int(time.time()) + 86400,
        )
        row = db.get_refresh_token("rt1")
        assert row is not None
        assert row["scopes"] == ["mcp"]
        assert row["user_email"] == "user@example.com"

    def test_get_returns_none_for_missing(self, db):
        assert db.get_refresh_token("noexist") is None

    def test_delete(self, db):
        db.save_refresh_token("rt1", "c1", "u@e.com", ["mcp"], None)
        db.delete_refresh_token("rt1")
        assert db.get_refresh_token("rt1") is None

    def test_null_expires_at(self, db):
        db.save_refresh_token("rt2", "c1", "u@e.com", ["mcp"], None)
        row = db.get_refresh_token("rt2")
        assert row["expires_at"] is None


# ── helper (exposes private for migration test) ────────────────────────────────

def _patch_helper(db_class):
    """Monkey-patch a helper onto OAuthDB for column inspection in tests."""
    import sqlite3

    def _get_client_columns(self) -> set[str]:
        conn = sqlite3.connect(str(self._path))
        cols = {row[1] for row in conn.execute("PRAGMA table_info(oauth_clients)")}
        conn.close()
        return cols

    db_class._get_client_columns = _get_client_columns


_patch_helper(OAuthDB)
