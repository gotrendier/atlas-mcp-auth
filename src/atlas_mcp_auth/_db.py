"""SQLite persistence for OAuth 2.1 state.

Tables: clients (DCR), states (pending auth), codes (auth codes), refresh tokens.
Access tokens are HS256 JWTs — verified locally, not stored.

Instantiate OAuthDB(path) once at startup and pass the instance to MCPOAuthProvider.
The database and schema are created on first instantiation.
"""
from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path


class OAuthDB:
    """SQLite-backed store for OAuth 2.1 clients, states, codes, and refresh tokens."""

    def __init__(self, path: Path) -> None:
        self._path = path
        self._init()

    # ── schema ────────────────────────────────────────────────────────────────

    def _init(self) -> None:
        with self._conn() as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS oauth_clients (
                    client_id                   TEXT PRIMARY KEY,
                    client_secret               TEXT NOT NULL,
                    redirect_uris               TEXT NOT NULL,
                    client_name                 TEXT,
                    scope                       TEXT,
                    token_endpoint_auth_method  TEXT,
                    created_at                  INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS oauth_states (
                    state          TEXT PRIMARY KEY,
                    client_id      TEXT NOT NULL,
                    redirect_uri   TEXT NOT NULL,
                    code_challenge TEXT NOT NULL,
                    redirect_uri_provided_explicitly INTEGER NOT NULL,
                    resource       TEXT,
                    scopes         TEXT,
                    google_state   TEXT UNIQUE,
                    expires_at     INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS oauth_codes (
                    code           TEXT PRIMARY KEY,
                    client_id      TEXT NOT NULL,
                    user_email     TEXT NOT NULL,
                    redirect_uri   TEXT NOT NULL,
                    code_challenge TEXT NOT NULL,
                    redirect_uri_provided_explicitly INTEGER NOT NULL,
                    resource       TEXT,
                    scopes         TEXT,
                    expires_at     INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS oauth_refresh_tokens (
                    token          TEXT PRIMARY KEY,
                    client_id      TEXT NOT NULL,
                    user_email     TEXT NOT NULL,
                    scopes         TEXT NOT NULL,
                    expires_at     INTEGER
                );
            """)
            # Migrations for columns added after initial schema.
            existing_cols = {row[1] for row in conn.execute("PRAGMA table_info(oauth_clients)")}
            if "scope" not in existing_cols:
                conn.execute("ALTER TABLE oauth_clients ADD COLUMN scope TEXT")
            conn.execute("UPDATE oauth_clients SET scope = 'mcp' WHERE scope IS NULL")
            if "token_endpoint_auth_method" not in existing_cols:
                conn.execute(
                    "ALTER TABLE oauth_clients ADD COLUMN token_endpoint_auth_method TEXT"
                )
            # Backfill: existing rows without auth_method were registered as confidential clients.
            conn.execute(
                "UPDATE oauth_clients SET token_endpoint_auth_method = 'client_secret_post'"
                " WHERE token_endpoint_auth_method IS NULL"
            )

    @contextmanager
    def _conn(self):
        conn = sqlite3.connect(str(self._path))
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    # ── clients ───────────────────────────────────────────────────────────────

    def save_client(
        self,
        client_id: str,
        client_secret: str | None,
        redirect_uris: list[str],
        client_name: str | None,
        scope: str | None,
        token_endpoint_auth_method: str | None,
        created_at: int,
    ) -> None:
        # Public clients (token_endpoint_auth_method="none") have no secret.
        # Store "" to satisfy NOT NULL; get_client converts it back to None.
        with self._conn() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO oauth_clients"
                " (client_id, client_secret, redirect_uris, client_name, scope,"
                "  token_endpoint_auth_method, created_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    client_id, client_secret or "", json.dumps(redirect_uris),
                    client_name, scope, token_endpoint_auth_method, created_at,
                ),
            )

    def get_client(self, client_id: str) -> dict | None:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM oauth_clients WHERE client_id = ?", (client_id,)
            ).fetchone()
        if row is None:
            return None
        d = dict(row)
        d["redirect_uris"] = json.loads(d["redirect_uris"])
        # Convert sentinel "" back to None so ClientAuthenticator skips secret
        # validation for public clients (token_endpoint_auth_method="none").
        if d.get("client_secret") == "":
            d["client_secret"] = None
        return d

    # ── pending authorization states ──────────────────────────────────────────

    def save_state(
        self,
        state: str,
        client_id: str,
        redirect_uri: str,
        code_challenge: str,
        redirect_uri_provided_explicitly: bool,
        resource: str | None,
        scopes: list[str] | None,
        google_state: str,
        expires_at: int,
    ) -> None:
        with self._conn() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO oauth_states"
                " (state, client_id, redirect_uri, code_challenge,"
                "  redirect_uri_provided_explicitly, resource, scopes,"
                "  google_state, expires_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    state, client_id, redirect_uri, code_challenge,
                    int(redirect_uri_provided_explicitly), resource,
                    json.dumps(scopes) if scopes is not None else None,
                    google_state, expires_at,
                ),
            )

    def get_state_by_google_state(self, google_state: str) -> dict | None:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM oauth_states WHERE google_state = ?", (google_state,)
            ).fetchone()
        if row is None:
            return None
        d = dict(row)
        d["redirect_uri_provided_explicitly"] = bool(d["redirect_uri_provided_explicitly"])
        if d["scopes"] is not None:
            d["scopes"] = json.loads(d["scopes"])
        return d

    def delete_state(self, state: str) -> None:
        with self._conn() as conn:
            conn.execute("DELETE FROM oauth_states WHERE state = ?", (state,))

    # ── authorization codes ───────────────────────────────────────────────────

    def save_code(
        self,
        code: str,
        client_id: str,
        user_email: str,
        redirect_uri: str,
        code_challenge: str,
        redirect_uri_provided_explicitly: bool,
        resource: str | None,
        scopes: list[str] | None,
        expires_at: int,
    ) -> None:
        with self._conn() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO oauth_codes"
                " (code, client_id, user_email, redirect_uri, code_challenge,"
                "  redirect_uri_provided_explicitly, resource, scopes, expires_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    code, client_id, user_email, redirect_uri, code_challenge,
                    int(redirect_uri_provided_explicitly), resource,
                    json.dumps(scopes) if scopes is not None else None,
                    expires_at,
                ),
            )

    def get_code(self, code: str) -> dict | None:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM oauth_codes WHERE code = ?", (code,)
            ).fetchone()
        if row is None:
            return None
        d = dict(row)
        d["redirect_uri_provided_explicitly"] = bool(d["redirect_uri_provided_explicitly"])
        if d["scopes"] is not None:
            d["scopes"] = json.loads(d["scopes"])
        return d

    def delete_code(self, code: str) -> None:
        with self._conn() as conn:
            conn.execute("DELETE FROM oauth_codes WHERE code = ?", (code,))

    # ── refresh tokens ────────────────────────────────────────────────────────

    def save_refresh_token(
        self,
        token: str,
        client_id: str,
        user_email: str,
        scopes: list[str],
        expires_at: int | None,
    ) -> None:
        with self._conn() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO oauth_refresh_tokens"
                " (token, client_id, user_email, scopes, expires_at)"
                " VALUES (?, ?, ?, ?, ?)",
                (token, client_id, user_email, json.dumps(scopes), expires_at),
            )

    def get_refresh_token(self, token: str) -> dict | None:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM oauth_refresh_tokens WHERE token = ?", (token,)
            ).fetchone()
        if row is None:
            return None
        d = dict(row)
        d["scopes"] = json.loads(d["scopes"])
        return d

    def delete_refresh_token(self, token: str) -> None:
        with self._conn() as conn:
            conn.execute("DELETE FROM oauth_refresh_tokens WHERE token = ?", (token,))
