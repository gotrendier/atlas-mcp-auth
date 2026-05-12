from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class MCPAuthConfig:
    """All configuration for atlas-mcp-auth dual authentication.

    Required positional args:
        base_url:       Public base URL of the server (no trailing slash).
                        E.g. "https://my-server.fly.dev"
        allowed_domain: Email domain accepted for OAuth login.
                        E.g. "mycompany.com"

    Bearer (service-to-service):
        static_token:   Static Bearer token. If None, Bearer path is disabled.

    OAuth 2.1 via Google (all three must be set to activate):
        google_client_id
        google_client_secret
        jwt_secret:     HS256 signing key for access tokens (min 32 bytes).
        db_path:        SQLite file path. Default: oauth.db in cwd.

    MCP options:
        mcp_path:       Mount path for the MCP sub-app. Default: "/mcp".
        scopes:         OAuth scopes. Default: ["mcp"].
        resource_name:  Human-readable resource name in OAuth metadata.

    Token TTLs (seconds):
        access_token_ttl:   Default 3600 (1 h).
        refresh_token_ttl:  Default 2592000 (30 d).
        code_ttl:           Default 300 (5 min).
        state_ttl:          Default 600 (10 min).
    """

    base_url: str
    allowed_domain: str

    static_token: str | None = None
    google_client_id: str | None = None
    google_client_secret: str | None = None
    jwt_secret: str | None = None
    db_path: Path = field(default_factory=lambda: Path("oauth.db"))

    mcp_path: str = "/mcp"
    scopes: list[str] = field(default_factory=lambda: ["mcp"])
    resource_name: str = "MCP server"

    access_token_ttl: int = 3600
    refresh_token_ttl: int = 30 * 86400
    code_ttl: int = 300
    state_ttl: int = 600

    @property
    def oauth_enabled(self) -> bool:
        return bool(
            self.google_client_id
            and self.google_client_secret
            and self.jwt_secret
        )

    @property
    def resource_metadata_url(self) -> str:
        base = self.base_url.rstrip("/")
        path = self.mcp_path.strip("/")
        return f"{base}/.well-known/oauth-protected-resource/{path}"
