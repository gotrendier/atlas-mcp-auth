from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class MCPAuthConfig:
    """All configuration for atlas-mcp-auth dual authentication.

    Required positional args:
        base_url:       Public base URL of the server (no trailing slash).
                        E.g. "https://my-server.fly.dev"
        allowed_domain: Email domain(s) accepted for OAuth login: "mycompany.com",
                        ["a.com", "b.com"] or "a.com,b.com". With an OIDC
                        upstream it may be None: the provider's policy decides.

    Bearer (service-to-service):
        static_token:   Static Bearer token. If None, Bearer path is disabled.

    OAuth 2.1, the user logs in with ONE upstream identity provider:
      Google (v0.1):    google_client_id + google_client_secret
      OpenID Connect:   oidc_issuer + oidc_client_id + oidc_client_secret
                        (Authentik, Keycloak…; endpoints by discovery)
      plus, either way:
        jwt_secret:     HS256 signing key for access tokens (min 32 bytes).
        db_path:        SQLite file path. Default: oauth.db in cwd.
      Setting both Google and OIDC raises ValueError.

    require_consent:    Show an approve/deny page naming the MCP client and its
                        redirect host after the upstream login. Default True.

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
    allowed_domain: str | Sequence[str] | None

    static_token: str | None = None
    google_client_id: str | None = None
    google_client_secret: str | None = None
    jwt_secret: str | None = None
    oidc_issuer: str | None = None
    oidc_client_id: str | None = None
    oidc_client_secret: str | None = None
    db_path: Path = field(default_factory=lambda: Path("oauth.db"))

    require_consent: bool = True
    mcp_path: str = "/mcp"
    scopes: list[str] = field(default_factory=lambda: ["mcp"])
    resource_name: str = "MCP server"

    access_token_ttl: int = 3600
    refresh_token_ttl: int = 30 * 86400
    code_ttl: int = 300
    state_ttl: int = 600

    def __post_init__(self) -> None:
        if self.google_configured and self.oidc_configured:
            raise ValueError("Configure either Google or OIDC login, not both")

    @property
    def google_configured(self) -> bool:
        return bool(self.google_client_id and self.google_client_secret)

    @property
    def oidc_configured(self) -> bool:
        return bool(self.oidc_issuer and self.oidc_client_id and self.oidc_client_secret)

    @property
    def upstream_kind(self) -> str | None:
        """"google", "oidc" or None (no complete upstream credentials)."""
        if self.oidc_configured:
            return "oidc"
        if self.google_configured:
            return "google"
        return None

    @property
    def oauth_enabled(self) -> bool:
        return bool(self.jwt_secret and self.upstream_kind)

    @property
    def resource_metadata_url(self) -> str:
        base = self.base_url.rstrip("/")
        path = self.mcp_path.strip("/")
        return f"{base}/.well-known/oauth-protected-resource/{path}"
