# atlas-mcp-auth

Dual-auth ASGI middleware for MCP servers. Supports two authentication paths on the same `/mcp` endpoint:

| Client | Mechanism |
|--------|-----------|
| Claude Code / Desktop, war-room, scripts | Static Bearer token (`MCP_AUTH_TOKEN`) |
| Claude.ai web | OAuth 2.1 + DCR (RFC 7591) via Google, domain-restricted |

## Installation

```bash
pip install "atlas-mcp-auth @ git+https://github.com/gotrendier/atlas-mcp-auth.git@v0.1.0"
```

## Quickstart

```python
import os
from pathlib import Path
from fastapi import FastAPI
from contextlib import asynccontextmanager
from atlas_mcp_auth import MCPAuthConfig, setup_mcp_auth

config = MCPAuthConfig(
    base_url=os.environ["MCP_BASE_URL"],       # "https://my-server.fly.dev"
    allowed_domain="mycompany.com",             # Google login domain restriction
    static_token=os.getenv("MCP_AUTH_TOKEN"),  # Bearer token; None = disabled
    google_client_id=os.getenv("GOOGLE_CLIENT_ID"),
    google_client_secret=os.getenv("GOOGLE_CLIENT_SECRET"),
    jwt_secret=os.getenv("JWT_SECRET"),         # openssl rand -hex 32
    db_path=Path("/data/oauth.db"),
)

mcp = create_mcp_server(...)  # your FastMCP / MCP server

@asynccontextmanager
async def lifespan(app):
    async with mcp.session_manager.run():
        yield

app = FastAPI(lifespan=lifespan)

@app.get("/health")
def health():
    return {"status": "ok"}

auth = setup_mcp_auth(mcp.streamable_http_app(), config)
auth.apply(app)   # mounts /mcp, OAuth routes, path normalizer
```

## Auth behaviour

- **Neither** `static_token` nor OAuth credentials set → `/mcp` returns **503** (fail-closed).
- Only `static_token` set → Bearer-only mode; OAuth routes are not mounted.
- OAuth credentials (`GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `JWT_SECRET`) all set → dual-auth mode; Bearer clients continue to work.
- OAuth credentials **partially** set → OAuth is silently disabled; Bearer still works.

Authenticated OAuth users are available in the ASGI scope as `scope["mcp_user"]` (the user's email).

## Required secrets

| Secret | Description |
|--------|-------------|
| `MCP_AUTH_TOKEN` | Static Bearer token for service-to-service clients |
| `GOOGLE_CLIENT_ID` | Google OAuth2 app client ID |
| `GOOGLE_CLIENT_SECRET` | Google OAuth2 app client secret |
| `JWT_SECRET` | HS256 signing key (`openssl rand -hex 32`) |

Required env var (not a secret — it is the public URL):
```
MCP_BASE_URL=https://my-server.fly.dev
```

Google Cloud Console setup: add `https://my-server.fly.dev/oauth/google/callback` as an authorized redirect URI.

## Endpoints added by auth.apply()

| Endpoint | Purpose |
|----------|---------|
| `POST /register` | DCR — claude.ai registers automatically |
| `GET /authorize` | Starts OAuth flow → redirects to Google |
| `POST /token` | Code/refresh → access token (JWT) |
| `POST /revoke` | Token revocation |
| `GET /oauth/google/callback` | Google callback |
| `GET /.well-known/oauth-authorization-server` | AS metadata (RFC 8414) |
| `GET /.well-known/oauth-protected-resource/mcp` | PRM (RFC 9728) |

## Configuration reference

```python
MCPAuthConfig(
    base_url="https://my-server.fly.dev",  # required; no trailing slash
    allowed_domain="mycompany.com",         # required; email domain for OAuth

    static_token=None,                     # Bearer token or None
    google_client_id=None,                 # Google OAuth credentials
    google_client_secret=None,
    jwt_secret=None,
    db_path=Path("oauth.db"),              # SQLite file for OAuth state

    mcp_path="/mcp",                       # mount path for the MCP sub-app
    scopes=["mcp"],                        # OAuth scopes
    resource_name="MCP server",            # name in OAuth metadata

    access_token_ttl=3600,                 # JWT access token TTL (seconds)
    refresh_token_ttl=30 * 86400,          # refresh token TTL
    code_ttl=300,                          # auth code TTL
    state_ttl=600,                         # pending state TTL
)
```

## Known limitations

- **SQLite only.** Alternative backends are not supported in v0.1.
- **Google only.** No other identity providers.
- **Stale rows accumulate.** Expired states/codes/tokens are cleaned up lazily (on access) but no background sweep runs. Add a periodic `DELETE WHERE expires_at < now()` if needed.
- **`JWT_SECRET` rotation** invalidates all active OAuth sessions (no grace period).
- **No rate limiting.** Bearer token limits *who* can call but not *how often*.

## Design decisions vs pulse

This package is extracted from the auth pattern first implemented in pulse. Key divergences:

| Aspect | pulse | atlas-mcp-auth |
|--------|-------|----------------|
| `_ALLOWED_DOMAIN` | Hardcoded `"gotrendier.com"` | Constructor parameter |
| OAuth DB | Module-level globals (`oauth_db.py`) | `OAuthDB` class (instance-scoped) |
| Auth user key | `scope["pulse_user"]` | `scope["mcp_user"]` |
| `MCPPathNormalizer` | Private `_MCPPathNormalizer` in app.py | Public class, path configurable |
| Error messages | Spanish | English |
| Token TTLs | Module-level constants | `MCPAuthConfig` fields |
| Wiring | `create_app()` handles everything | `setup_mcp_auth()` + `MCPAuthSetup.apply()` |
