# atlas-mcp-auth

Dual-auth ASGI middleware for MCP servers. Supports two authentication paths on the same `/mcp` endpoint:

| Client | Mechanism |
|--------|-----------|
| Claude Code / Desktop, war-room, scripts | Static Bearer token (`MCP_AUTH_TOKEN`) |
| Claude.ai web, Claude Code | OAuth 2.1 + DCR (RFC 7591); the user logs in with Google (domain-restricted) or with any OpenID Connect provider such as Authentik |

## Installation

```bash
pip install "atlas-mcp-auth @ git+https://github.com/gotrendier/atlas-mcp-auth.git@v0.2.0"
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

# Or log in through an OpenID Connect provider (Authentik, Keycloak…) instead of Google.
# Who may enter is then decided by the provider's policies; allowed_domain may be None
# or a list as an extra safety net.
config = MCPAuthConfig(
    base_url=os.environ["MCP_BASE_URL"],
    allowed_domain=None,                       # or ["mycompany.com", "mycompany.mx"]
    oidc_issuer=os.environ["OIDC_ISSUER"],     # "https://auth.example.com/application/o/my-app/"
    oidc_client_id=os.environ["OIDC_CLIENT_ID"],
    oidc_client_secret=os.environ["OIDC_CLIENT_SECRET"],
    jwt_secret=os.environ["JWT_SECRET"],
    db_path=Path("/data/oauth.db"),
    refresh_token_ttl=7 * 86400,               # re-login (and re-check the policy) weekly
)

auth = setup_mcp_auth(mcp.streamable_http_app(), config)
auth.apply(app)   # mounts /mcp, OAuth routes, path normalizer
```

## Auth behaviour

- **Neither** `static_token` nor OAuth credentials set → `/mcp` returns **503** (fail-closed).
- Only `static_token` set → Bearer-only mode; OAuth routes are not mounted.
- OAuth credentials all set (`JWT_SECRET` plus either the Google pair or the OIDC trio) → dual-auth mode; Bearer clients continue to work.
- Google **and** OIDC credentials both set → `ValueError` at config time.
- **Consent page** (`require_consent=True`, the default since v0.2.0): after the upstream login the user sees which
  client (its registered name) wants access, as whom, and the host the code will be sent to, and clicks Allow or
  Deny. Reason: the upstream login is silent when the user already has a session (Google, Authentik with implicit
  consent) and any client can register itself, so without it a crafted `/authorize` link from a malicious client
  would get a token for whoever clicks it (the "confused deputy" of the MCP security best practices). The page is
  served with `frame-ancestors 'none'`; the Allow form carries a 5-minute signed ticket that only works once.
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

### OpenID Connect (e.g. Authentik)

| Secret / setting | Description |
|------------------|-------------|
| `oidc_issuer` | The provider's issuer URL; endpoints come from `<issuer>/.well-known/openid-configuration` (fetched on the first login, cached) |
| `oidc_client_id`, `oidc_client_secret` | A **confidential** client of the provider |

Authentik setup: an OAuth2/OpenID provider (confidential, grant type `authorization_code`, scopes `openid email profile`), strict redirect URI `https://my-server.fly.dev/oauth/callback`, and an application bound to the users or groups that may enter. The issuer is the provider's "OpenID Configuration Issuer" (`https://<authentik>/application/o/<slug>/`). A user the policy rejects stays on Authentik's "access denied" page and never gets a token. Removing someone's access takes effect at their next login, i.e. within `refresh_token_ttl`.

## Endpoints added by auth.apply()

| Endpoint | Purpose |
|----------|---------|
| `POST /register` | DCR — claude.ai registers automatically |
| `GET /authorize` | Starts OAuth flow → redirects to Google |
| `POST /token` | Code/refresh → access token (JWT) |
| `POST /revoke` | Token revocation |
| `GET /oauth/google/callback` | Google callback (Google login) |
| `GET /oauth/callback` | OIDC provider callback (OIDC login) |
| `POST /oauth/consent` | The user allows or denies the MCP client (consent page) |
| `GET /.well-known/oauth-authorization-server` | AS metadata (RFC 8414) |
| `GET /.well-known/oauth-protected-resource/mcp` | PRM (RFC 9728) |

## Configuration reference

```python
MCPAuthConfig(
    base_url="https://my-server.fly.dev",  # required; no trailing slash
    allowed_domain="mycompany.com",         # required: "a.com", ["a.com", "b.com"], "a.com,b.com"
                                           # or None (OIDC only: the provider decides)

    static_token=None,                     # Bearer token or None
    google_client_id=None,                 # Google OAuth credentials
    google_client_secret=None,
    jwt_secret=None,
    require_consent=True,                  # approve/deny page after the upstream login
    oidc_issuer=None,                      # OIDC login instead of Google
    oidc_client_id=None,
    oidc_client_secret=None,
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
- **One upstream per server.** Google or one OIDC provider, not both. The OIDC client uses `client_secret_post` and no upstream PKCE (it is a confidential client).
- **Stale rows accumulate.** Expired states/codes/tokens are cleaned up lazily (on access) but no background sweep runs. Add a periodic `DELETE WHERE expires_at < now()` if needed.
- **`JWT_SECRET` rotation** invalidates all active OAuth sessions (no grace period).
- **No rate limiting.** Bearer token limits *who* can call but not *how often*.

## Changelog

- **v0.2.0** — Login through any OpenID Connect provider (`oidc_issuer`, `oidc_client_id`, `oidc_client_secret`; callback `/oauth/callback`). `allowed_domain` accepts several domains, or `None` with OIDC. `GoogleUpstream` / `OIDCUpstream` exported. **Consent page** after the upstream login (`POST /oauth/consent`), on by default also for Google (`require_consent=False` restores the v0.1 behaviour).
- **v0.1.0** — Initial release (extracted from pulse).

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
