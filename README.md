<p align="center"><img src="frontend/public/logo-mark.png" width="96" alt="Skeledenn logo"></p>

# Skeledenn

Runnable, secure-by-design starting point for internal web applications: local, LDAPS and OIDC sign-in, MFA, encryption at rest, audit trail, an LLM assistant in agent mode and an MCP endpoint, already wired.

## Screenshots

|  |  |
|---|---|
| ![Sign-in](docs/screenshots/login.png)<br><sub>**Sign-in** — local, LDAPS and SSO on one page, with the security features listed beside it.</sub> | ![Home](docs/screenshots/home.png)<br><sub>**Home** — the signed-in identity, MFA state and the entry points for the assistant, MCP and audit log.</sub> |
| ![Assistant](docs/screenshots/assistant.png)<br><sub>**Assistant** — chat with the LLM; agent mode and the configuration are shown beside the conversation.</sub> | ![Settings](docs/screenshots/settings.png)<br><sub>**Settings** — administrators edit the language model, OIDC, LDAPS, network and other sections, with secrets write-only.</sub> |

## Architecture
```mermaid
flowchart LR
  Browser -->|HTTPS 8443 / HTTP 8080| Nginx[nginx: SPA + TLS]
  Nginx -->|/api, /mcp| Backend[FastAPI backend]
  MCPClient[MCP client] -->|Bearer API key| Nginx
  Backend --> PostgreSQL
  Backend -.->|egress| IdP[OIDC provider / LDAPS directory / LLM server]
```

## Features
- Sign-in: local accounts (Argon2id, NIST password policy), LDAPS (TLS verified) and OIDC (code flow + PKCE, state, nonce).
- MFA (TOTP) with replay protection; enforceable for administrators; server-side sessions in `__Host-` cookies.
- Encryption at rest: AES-256-GCM per column with per-purpose keys derived from one master key.
- Tamper-evident audit trail (HMAC hash chain, append-only for the runtime database role).
- LLM assistant (Ollama or OpenAI-compatible), opt-in agent mode with permission-checked tools.
- MCP server (JSON-RPC over HTTP) using the same tools, authenticated by scoped API keys.
- Admin console: users, roles, audit log with chain verification, system configuration view.
- Hardened containers: rootless, read-only, no capabilities, no shell in the backend image, secrets generated at first start.

## Quick Start
```bash
git clone <repo> && cd skeledenn
docker compose up -d --build                     # no .env needed; optional: cp .env.example .env
docker compose run --rm init python -m app.cli show-initial-credentials
```
Equivalent: `podman compose up -d --build` (rootless). Open https://localhost:8443 (self-signed certificate), or http://localhost:8080 without TLS. Sign in as `admin` with the printed password, then change it. SSO needs the HTTPS URL.

**Demo identity providers** (local testing only): a mock OIDC server and a GLAuth LDAPS directory with a private CA.
```bash
docker compose -f docker-compose.yml -f docker-compose.demo.yml up -d --build
docker compose run --rm init python -m app.cli show-initial-credentials   # admin + alice (admin) / bob (user)
```
LDAPS: sign in as `alice` or `bob`. OIDC: "Sign in with SSO", any username; add `{"groups": ["app-admins"]}` as claims for the admin role.

## Deployment
| Target | Commands |
|---|---|
| Docker | `cp .env.example .env` (set `BACKEND_PUBLIC_URL`, providers), `docker compose up -d --build` |
| Podman (rootless) | same with `podman compose`; for systemd units use the `rootless-quadlet-deploy` skill |
| Provider secrets | `docker compose run --rm -T init python -m app.cli secret-set oidc/client_secret < file` then `docker compose restart backend` |

Production: put a real certificate in front (host reverse proxy, `reverse-proxy-hardening` skill) or replace `tls/server.crt|key` in the `secrets` volume; pin images by digest; back up the `db_data` and `secrets` volumes together (the master key decrypts the data).

## Configuration
All variables are optional; see `.env.example` for the full list. Session, MFA, OIDC and LDAP settings can also be edited by administrators in Admin > Settings; saved values override these defaults and secrets are stored encrypted.

| Variable | Default | Description |
|---|---|---|
| `BACKEND_PUBLIC_URL` | `https://localhost:8443` | External URL (cookies, CSRF origin, OIDC redirect) |
| `HTTPS_PORT` | `8443` | HTTPS port published on 127.0.0.1 |
| `HTTP_PORT` | `8080` | Plain HTTP port published on 127.0.0.1 (localhost only) |
| `BACKEND_ENVIRONMENT` | `production` | `development` allows an http OIDC issuer and plain env secrets |
| `BACKEND_ADMIN_MFA_ENFORCED` | `true` (demo: `false`) | Administrators must enrol TOTP before any admin action |
| `BACKEND_OIDC_ENABLED`, `_ISSUER`, `_CLIENT_ID`, `_ADMIN_GROUP` | off | OIDC provider; client secret in `oidc/client_secret` |
| `BACKEND_LDAP_ENABLED`, `_SERVER_URL`, `_BIND_DN`, `_BASE_DN`, `_USER_FILTER`, `_ADMIN_GROUP` | off | LDAPS directory; bind password in `ldap/bind_password` |
| `BACKEND_LLM_PROVIDER`, `_BASE_URL`, `_MODEL` | `none` | `ollama` or `openai`; API key in `llm/api_key` |
| `BACKEND_ASSISTANT_AGENT_ENABLED` | `false` | Lets the assistant call tools on behalf of the user |
| `BACKEND_MCP_ENABLED` / `BACKEND_MCP_ADMIN_ENABLED` | `true` / `false` | `/mcp` and `/mcp/admin` endpoints |
| `BACKEND_ALLOW_PRIVATE_EGRESS` | `false` | Allow private addresses for on-premise IdP or LLM |

## API
| Method | Path | Auth | Description |
|---|---|---|---|
| POST | `/api/v1/auth/login`, `/api/v1/auth/mfa` | public / pending MFA | Password sign-in (local, then LDAP), TOTP step |
| GET | `/api/v1/auth/oidc/login`, `/api/v1/auth/oidc/callback` | public | OIDC code flow |
| GET | `/api/v1/auth/me` | session | Current user, permissions, pending steps |
| * | `/api/v1/account/*` | user | Password, MFA, sessions, API keys |
| POST | `/api/v1/assistant/chat` | `assistant:use` | Assistant, agent mode if enabled |
| * | `/api/v1/admin/*` | admin | Users, audit, system |
| POST | `/mcp`, `/mcp/admin` | API key `mcp:use` / `mcp:admin` | MCP JSON-RPC (`initialize`, `tools/list`, `tools/call`) |

Full spec: `/api/openapi.json` (Swagger UI at `/api/docs`) when `BACKEND_OPENAPI_ENABLED=true` (off by default).

## Security
- Deny-by-default authorization: every route declares a permission; the app refuses to start otherwise.
- CSRF: `X-Requested-With` header and Origin allowlist; `Idempotency-Key` on creating requests.
- Outbound calls (OIDC, LLM) checked against SSRF; TLS always verified, private CA supported.
- Database: superuser, schema owner (migrations) and DML-only runtime role, each with its own password.
- Each container mounts only its own secrets (volume sub-paths); nginx adds HSTS, CSP (with Trusted Types) and rate limits.
- Build gates: `npm audit` and `pip-audit` (high and above) fail the image build.
- LLM tool results are wrapped as untrusted data; tools run with the caller's permissions.
- Threat model: [docs/security/threat-model.md](docs/security/threat-model.md). Vulnerability reports: [SECURITY.md](SECURITY.md).

### Security & Compliance Scans
| Tool | Version | Target | Result | Date |
|---|---|---|---|---|
| Trivy | - | images | not run yet | - |
| OpenSCAP | - | host | not run yet | - |

## Development
| Command | Purpose |
|---|---|
| `docker compose up -d --build` | Start the stack |
| `docker run --rm -v "$PWD/backend:/src" -w /src python:3.14-slim sh -c "pip install -q -r requirements-dev.txt && pytest -q && ruff check . && mypy app"` | Backend tests, lint, types |
| `docker run --rm -v "$PWD/frontend:/src" -w /src node:26-alpine sh -c "npm ci && npm test && npm run lint && npm run build"` | Frontend tests, lint, build |
| `docker compose exec backend python -m app.cli --help` | Admin commands (reset password or MFA, audit verify, LDAP test) |
| `docker compose down -v` | Stop and delete all data and secrets |

## Project Structure
```
backend/    FastAPI app (api -> services -> repositories -> models), migrations, tests
frontend/   React + TypeScript SPA (features/, components/, lib/, locales/)
deploy/     nginx and PostgreSQL configuration
docs/       specification, progress, threat model
docker-compose.yml, docker-compose.demo.yml, .env.example
```

## License
Internal template; set the license of each project created from it.
