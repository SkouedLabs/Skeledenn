# Threat Model

Scope: the template as shipped (frontend nginx, backend API, PostgreSQL, optional OIDC/LDAP/LLM providers, MCP clients).

## Assets
- User credentials, sessions, API keys, TOTP secrets.
- Master key (`app/master.key`): derives column-encryption, audit-chain and token keys.
- Audit log integrity.
- Data reachable through agent and MCP tools.

## Trust boundaries
```mermaid
flowchart LR
  B[Browser] -->|HTTPS 8443| N[nginx]
  M[MCP client] -->|HTTPS + API key| N
  N -->|backend_net, internal| A[Backend]
  A -->|db_net, internal| D[(PostgreSQL)]
  A -->|egress_net| X[OIDC / LDAPS / LLM]
  I[init, no network] -->|secrets volume| A
```

## Threats and mitigations
| Threat | Mitigation | Residual risk |
|---|---|---|
| Credential stuffing, brute force | Argon2id, per-user and per-IP throttling, nginx rate limit on auth routes, MFA | Throttling is in memory, per process |
| Session theft | `__Host-` cookie, `HttpOnly`, `Secure`, `SameSite=Lax`, server-side revocation, timeouts | XSS in a derived project; CSP limits it |
| CSRF | `X-Requested-With` required on state-changing requests, Origin allowlist, `SameSite=Lax` | None known |
| Privilege escalation | Deny-by-default permissions checked at startup, object-level filters, role re-derived from IdP at each sign-in | New routes must declare permissions |
| OIDC code injection or replay | PKCE S256, state and nonce bound to a `__Host-` cookie, single use | Depends on IdP correctness |
| LDAP spoofing | LDAPS only, CA verification, escaped filters | CA compromise |
| SQL injection | ORM with bound parameters; runtime role has DML only, no DDL | Data readable by the runtime role |
| Audit tampering | HMAC hash chain; runtime role cannot UPDATE/DELETE audit rows | Owner-role or DB superuser compromise |
| Data at rest disclosure | AES-256-GCM on sensitive columns; master key outside the DB | Volume backups must be protected together |
| Secret leakage | Secrets in files, never in env, git or images; per-service mounts | Host root can read the volume |
| SSRF via providers | Outbound URL check (scheme, resolved address), private ranges refused unless allowed | `ALLOW_PRIVATE_EGRESS=true` widens it |
| Prompt injection, data exfiltration via agent | Agent off by default, tools filtered by caller permissions, destructive tools excluded, results wrapped as untrusted data, calls audited | The model may still produce misleading text |
| Stolen MCP key | Hashed, scoped, expiring keys; admin endpoint off by default; audit | Key valid until revoked or expired |
| Container escape | Rootless, read-only rootfs, `cap_drop: ALL`, `no-new-privileges`, limits, no shell in backend image | No seccomp `execve` filter yet |
| Supply chain | Pinned versions | Not hash-locked, images not digest-pinned or signed, no Trivy/OpenSCAP run yet |

## Out of scope
Host hardening, network perimeter, IdP and directory security, backup encryption.
