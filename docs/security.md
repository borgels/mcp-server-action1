# Security

Report vulnerabilities as described in [SECURITY.md](../SECURITY.md).

## Security model

- The server acts with **one shared Action1 API identity** (the configured client
  id/secret). Every MCP client that can call it gets that identity's access.
- Per-user authorization belongs in an identity-aware gateway in front of the
  server; `MCP_HTTP_TOKEN` authenticates the caller as a whole, not individual users.
- Tool access is not data access: limiting the tool list (for example with
  `ACTION1_ENABLE_WRITES`) does not limit what the API credentials may read or change.
  Scope the Action1 API credentials accordingly.
- The HTTP server does not terminate TLS. Put it behind a TLS-terminating proxy
  or keep it on a private network.
- Run one instance per Action1 organization you want to expose, each with its own
  credentials and token.

## Security notes

- Caller-supplied ids are validated before they are placed in API paths (strict id / `CVE-YYYY-NNNN` patterns, no dot segments or separators), and every request URL must stay under the configured `ACTION1_BASE_URL` path.
- API and token requests never follow HTTP redirects, so the bearer token and `client_secret` are only sent to `ACTION1_BASE_URL`. Upstream error bodies are read up to 64 KB and redacted before they are truncated.
- Audit log entries (`ACTION1_AUDIT_LOG`) include a `caller` field taken from the `X-MCP-User` header when an upstream gateway forwards one. It is informational and only trustworthy when the server is reachable solely through that gateway (use `MCP_HTTP_TOKEN`).
