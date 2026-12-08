# Configuration

Configuration is read from the environment; see `.env.example` for every variable.

## Auth & regions

OAuth2 client-credentials against `{base}/oauth2/token`; tokens live exactly 3600 s and are cached/renewed automatically. Credentials are created in the Action1 console under Configuration → Users & API Credentials. Set `ACTION1_BASE_URL` to your data-center region (EU: `https://app.eu.action1.com/api/3.0`).

## Docker

Docker images: `ghcr.io/borgels/mcp-server-action1` (`latest` and the commit SHA from `main`, version tags from `v*`; published only after CI passes).

## HTTP transport

`npm run dev:http` (or the Docker image) serves `POST /mcp` and an unauthenticated
`GET /healthz`. It binds to `127.0.0.1` unless `MCP_HTTP_HOST`/`HOST` says otherwise.

| Env var | Default | |
|---|---|---|
| `MCP_HTTP_TOKEN` | - | Bearer token callers must present on `/mcp` (constant-time compare); at least 32 printable ASCII characters (e.g. `openssl rand -hex 32`). **Required** on a non-loopback bind (e.g. `0.0.0.0` in a container) and with `MCP_ALLOW_ANY_ORIGIN=true`; the server refuses to start otherwise. |
| `MCP_HTTP_ALLOW_UNAUTHENTICATED` | `false` | Serve `/mcp` without a token on a non-loopback bind. Only if access is restricted by other means. |
| `MCP_HTTP_HOST` / `HOST`, `PORT` | `127.0.0.1`, `3000` | Bind address and port. |
| `MCP_MAX_BODY_BYTES` | `10485760` | Request body limit. |
| `MCP_ALLOWED_ORIGINS` / `MCP_ALLOW_ANY_ORIGIN` | localhost origins | Browser origins allowed to call `/mcp`. |
| `MCP_ALLOWED_HOSTS` | localhost names on a loopback bind | Host names accepted in the `Host` header (DNS-rebinding protection). |
| `MCP_AUTH_FAILURE_LIMIT` / `MCP_AUTH_FAILURE_WINDOW_MS` | `20` / `60000` | Failed authentication attempts per client address before `429`; `0` disables. Valid tokens are never throttled. |

`PORT`, `MCP_MAX_BODY_BYTES`, `ACTION1_TIMEOUT_MS` and the boolean flags are validated at
startup; an invalid value stops the server with a message naming the variable.
