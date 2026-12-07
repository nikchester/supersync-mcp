# Deployment

Run the service with Docker Compose. Authentication is a static bearer key per client. When `PUBLIC_URL` is set, the bridge is also a small OAuth 2.1 authorization server for its one owner, for clients that cannot send a key ([OAuth](#oauth)). There is no external identity provider.

Follow [SETUP.md](../SETUP.md) for the key file, the listen address and port, and how a client connects.

The process listens on `LISTEN_HOST`:`PORT` inside the container (default `0.0.0.0:1901`). Compose publishes that port on `MCP_BIND_ADDRESS`:`MCP_HOST_PORT` (default `127.0.0.1:1901`). Change the bind address when a private network interface should accept connections. Do not publish `0.0.0.0` unless the host firewall already drops every other source.

`/healthz` is for the container healthcheck. Clients use `POST /mcp` with `Authorization: Bearer <key>`.

An optional same-host proxy is sketched in [examples/nginx.conf](../examples/nginx.conf). The `Host` header it forwards must be listed in `ALLOWED_HOSTS`.

To publish the loopback listener through a Cloudflare Tunnel, keep `MCP_BIND_ADDRESS=127.0.0.1`, add the public hostname (for example `mcp.example.com`) to `ALLOWED_HOSTS`, and send `CF-Access-Client-Id`, `CF-Access-Client-Secret`, and `Authorization: Bearer <key>`. The steps are in the README. The Access service token does not replace the bearer key.

## Client keys

`secrets/clients.json` (mode `0600`, path set by `MCP_CLIENTS_FILE`) gives each client its own key. The file stores the SHA-256 of each key, not the key:

```json
{"clients":[{"id":"paperclip","keySha256":"<64 hex chars>","write":false,"enabled":true}]}
```

- `id`: 1 to 64 characters from `A-Z a-z 0-9 _ -`. It appears in the request log.
- `keySha256`: SHA-256 of the key, hex. Ids and hashes must be unique.
- `write`: default `false`. Write tools are registered for this client only when `MCP_ALLOW_WRITES=true` **and** `write` is `true`. Other clients do not see write tools in `tools/list`.
- `enabled`: default `true`. `false` refuses the key with `401`.

Create a key and its entry:

```sh
key="$(openssl rand -base64 32)"
printf %s "$key" | sha256sum | cut -d' ' -f1   # keySha256 for clients.json
printf '%s\n' "$key"                           # give this to the client
```

Use a random key of at least 32 bytes, as above; the server cannot check the length of a key it only knows by hash. Hash the key without a trailing newline. The server does not need the key itself, so do not keep it under `secrets/`. Every entry is compared in constant time on each request.

The server checks the file's inode, size, mode, mtime, and ctime at most every 5 seconds and reloads it when one changes, so a `chmod` alone is also noticed. Adding a client, revoking one (`enabled:false` or removing the entry), or changing `write` needs no restart and does not repeat the startup replay. Replace the file atomically (write a temporary file in `secrets/`, then rename it). Compose mounts the whole `secrets/` directory for this reason: a bind mount of the single file would keep showing the old inode.

A file that is unreadable, readable by group or other, or invalid at startup stops the process. If it becomes invalid later, every key is refused until it is fixed, and the log shows `clients_reload_failed` with the reason. A broken edit cannot leave a revoked key working.

Without `secrets/clients.json`, the server uses `secrets/access.key` (or `ACCESS_KEY`) as one client named `default`. Its writes follow `MCP_ALLOW_WRITES` alone, as before. While `clients.json` exists, `access.key` is ignored without a warning: add its client to `clients.json` before creating the file.

## Limits

| Setting | Default | Counts |
|---|---|---|
| `RATE_LIMIT_MAX` | `120` | Requests per authenticated client id per window. |
| `RATE_LIMIT_ADDRESS_MAX` | `60` | Requests without a valid key (missing or wrong key, wrong `Host` or `Origin`, wrong method) per client address per window. |
| `AUTH_FAILURE_MAX` | `10` | Wrong keys per client address per window. Reaching it blocks that address for `AUTH_BLOCK_MS`. |
| `AUTH_BLOCK_MS` | `900000` (15 min) | Length of that block. Every request from a blocked address gets `429`, including a valid key. |
| `RATE_LIMIT_WINDOW_MS` | `60000` | Window for the three counters. |

A refused request gets `429` with `Retry-After`.

The client address is the TCP peer. Behind a reverse proxy every client has the proxy's address, so the address counters and the wrong-key block are shared. One client with a wrong key can then block the others behind the same proxy for `AUTH_BLOCK_MS`.

### Trusted proxy

To count by the real address, the proxy sets `X-Forwarded-For` and a shared secret in `X-SuperSync-Proxy`. Put the secret (at least 32 bytes) in `secrets/proxy.token`, mode `0600` (or `PROXY_TOKEN` when the file is absent). The server uses the last `X-Forwarded-For` entry only when `X-SuperSync-Proxy` matches. Otherwise it ignores the header, so a client cannot choose its own address. Without a proxy token, `X-Forwarded-For` is never used. Caddy example:

```caddy
reverse_proxy 127.0.0.1:1901 {
    header_up X-Forwarded-For {remote_host}
    header_up X-SuperSync-Proxy {env.SUPERSYNC_PROXY_TOKEN}
}
```

`header_up` replaces any `X-Forwarded-For` the client sent.

## Origin

A request that carries an `Origin` header outside `ALLOWED_ORIGINS` gets `403` (`forbidden_origin`), as the MCP Streamable HTTP transport requires. `ALLOWED_ORIGINS` is a comma-separated list of exact origins such as `https://claude.ai`, with no path or trailing slash. The default is empty, which refuses every browser origin. Requests without `Origin`, which is what CLI and server-side clients send, are not affected.

## OAuth

OAuth sign-in is for clients that can only connect with a URL, such as ChatGPT. It is off until `PUBLIC_URL` is set. Static keys work the same with or without it.

### Turn it on

1. Pick the public origin clients use, for example `https://mcp.example.com`. TLS ends at a reverse proxy in front of the bridge. Pass `/mcp`, `/.well-known/oauth-protected-resource*`, `/.well-known/oauth-authorization-server`, and `/oauth/*` to the bridge; answer everything else with `404`.
2. Create the owner password hash. The command asks twice without echo; on a pipe it reads the first line of stdin, so a provisioning tool can feed it:

   ```sh
   umask 077
   npm run --silent owner-password > secrets/owner-password.scrypt
   # or, inside the running container:
   docker compose exec -T mcp node --import tsx src/owner-password.ts > secrets/owner-password.scrypt
   ```

   The file holds `scrypt$N$r$p$salt$hash`, not the password. It is read on every sign-in, so replacing it changes the password without a restart. A missing or invalid file at startup stops the process.
3. Set `PUBLIC_URL=https://mcp.example.com` and recreate the container. The host is added to `ALLOWED_HOSTS`. The issuer is `PUBLIC_URL`, and the protected resource is `PUBLIC_URL` + `/mcp`; neither is fixed in the code.

### Endpoints

| Path | Standard | Notes |
|---|---|---|
| `GET /.well-known/oauth-protected-resource` (also `…/mcp`) | RFC 9728 | `resource`, `authorization_servers`. |
| `GET /.well-known/oauth-authorization-server` | RFC 8414, RFC 9207 | `code_challenge_methods_supported: [S256]`, `token_endpoint_auth_methods_supported: [none]`, `client_id_metadata_document_supported: true`, `authorization_response_iss_parameter_supported: true`. |
| `GET/POST /oauth/authorize` | OAuth 2.1 | Authorization code with PKCE S256 only. The redirect carries `code`, `state`, and `iss`. |
| `POST /oauth/token` | OAuth 2.1 | `authorization_code` and `refresh_token`. Public clients only; a client secret is ignored. |
| `POST /oauth/register` | RFC 7591 | Dynamic registration. Always answers with `token_endpoint_auth_method: none`. |

A `401` on `/mcp` carries `WWW-Authenticate: Bearer resource_metadata="<PUBLIC_URL>/.well-known/oauth-protected-resource"`, with `error="invalid_token"` when a token was sent, so a client can discover the server by itself.

### Who can sign in

Anyone can register a client, but only the owner can approve one:

- The consent page asks for the owner password. Five wrong passwords lock sign-in for 15 minutes for everyone, including the owner; the lock is global because there is one owner and guesses can come from many addresses. Only one password check runs at a time; a guess sent while another is checked gets `429` and does not count.
- This lock is a deliberate trade-off. Anyone who can reach `/oauth/authorize` can send five wrong passwords and keep the owner from approving a new OAuth client for 15 minutes, again and again. A per-address lock would not stop guesses from many addresses, and the password matters more than the delay. The lock touches only new OAuth sign-ins: static keys, OAuth access tokens already issued, and refresh are not affected. If it happens, wait, or connect the client with a static key.
- A code is sent only to a redirect URI on the allow list, and only if the client registered it. The default list is `https://claude.ai/api/mcp/auth_callback`, `https://chatgpt.com/connector_platform_oauth_redirect`, `https://chatgpt.com/connector/oauth/*`, `http://localhost:*/callback`, and `http://127.0.0.1:*/callback` (`*` in the port is any port, `/*` at the end is a path prefix). `OAUTH_REDIRECT_URIS` replaces it. A request with an unknown client or redirect URI gets an error page and is never redirected.
- `https://chatgpt.com/connector/oauth/*` is a prefix because ChatGPT puts a per-connector id in the path. Any connector under that prefix can receive a code, including one in someone else's ChatGPT account: if they point it at your bridge and you approve, their account gets read access. The consent page shows the name the client chose and the host `chatgpt.com`, so it cannot tell your connector from theirs. Approve only a sign-in you started yourself a moment ago. A code taken on the way is useless without the PKCE verifier, which stays with the client that started the sign-in. If you do not use ChatGPT, drop the two chatgpt.com entries with `OAUTH_REDIRECT_URIS`; if you do, you can list your connector's exact callback instead of the prefix.
- A client id that is an `https` URL is a client ID metadata document. The bridge fetches it (at most 5 s of silence and 10 s in total, 16 KB, no redirects, public addresses only, cached 10 minutes). Addresses are checked inside the socket's DNS lookup; loopback, private, link-local, site-local (`fec0::/10`), unique-local, IPv4-compatible (`::a.b.c.d`), and IPv4-mapped forms of private addresses are refused. Its `client_id` must equal the URL, its `token_endpoint_auth_method` must be `none` or absent, and the redirect URI must be listed in it and on the allow list.
- The consent page cannot be framed, cached, or sniffed, and its form posts only to the bridge. A post with a foreign `Origin` gets `403`; a post with `Origin: null` (a browser hiding it) or none is accepted, since the request id in the form is a random secret.

### Tokens and clients

- Access tokens last 1 hour, refresh tokens 30 days. Each refresh returns a new pair and retires the old refresh token. Presenting a retired refresh token or a used code revokes every token from that sign-in.
- Codes and tokens are stored as SHA-256 in `OAUTH_DB_PATH` (default `data/oauth.sqlite`, mode `0600`). A copy of the database holds no usable token. Pending consent requests live only in memory and expire after 10 minutes. At most 100 wait at once; a new one pushes out the oldest, except that a request that already got a wrong password stays while any other can go. A flood of authorize requests can still reset a form the owner opened but has not sent yet; start again from the app.
- Each signed-in client is a registry entry with id `oauth:<12 hex>` and `write:false`. Ids with a colon cannot appear in `clients.json`, so the two never collide. The request log and the per-client rate limit use this id.
- Unused dynamic registrations are deleted after a day. At most 100 can wait at once; a new registration pushes out the oldest unused one, and one that already holds a code goes last. A client that got a token is never pushed out. If a registration is pushed out while its consent page is open, approving it returns `access_denied`; the app registers again.

Manage clients with the admin command. Changes apply to the running server at once:

```sh
docker compose exec -T mcp node --import tsx src/oauth-admin.ts list
docker compose exec -T mcp node --import tsx src/oauth-admin.ts disable oauth:0123456789ab   # also deletes its tokens
docker compose exec -T mcp node --import tsx src/oauth-admin.ts enable oauth:0123456789ab
docker compose exec -T mcp node --import tsx src/oauth-admin.ts write oauth:0123456789ab on   # still needs MCP_ALLOW_WRITES=true
docker compose exec -T mcp node --import tsx src/oauth-admin.ts remove oauth:0123456789ab
docker compose exec -T mcp node --import tsx src/oauth-admin.ts revoke-all                    # every client signs in again
```

To turn OAuth off, unset `PUBLIC_URL` and recreate the container: the routes answer `404` and OAuth tokens are refused.

### Limits

Every OAuth request counts toward `RATE_LIMIT_ADDRESS_MAX`. A wrong code or refresh token counts as a wrong key toward `AUTH_FAILURE_MAX`. Bodies are capped at 16 KB.

## Log

Each authenticated request writes one line:

```json
{"event":"mcp_request","clientId":"paperclip","method":"tools/call","tool":"get_task","status":200,"ms":41}
```

`method` is the JSON-RPC method (`initialize`, `tools/list`, `tools/call`, `notifications/initialized`, `ping`, `batch`, or `other`). `tool` is set for `tools/call`. Refused requests write `auth_rejected` (`missing`, `mismatch`, or `disabled`) or `request_rejected` (`forbidden_host`, `forbidden_origin`, `method_not_allowed`, `rate_limited`). The start of a wrong-key block writes `auth_blocked` with the address. Reloads write `clients_loaded` with counts only. OAuth writes `oauth_registered`, `oauth_authorized`, `oauth_denied`, `oauth_token` (with the `oauth:` client id and grant), `oauth_login_failed`, and `oauth_rejected` with a reason.

The log never contains keys, key hashes, passwords, codes, tokens, tool arguments, results, or task content. Tests check this.
