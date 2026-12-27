---
sidebar_position: 7
---

# Configuration Reference

Complete reference for all MCP Auth Proxy configuration options.

## Command Line Options

### Required Options

| Option           | Environment Variable | Default            | Description                |
| ---------------- | -------------------- | ------------------ | -------------------------- |
| `--external-url` | `EXTERNAL_URL`       | `http://localhost` | External URL for the proxy |

### TLS Options

| Option                | Environment Variable | Default                                          | Description                                                                                        |
| --------------------- | -------------------- | ------------------------------------------------ | -------------------------------------------------------------------------------------------------- |
| `--no-auto-tls`       | `NO_AUTO_TLS`        | `false`                                          | Disable automatic TLS host detection from externalURL (ignored when `--tls-cert-file` is provided) |
| `--tls-accept-tos`    | `TLS_ACCEPT_TOS`     | `false`                                          | Accept TLS terms of service                                                                        |
| `--tls-directory-url` | `TLS_DIRECTORY_URL`  | `https://acme-v02.api.letsencrypt.org/directory` | ACME directory URL for TLS certificates                                                            |
| `--tls-host`          | `TLS_HOST`           | -                                                | Host name used for automatic TLS certificate provisioning                                          |
| `--tls-cert-file`     | `TLS_CERT_FILE`      | -                                                | Path to PEM-encoded TLS certificate served directly by the proxy (auto-reloads on file changes)    |
| `--tls-key-file`      | `TLS_KEY_FILE`       | -                                                | Path to PEM-encoded TLS private key (requires `--tls-cert-file`, auto-reloads on file changes)     |

### Authentication Options

#### OAuth Consent Page

| Option | Environment Variable | Default | Description |
| ------ | -------------------- | ------- | ----------- |
| `--consent-title` | `CONSENT_TITLE` | empty | Optional title displayed on the consent page |
| `--consent-description` | `CONSENT_DESCRIPTION` | empty | Optional explanation displayed on the consent page |

Both values are plain text. The client ID, redirect URI, and requested scopes are still displayed when provided by the authorization request.

#### Password Authentication

| Option                      | Environment Variable      | Default | Description                                                                                  |
| --------------------------- | ------------------------- | ------- | -------------------------------------------------------------------------------------------- |
| `--no-provider-auto-select` | `NO_PROVIDER_AUTO_SELECT` | `false` | Disable auto-redirect when only one OAuth/OIDC provider is configured and no password is set |
| `--password`                | `PASSWORD`                | -       | Plain text password for authentication (will be hashed with bcrypt)                          |
| `--password-hash`           | `PASSWORD_HASH`           | -       | Bcrypt hash of password for authentication                                                   |

#### Google OAuth

| Option                        | Environment Variable        | Default | Description                                           |
| ----------------------------- | --------------------------- | ------- | ----------------------------------------------------- |
| `--google-client-id`          | `GOOGLE_CLIENT_ID`          | -       | Google OAuth client ID                                |
| `--google-client-secret`      | `GOOGLE_CLIENT_SECRET`      | -       | Google OAuth client secret                            |
| `--google-allowed-users`      | `GOOGLE_ALLOWED_USERS`      | -       | Comma-separated list of allowed Google users (emails) |
| `--google-allowed-workspaces` | `GOOGLE_ALLOWED_WORKSPACES` | -       | Comma-separated list of allowed Google workspaces     |

#### GitHub OAuth

| Option                   | Environment Variable   | Default | Description                                                                                                                      |
| ------------------------ | ---------------------- | ------- | -------------------------------------------------------------------------------------------------------------------------------- |
| `--github-url`           | `GITHUB_URL`           | -       | GitHub custom instance URL                                                                                                       |
| `--github-api-url`       | `GITHUB_API_URL`       | -       | GitHub custom API URL                                                                                                            |
| `--github-client-id`     | `GITHUB_CLIENT_ID`     | -       | GitHub OAuth client ID                                                                                                           |
| `--github-client-secret` | `GITHUB_CLIENT_SECRET` | -       | GitHub OAuth client secret                                                                                                       |
| `--github-allowed-users` | `GITHUB_ALLOWED_USERS` | -       | Comma-separated list of allowed GitHub users (usernames)                                                                         |
| `--github-allowed-orgs`  | `GITHUB_ALLOWED_ORGS`  | -       | Comma-separated list of allowed GitHub organizations. You can also restrict access to specific teams using the format `Org:Team` |

If using GitHub Enterprise Server or Cloud, set `--github-url` to the instance URL (eg `https://github.example.com`) and `--github-api-url` to the base of the instance's API URL (eg `https://github.example.com/api/v3`).

#### Generic OIDC

| Option                           | Environment Variable           | Default                | Description                                                                       |
| -------------------------------- | ------------------------------ | ---------------------- | --------------------------------------------------------------------------------- |
| `--oidc-configuration-url`       | `OIDC_CONFIGURATION_URL`       | -                      | OIDC configuration URL                                                            |
| `--oidc-client-id`               | `OIDC_CLIENT_ID`               | -                      | OIDC client ID                                                                    |
| `--oidc-client-secret`           | `OIDC_CLIENT_SECRET`           | -                      | OIDC client secret                                                                |
| `--oidc-allowed-users`           | `OIDC_ALLOWED_USERS`           | -                      | Comma-separated list of allowed OIDC users (exact match)                          |
| `--oidc-allowed-users-glob`      | `OIDC_ALLOWED_USERS_GLOB`      | -                      | Comma-separated list of glob patterns for allowed OIDC users                      |
| `--oidc-allowed-attributes`      | `OIDC_ALLOWED_ATTRIBUTES`      | -                      | Comma-separated list of allowed attribute key=value pairs (e.g., `/groups=admin`) |
| `--oidc-allowed-attributes-glob` | `OIDC_ALLOWED_ATTRIBUTES_GLOB` | -                      | Comma-separated list of attribute key=pattern pairs for glob matching             |
| `--oidc-provider-name`           | `OIDC_PROVIDER_NAME`           | `OIDC`                 | Display name for OIDC provider                                                    |
| `--oidc-scopes`                  | `OIDC_SCOPES`                  | `openid,profile,email` | Comma-separated list of OIDC scopes                                               |
| `--oidc-user-id-field`           | `OIDC_USER_ID_FIELD`           | `/email`               | JSON pointer to user ID field in userinfo endpoint response                       |
| `--oidc-allow-unverified-email`  | `OIDC_ALLOW_UNVERIFIED_EMAIL`  | `false`                | Match allowlists against the email claim without `email_verified=true`           |

##### OIDC User Matching

Matches against the `/email` claim, whether it is the user ID field or an allowlist attribute, count only when userinfo reports `email_verified=true`. Providers that do not send the claim need `--oidc-allow-unverified-email`. Other attributes and setups without an allowlist are unaffected.

You can use both exact matching and glob patterns for OIDC user authorization:

- **Exact matching** (`--oidc-allowed-users`): Users must match exactly
- **Glob patterns** (`--oidc-allowed-users-glob`): Users are matched against [glob patterns](https://github.com/gobwas/glob)

**Examples:**

```bash
# Exact matching
--oidc-allowed-users "user1@example.com,admin@company.org"

# Glob patterns - allow all users from example.com
--oidc-allowed-users-glob "*@example.com"

# Combined exact and glob matching
--oidc-allowed-users "specific@user.com" \
--oidc-allowed-users-glob "*@example.com"
```

##### OIDC Attribute-Based Authorization

You can also authorize users based on attributes from the userinfo endpoint (e.g., group memberships, roles, departments). This is useful when you need to restrict access based on IdP-provided claims beyond just the user ID.

- **Exact attribute matching** (`--oidc-allowed-attributes`): Attribute values must match exactly
- **Glob attribute patterns** (`--oidc-allowed-attributes-glob`): Attribute values are matched against glob patterns

Attribute keys use [JSON Pointer](https://datatracker.ietf.org/doc/html/rfc6901) syntax to reference fields in the userinfo response. Both string and array attribute values are supported.

**Examples:**

```bash
# Allow users in the "engineering" department
--oidc-allowed-attributes "/department=engineering"

# Allow users in the "admin" group (works with array values)
--oidc-allowed-attributes "/groups=admin"

# Allow users whose group matches a pattern
--oidc-allowed-attributes-glob "/groups=*-admins"

# Nested attribute (e.g., {"org": {"team": "platform"}})
--oidc-allowed-attributes "/org/team=platform"

# Multiple allowed values for the same attribute
--oidc-allowed-attributes "/groups=admin,/groups=developers"

# Combined with user matching
--oidc-allowed-users "admin@example.com" \
--oidc-allowed-attributes "/groups=data-science" \
--oidc-allowed-attributes-glob "/groups=*-admins"
```

:::tip Okta Configuration
For Okta, you typically need to:

1. Add the `groups` scope: `--oidc-scopes "openid,profile,email,groups"`
2. Configure a groups claim in Okta Admin (Security → API → Authorization Servers → Claims)
   :::

#### JWT Bearer Grant (machine clients)

| Option                          | Environment Variable          | Default | Description                                                                                 |
| ------------------------------- | ----------------------------- | ------- | ------------------------------------------------------------------------------------------- |
| `--jwt-bearer-allowed-subjects` | `JWT_BEARER_ALLOWED_SUBJECTS` | -       | Comma-separated list of `issuer=subject` pairs that may exchange a signed JWT for a token   |

Workloads such as Kubernetes pods or CI jobs can get an access token without a browser by presenting a JWT from a trusted issuer ([RFC 7523](https://datatracker.ietf.org/doc/html/rfc7523)). The grant is disabled while the option is empty.

Repeat the issuer to allow several subjects, and list several issuers to accept workloads from several clusters. Subjects must match exactly. In Kubernetes, the list can live in a ConfigMap loaded with `envFrom`:

```yaml
data:
  JWT_BEARER_ALLOWED_SUBJECTS: |
    https://oidc.cluster-a.example.com=system:serviceaccount:bots:agent,
    https://oidc.cluster-b.example.com=system:serviceaccount:ci:runner
```

Project a service account token whose `audience` is the proxy's external URL into the pod, then exchange it:

```bash
curl https://mcp.example.com/.idp/token \
  --data-urlencode grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer \
  --data-urlencode assertion@/var/run/secrets/mcp/token
```

- The JWT needs the `iss`, `sub`, `aud`, `iat` and `exp` claims. `aud` must contain `--external-url`, and `exp` may be at most 24 hours after `iat`.
- Each issuer must use a distinct `https` URL and serve `/.well-known/openid-configuration` and its JWKS to the proxy without authentication.
- The access token is valid for one hour, its `sub` is the workload's subject, and no refresh token is issued. Exchange a JWT again to renew it.
- The `upstream_iss` claim holds the JWT's issuer, which tells apart equal subjects from different clusters. To send both to the backend, use `--header-mapping-base /` with `--header-mapping /sub:X-Subject,/upstream_iss:X-Issuer`.
- A JWT can be exchanged more than once until it expires.
- A malformed entry, such as one without `=` or a missing comma between lines, stops startup.
- Changes to the list need a restart. Tokens already issued to a removed subject stay valid until they expire.

### Cryptographic Key Options

- **`AUTH_HMAC_SECRET`** — Base64-encoded 32-byte secret for HMAC/cookie signing. Default: auto-generated.
- **`JWT_PRIVATE_KEY`** — PEM-encoded RSA private key (PKCS8) for JWT signing. Default: auto-generated.

When set, these environment variables take precedence over the file-based keys in `{data-path}/secret` and `{data-path}/private_key.pem`. This is useful for deployments without persistent volumes (e.g., Kubernetes) where pod restarts would otherwise regenerate keys and invalidate all existing OAuth tokens.

To generate suitable values:

```bash
# Generate AUTH_HMAC_SECRET (base64-encoded 32 random bytes)
openssl rand -base64 32

# Generate JWT_PRIVATE_KEY (RSA 2048-bit PKCS8 PEM)
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048
```

### Server Options

| Option            | Environment Variable | Default  | Description                                                         |
| ----------------- | -------------------- | -------- | ------------------------------------------------------------------- |
| `--listen`        | `LISTEN`             | `:80`    | Address to listen on                                                |
| `--tls-listen`    | `TLS_LISTEN`         | `:443`   | Address to listen on for TLS                                        |
| `--data-path`     | `DATA_PATH`          | `./data` | Path to the data directory                                          |
| `--log-client-ip` | `LOG_CLIENT_IP`      | `true`   | Include the client IP address (`ip` field) in request logs          |

Set `--log-client-ip=false` (or `LOG_CLIENT_IP=false`) to keep client IP addresses out of the request logs, for example when they are treated as personal data.

### Repository Options

| Option                 | Environment Variable | Default | Description                                                                                                           |
| ---------------------- | -------------------- | ------- | --------------------------------------------------------------------------------------------------------------------- |
| `--repository-backend` | `REPOSITORY_BACKEND` | `local` | Storage backend for OAuth state. Supported values: `local` (embedded BoltDB), `sqlite`, `postgres`, or `mysql`.       |
| `--repository-dsn`     | `REPOSITORY_DSN`     | -       | Connection string passed directly to the SQL driver. Required when `--repository-backend` is `sqlite/postgres/mysql`. |

`local` uses an embedded BoltDB file under `--data-path`. SQL backends run migrations automatically via GORM; the DSN must be valid for the chosen driver (examples below). The deprecated value `sql` is no longer accepted—select the concrete driver instead.

```bash title="DSN examples"
# sqlite
--repository-backend sqlite --repository-dsn "file:data/mcp-auth.db?cache=shared&mode=rwc"

# postgres
--repository-backend postgres --repository-dsn "postgres://user:pass@hostname:5432/database?sslmode=disable"

# mysql
--repository-backend mysql --repository-dsn "user:pass@tcp(hostname:3306)/database?parseTime=true"
```

### Refresh Token Rotation

| Option | Environment Variable | Default | Description |
| --- | --- | --- | --- |
| `--refresh-token-grace-period` | `REFRESH_TOKEN_GRACE_PERIOD` | `60s` | Time during which a rotated refresh token may be retried. |

When a refresh token is exchanged, the old token remains usable for 60 seconds by default. This gives a client time to retry if it did not receive the response. The window starts with the first exchange; retries do not extend it.

During that window, anyone holding the old token can exchange it again. Afterward, using it triggers reuse detection: the server rejects the request and revokes the refresh and access token sessions associated with the authorization. The client must then authorize again.

Set the window to suit your clients. A shorter window limits the time a stolen token can be reused, but delayed or concurrent requests may force legitimate users to authorize again. Use the same setting on every instance sharing a repository.

Set `REFRESH_TOKEN_GRACE_PERIOD=30s` or pass `--refresh-token-grace-period 30s`. The option takes precedence over the environment variable. Durations must be non-negative; for example, `30s` and `2m` are valid. Set `0` to reject reuse immediately after rotation. An invalid or negative value prevents startup.

### Proxy Options

| Option                          | Environment Variable          | Default     | Description                                                                                           |
| ------------------------------- | ----------------------------- | ----------- | ----------------------------------------------------------------------------------------------------- |
| `--proxy-bearer-token`          | `PROXY_BEARER_TOKEN`          | -           | Bearer token to add to Authorization header when proxying requests                                    |
| `--proxy-forward-authorization` | `PROXY_FORWARD_AUTHORIZATION` | `false`     | Forward the incoming Authorization bearer token to the backend after validation                       |
| `--proxy-headers`               | `PROXY_HEADERS`               | -           | Comma-separated list of headers to add when proxying requests (format: Header1:Value1,Header2:Value2) |
| `--header-mapping`              | `HEADER_MAPPING`              | -           | Comma-separated mapping of JSON pointer paths to header names (e.g., `/email:X-Forwarded-Email`)      |
| `--header-mapping-base`         | `HEADER_MAPPING_BASE`         | `/userinfo` | JSON pointer base path for header mapping claims lookup (e.g., `/userinfo` or `/`)                    |
| `--http-streaming-only`         | `HTTP_STREAMING_ONLY`         | `false`     | Reject SSE (GET) requests and keep the backend operating in HTTP streaming-only mode                  |
| `--trusted-proxies`             | `TRUSTED_PROXIES`             | -           | Comma-separated list of trusted proxies (IP addresses or CIDR ranges)                                 |

For practical configuration examples including environment variables, Docker Compose, and Kubernetes deployments, see the [Configuration Examples](./examples.md) page.
