# Configuration

Projects can declare defaults in a configuration file. Flags always win over
environment overrides, the environment wins over the file, and the file wins
over built-in defaults.

## Discovery and selection

The CLI loads a configuration file from the current directory if one exists, in
this priority order:

1. `observatory.yml`
2. `observatory.yaml`
3. `observatory.toml`
4. `observatory.json`

Use `--config <FILE>` to point at a specific file. The format is inferred from
the extension. Parsing is **strict**: unknown fields are rejected so a typo does
not silently disable a setting.

## Per-network profiles

A profile bundles overrides for one network. Declare them under `profiles`,
keyed by network name (`public`, `testnet`, or `futurenet`), and select one with
`--profile <NAME>` or the top-level `profile` field. The flag wins over the
field. Profiles are validated while the file is parsed: a key that is not a
known network, an unknown `policy`, or an invalid `endpoint` is an error.

## Environment overrides

A small fixed set of `OBSERVATORY_*` variables can override file values without
generating a config file. Only the variables listed here are read; other
`OBSERVATORY_*` names are ignored and never included in error output.

| Variable | Overrides | Accepted format |
| -------- | --------- | --------------- |
| `OBSERVATORY_PROFILE` | Profile selected when `--profile` is omitted (outranks the top-level `profile` field). | Network name (`public`, `testnet`, `futurenet`) naming a configured profile. |
| `OBSERVATORY_NETWORK` | `project.network`. | `public`, `testnet`, or `futurenet`. |
| `OBSERVATORY_RPC_ENDPOINT` | `rpc.endpoint`, including any profile endpoint override. | Valid `https` endpoint; loopback `http` is allowed. |
| `OBSERVATORY_RPC_CONNECT_TIMEOUT_SECS` | `rpc.connect_timeout_secs`. | Positive integer seconds. |
| `OBSERVATORY_RPC_READ_TIMEOUT_SECS` | `rpc.read_timeout_secs`. | Positive integer seconds. |
| `OBSERVATORY_API_REQUIRE_AUTH` | `api.require_auth`. | `true` or `false` (case-insensitive). |
| `OBSERVATORY_API_RATE_LIMIT` | `api.rate_limit.limit`. | Positive integer requests per window. |
| `OBSERVATORY_API_RATE_WINDOW_SECS` | `api.rate_limit.window_secs`. | Positive integer seconds. |
| `OBSERVATORY_CI_FAIL_ON` | `ci.fail_on`. | Comma-separated `MISMATCH`, `INSUFFICIENT_DATA`, `ERROR`; `MATCH` is rejected. |

```bash
OBSERVATORY_PROFILE=testnet \
OBSERVATORY_RPC_ENDPOINT=https://rpc.example.org \
OBSERVATORY_API_RATE_LIMIT=60 \
stellar-contract-platform config show
```

Invalid values fail before any command runs with an error naming the offending
variable, for example `invalid OBSERVATORY_RPC_CONNECT_TIMEOUT_SECS: ...`.
Setting only `OBSERVATORY_API_RATE_LIMIT` or only
`OBSERVATORY_API_RATE_WINDOW_SECS` keeps the other half of the effective
`api.rate_limit` unchanged. With no override variables set, behaviour matches the
file and defaults exactly.

Library consumers resolve the same layering by passing an environment snapshot
(`BTreeMap<String, String>`) to `ProjectConfig::from_env`,
`ProjectConfig::from_path_with_env`, `ProjectConfig::discover_with_env`, or
`ProjectConfig::apply_env_overrides`. Only entry points such as the CLI call
`process_env_overrides()` to read the process environment, so library helpers
never read global environment state implicitly.

## Schema

```yaml
project:
  name: my-project
  network: testnet        # default network for verify/deployment

analysis:
  compatibility:
    policy: strict        # strict | lenient | additive

rpc:
  endpoint: https://soroban-testnet.stellar.org
  connect_timeout_secs: 10   # default: 10
  read_timeout_secs: 30      # default: 30
  max_response_bytes: 8388608  # default: 8 MiB; must be > 0

api:
  require_auth: true
  rate_limit:
    limit: 120
    window_secs: 60
  route_limits:
    /api/v1/contracts/inspect:
      limit: 10
      window_secs: 60
  key_limits:
    abcdef0123456789:
      limit: 60
      window_secs: 60
  key_store_path: /var/lib/observatory/keys.json  # optional; default is in-memory
  cors:
    allowed_origins:
      - https://app.example.com
    allowed_methods: [GET, POST, PATCH, DELETE]
    allowed_headers: [content-type, authorization, x-api-key]
  trusted_proxies:
    cidrs:
      - 127.0.0.1/32
      - 10.0.0.0/8
      - "::1/128"
  security_headers:
    enabled: true            # default: true
    disabled: []             # default header names to omit
    headers:
      X-Frame-Options: DENY
      Cache-Control: "private, max-age=60"

audit:
  enabled:                # default: all non-experimental rules
    - spec.error
    - artifact.no-code
  severity:
    artifact.no-code: ERROR

ci:
  fail_on: MISMATCH       # statuses that should fail a build

profile: testnet          # profile selected when --profile is omitted

profiles:
  testnet:
    endpoint: https://soroban-testnet.stellar.org
    policy: lenient
  public:
    policy: strict
```

The same content is valid TOML or JSON. Example TOML:

```toml
[project]
network = "testnet"

[analysis.compatibility]
policy = "lenient"

[api]
require_auth = false

[api.rate_limit]
limit = 60
window_secs = 30

[api.route_limits."/api/v1/contracts/inspect"]
limit = 10
window_secs = 60
```

## Audit log persistence

Audit events are in memory by default. To keep them across restarts, configure
a file path and rotation limits:

```yaml
api:
  audit_log:
    path: var/audit/events.jsonl
    max_file_bytes: 1048576   # default
    max_file_events: 10000    # default
    retained_files: 5         # default, includes the active file
```

Events are redacted before being appended as JSON lines. The active file is
`path`; rotated files are `path.1`, `path.2`, and so on, bounded by
`retained_files`. Existing retained files are loaded at startup.

## What the file affects

| Field | Effect |
| ----- | ------ |
| `project.network` | Default network for `verify` and `deployment` when `--network` is omitted. |
| `analysis.compatibility.policy` | Default policy for `compat` when `--policy` is omitted. |
| `api.require_auth` | Default authentication requirement for `api serve`. |
| `api.rate_limit` | Default rate limit for `api serve`. |
| `api.route_limits` | Per-route rate-limit overrides, keyed by API route pattern. Keys may be written as `/api/v1/contracts/inspect`, `/contracts/inspect`, or `contracts/inspect`, with an optional trailing slash; `{id}` placeholders match one path segment. Unlisted routes use `api.rate_limit`. |
| `api.cors` | Cross-origin allow-list for `api serve`; empty denies all origins. |
| `api.trusted_proxies.cidrs` | IP addresses or CIDR ranges of reverse proxies whose `X-Forwarded-For` header is trusted. Empty by default: forwarding headers are ignored and the socket peer address is used. Only used for diagnostics and rate-limit keys, never authorization. |
| `api.security_headers` | Defensive response headers. Defaults are enabled: `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store`. `enabled: false` disables all of them, `disabled` omits named defaults, and `headers` adds or overrides headers from the allowed defensive set (`X-Content-Type-Options`, `Referrer-Policy`, `Cache-Control`, `X-Frame-Options`, `Content-Security-Policy`, `Permissions-Policy`, `Strict-Transport-Security`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`). |
| `api.audit_log.path` | Optional file path for durable audit-event persistence; absent keeps the in-memory ring buffer. |
| `api.audit_log.max_file_bytes` | Rotate the active audit file before an append would exceed this many bytes; defaults to 1048576. |
| `api.audit_log.max_file_events` | Rotate the active audit file at this many events; defaults to 10000. |
| `api.audit_log.retained_files` | Total number of audit files kept, including the active file; defaults to 5. |
| `audit.enabled` | Rule allow-list for `inspect --security`; defaults to every non-experimental rule. |
| `audit.severity` | Per-rule `WARN`/`ERROR` overrides for `inspect --security`. |
| `rpc.endpoint` | Default endpoint for `deployment inspect`, `verify artifact`, `verify interface`, and `events` live RPC when neither `--rpc-url` nor a profile overrides it (requires a CLI built with `--features live`; otherwise fixtures are required). |
| `rpc.connect_timeout_secs` | Connect timeout for RPC requests; defaults to 10 seconds. Zero is rejected. |
| `rpc.read_timeout_secs` | Read timeout for RPC response headers and body; defaults to 30 seconds. Zero is rejected. |
| `profiles.<network>.endpoint` | Endpoint override when that profile is selected. |
| `profiles.<network>.policy` | Compatibility-policy override when that profile is selected. |
| `profile` | Profile used when `--profile` is omitted. |
| `ci.fail_on` | Comma-separated verification statuses that fail the build: `MISMATCH`, `INSUFFICIENT_DATA`, `ERROR`. Defaults to all three. |

## Precedence

1. Explicit CLI flags, including `--profile`, `--rpc-url`, and `--network` (highest)
2. `OBSERVATORY_*` environment overrides
3. The selected profile's overrides
4. `--config` file, or a discovered file
5. Built-in defaults (lowest)

## Validation

Everything is validated while the file is parsed, before any command runs.

- Unknown top-level or nested fields are errors.
- An unknown `analysis.compatibility.policy` is an error.
- `project.network` must be a known network (`public`, `testnet`, or `futurenet`).
- `rpc.endpoint` must be a valid `https` endpoint (loopback `http` is allowed).
- A profile key that is not a known network name is an error.
- A profile `policy` other than `strict`, `lenient`, or `additive` is an error.
- A profile `endpoint` must be a valid `https` endpoint (loopback `http` is allowed).
- Selecting an unknown profile is an error.
- An unknown `audit.enabled` or `audit.severity` rule id is an error.
- A `ci.fail_on` status other than `MISMATCH`, `INSUFFICIENT_DATA`, or `ERROR`
  is an error; `MATCH` is rejected.
- Each `api.trusted_proxies.cidrs` entry must be an IPv4/IPv6 address or CIDR
  range with a valid prefix length; a bare address is treated as a single host.
- Forwarded client addresses come only from `X-Forwarded-For`, parsed strictly
  as comma-separated bare IP addresses (no ports or bracketed IPv6) with at most
  8 entries and 1024 bytes. The chain is walked from the right while entries
  are trusted proxies, and the first untrusted address is used. Malformed,
  oversized, or overly long chains fall back to the peer address.
- `api.security_headers.headers` and `api.security_headers.disabled` accept only
  the allowed header names listed above (case-insensitive). Values containing
  newline or any other control character are rejected. Header names are
  emitted once each: configured values override defaults, and existing CORS
  headers are preserved without duplication. Security headers apply to every
  API response, including errors and CORS preflight (`OPTIONS`) responses.
- `api.audit_log` rotation limits must all be greater than zero, and a
  configured path must name a file. At startup the file must be readable,
  valid JSON lines, and writable; invalid or unwritable paths fail startup
  with a clear error instead of dropping events. Persisted events use the same
  secret-redaction pass as the audit API, and rotated files are bounded to
  `api.audit_log.retained_files`.
- An `api.route_limits` key that does not match a known API route is an error
  naming every unknown key and listing the valid routes. Accepted key forms are
  `/api/v1/<route>`, `/<route>`, and `<route>`; the `/api/v1` prefix and leading
  or trailing slashes are optional, and configured forms are normalized before
  matching requests. Configurations that already use canonical
  `/api/v1/...` route keys load unchanged.
- An unsupported file extension is an unsupported-feature error (exit code `5`).
- An environment override with an unknown or malformed value is an error naming
  the variable (see [Environment overrides](#environment-overrides)).

`analysis.compatibility.policy` accepts only the `strict`, `lenient`, and
`additive` presets.
For individual rule settings, pass a separate policy document to
`compat --policy-file <FILE>`; see [compatibility.md](compatibility.md).

## Not included

Default CLI builds are offline and read deployed state only through RPC
fixtures. Rebuilding `observatory-cli` with `--features live` enables the live
HTTPS transport: `--rpc-url` wins over the selected profile/config
`rpc.endpoint`, then the resolved network default is used when neither is set.
Endpoint validation and the SSRF policy still apply before any request, and
`verify batch` remains fixture-backed.
