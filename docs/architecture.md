# Architecture

## Goals

The Observatory turns contract artifacts and interface metadata into
deterministic, machine-readable reports. It is offline-first, never executes
untrusted code, and separates *description* (what changed) from *judgement*
(whether that is compatible).

## Layering

```
                 observatory-cli
                       |
     +-----------------+------------------+
     |        |        |       |          |
  output   audit   verify   compat      events
     |        |        |       |          |
     |        |        |     diff         |
     |        |        |       |          |
     |        |   deployment interface    |
     |        |        |       |          |
     |        |   rpc       spec         |
     |        |        |       |          |
     +--------+--------+-------+----------+
                       |
                 observatory-wasm
                       |
                 observatory-core
```

Dependencies point downward. Lower-level crates never depend on higher-level
ones. The CLI composes the engine and platform layers; `observatory-platform`
wraps the engine, `observatory-api` wraps the platform, and
`observatory-client` is a standalone consumer of the REST API.

## Crate responsibilities

| Crate | Responsibility | Depends on |
| ----- | -------------- | ---------- |
| `observatory-core` | errors, exit codes, limits, hashing, networks, output format | — |
| `observatory-wasm` | bounded WASM inspection, custom-section extraction, artifact hash | core |
| `observatory-spec` | `contractspecv0` decoding and normalization | core, wasm |
| `observatory-interface` | canonical interface model, interface fingerprint | core, spec, wasm |
| `observatory-events` | event fixture decoding, normalization, filtering | core |
| `observatory-diff` | interface diffing and change classification | core, interface, spec |
| `observatory-compat` | compatibility policy and verdicts | core, diff, interface, spec |
| `observatory-rpc` | transport abstraction, typed models, retry policy, SSRF policy, mock/fixture transport, live HTTPS transport behind the `live` feature | core |
| `observatory-deployment` | deployed contract inspection, WASM hash recovery | core, diff, interface, rpc, wasm |
| `observatory-verify` | verification verdicts, artifact and interface comparison, metadata comparison, repro/SBOM | core, compat, deployment, diff, interface, rpc, wasm |
| `observatory-audit` | bounded heuristics, configurable rules, SARIF | core, interface, spec, wasm |
| `observatory-output` | report envelopes, JSON rendering, bundled JSON Schemas | core |
| `observatory-platform` | service layer, configuration and env overrides, auth/RBAC, rate limits, jobs, persistence, webhooks and signed delivery | engine crates |
| `observatory-api` | versioned REST API, HTTP adapter, metrics, OpenAPI | core, platform, output |
| `observatory-client` | typed Rust REST client | core, output, engine report types |
| `observatory-cli` | command-line interface | all of the above |
| `observatory-testutil` | deterministic fixture builders | core, stellar-xdr |
| `fuzz/` (not a workspace member) | `cargo-fuzz` targets for spec, WASM, and interface diff/compat parsing | engine crates |

## Data flow

```
WASM bytes ──► observatory-wasm ──► WasmReport
     │
     └─ contractspecv0 ──► observatory-spec ──► ContractSpec
                                   │
                                   └─► observatory-interface ──► ContractInterface
                                                                     │
                                        ┌────────────────────────────┤
                                        ▼                            ▼
                                   observatory-diff ──► InterfaceDiff
                                        │
                                        ▼
                                   observatory-compat ──► CompatibilityAssessment

RPC fixture or live URL ──► observatory-rpc ──► observatory-deployment ──► DeploymentInfo
                                             │
                                             ▼
                                     observatory-verify ──► VerificationResult
```

## Key decisions

- **Never execute WASM.** Inspection is purely static, using a bounded streaming
  parser (`wasmparser`).
- **Real Stellar types.** Specification, events, and ledger entries use
  `stellar-xdr`; there is no bespoke wire format.
- **Description vs. judgement.** `observatory-diff` enumerates changes;
  `observatory-compat` applies an explicit policy. Compatibility is never a
  bare boolean.
- **Canonical ordering.** Name-keyed collections are sorted; sequence-keyed
  collections (parameters, fields, cases) preserve their declared order because
  that order is semantic.
- **Versioned interface representation.** The canonical interface document is
  identified by `INTERFACE_SCHEMA_VERSION`. Additive representation changes do
  not bump it; breaking changes must bump it and be recorded in the changelog.
  Consumers must check the version before interpreting stored documents or
  comparing fingerprints. See
  [interface schema versioning](interface-schema-versioning.md).
- **Offline by default.** No unit test touches the network. The RPC layer is
  transport-agnostic, ships a deterministic mock/fixture transport, and keeps
  the live HTTPS transport behind the opt-in `live` feature. The CLI's `live`
  feature is also off by default; without it, deployment/verify/events RPC
  commands require fixtures, and with it they select fixture or live transport
  through one dispatcher and apply endpoint validation and `SsrfPolicy`.
- **Machine-readable first.** Every report is wrapped in a versioned envelope,
  with JSON Schemas under [`docs/schemas/`](schemas/README.md).

Each of these decisions has a recorded rationale and history in the
[architecture decision records](adr/README.md): never execute WASM
([ADR-0001](adr/0001-never-execute-wasm.md)), description vs. judgement
([ADR-0002](adr/0002-description-vs-judgement.md)), fixture-first RPC
([ADR-0003](adr/0003-fixture-first-rpc.md)), bounded parsing
([ADR-0004](adr/0004-bounded-parsing.md)), canonical ordering
([ADR-0005](adr/0005-canonical-ordering.md)), and offline tests
([ADR-0006](adr/0006-offline-tests.md)).

## Extension points

- `observatory-rpc::Transport` is implemented by `MockTransport` and the
  feature-gated `HttpTransport` (`live` feature; see
  [deployment.md](deployment.md#live-https-transport)); the CLI wraps both in a
  small dispatcher enum so commands stay transport-agnostic. Additional
  providers can implement the same trait.
- Add diff/compat rules by extending `observatory-compat` policy.
- Add audit rules in `observatory-audit` and register them in `docs/security.md`.
- Add output formats by extending `observatory-output` and, for CLI reports,
  `observatory-cli`.

## Implementation matrix

Status is based on source and tests, not on the roadmap. Evidence links to the
crate or document that describes the shipped behaviour; "Known gaps" lists
limits confirmed by that evidence.

| Capability | Status | Evidence | Known gaps |
| ---------- | ------ | -------- | ---------- |
| WASM inspection | Implemented (core modules) | `observatory-wasm`; [contract-inspection.md](contract-inspection.md) | Component-model binaries are rejected; deeper section coverage tracked in the backlog. |
| Artifact fingerprint | Implemented | `observatory-wasm::artifact_fingerprint` | Selectable alternative hash algorithms are roadmap work. |
| Contract metadata | Implemented | `observatory-verify` parses `contractmetav0`/`contractenvmetav0` with real XDR types; [reproducibility.md](reproducibility.md) | Metadata keys are an open vocabulary; source rebuild is not performed. |
| Contract spec parsing | Implemented | `observatory-spec`; [contract-specifications.md](contract-specifications.md) | Unknown future entry kinds stop decoding with an explicit `unsupported` error. |
| Interface model | Implemented | `observatory-interface`; [interface schema versioning](interface-schema-versioning.md); [`interface.schema.json`](schemas/interface.schema.json) | — |
| Interface diff | Implemented | `observatory-diff`, including heuristic rename detection and `--markdown`; [interface-diff.md](interface-diff.md) | Rename pairing is heuristic (only unambiguous identical-shape pairs). |
| Compatibility | Implemented | `observatory-compat`, including policy files via `--policy-file`; [compatibility.md](compatibility.md) | — |
| Events | Implemented | `observatory-events`: fixture, raw `ContractEvent` XDR, and mock `getEvents` pages; [events.md](events.md) | Live `getEvents` fetch requires rebuilding the CLI with `--features live`; default builds remain fixture-only. |
| RPC abstraction and live transport | Implemented (`live` feature) | `observatory-rpc`: `Transport`, `MockTransport`, retry policy, SSRF policy, feature-gated `HttpTransport`; `observatory-cli` forwards its off-by-default `live` feature; [deployment.md](deployment.md#live-https-transport) | Live transport is off by default and must be enabled at build time with `--features live`. |
| Deployment inspection | Implemented (fixture or opt-in live CLI) | `observatory-deployment`; [deployment.md](deployment.md) | Default builds require `--rpc-fixture`; live deployed-code retrieval requires `--features live` and validates endpoint/SSRF policy before requests. |
| Verification | Implemented (artifact hash and interface comparison) | `observatory-verify`: `verify artifact`, `verify interface` (via `DeployedCodeSource`), metadata comparison, `ci.fail_on`; [verification.md](verification.md); [configuration.md](configuration.md) | Default builds read deployed code only through fixtures; `verify batch` remains fixture-backed; never claims source-level verification. |
| Reproducibility metadata | Implemented (parse/compare, dependencies, minimal SBOM) | `observatory-verify` and CLI `repro`; [reproducibility.md](reproducibility.md) | No rebuild workflow; source reproducibility is reported as `not_performed`. |
| Security heuristics | Implemented (bounded, configurable) | `observatory-audit`: rule registry, allow-list/severity config, baseline suppressions, SARIF; [security.md](security.md) | They are heuristics, not an audit or certification; more rules and a false-positive corpus remain roadmap work. |
| JSON reports and schemas | Implemented | `observatory-output`; [schemas/README.md](schemas/README.md); [schema-versioning.md](schema-versioning.md) | — |
| CLI | Implemented | `observatory-cli`: inspection, spec, events, diff/compat, fingerprint, deployment, verify, repro, config, api, schema, completions; [cli.md](cli.md) | Live RPC requires the opt-in `live` feature; `verify batch` remains fixture-backed. |
| REST API | Implemented (local/test-grade adapter) | `observatory-api`: `/api/v1` routes, metrics, jobs, keys, audit events, webhook endpoints, pagination, idempotency; [API.md](API.md) | Bundled HTTP/1.1 adapter is not a hardened edge server; deployment/verify routes over live RPC are not included. |
| Authentication | Implemented (API keys, scopes) | `observatory-platform` auth/store; [API.md](API.md#authentication) | Default store is in memory; `FileKeyStore` is opt-in and there are no user accounts. |
| Authorization (RBAC) | Implemented | `observatory-platform` rbac; [API.md](API.md#authorization) | Role-based with optional scopes; no per-resource ACLs. |
| Rate limiting | Implemented (fixed window, per-route) | `observatory-platform` ratelimit; [API.md](API.md#rate-limiting) | Process-local and in-memory; no distributed limiter. |
| OpenAPI | Implemented with sync test | `observatory-api::openapi`; [API.md](API.md#openapi-synchronization) | Schemas cover request bodies; richer response schemas remain future work. |
| Webhooks | Implemented (registration + signed delivery) | `observatory-platform::webhook` / `webhook_delivery`; [webhooks.md](webhooks.md); [API.md](API.md#webhook-subscriptions) | Built-in delivery transport covers loopback HTTP and non-loopback plaintext only with explicit opt-in; HTTPS needs a TLS-capable `WebhookTransport`. |
| SDKs | Implemented (Rust and TypeScript) | `crates/observatory-client`; `sdks/typescript`; [sdk.md](sdk.md) | Python client not started. |
| Persistence | Partial | API keys via `observatory-platform::store::FileKeyStore`; webhook subscriptions via optional `api.webhook_store_path`; background jobs via optional `api.job_store_path` / `JobQueue::open`; audit events via optional `api.audit_log.path`; [configuration.md](configuration.md); [API.md](API.md#not-included) | Users and rate-limit windows remain in memory only. |
| Configuration | Implemented | `observatory-platform` project/config; `observatory-cli config show`; [configuration.md](configuration.md) | Deliberately small `OBSERVATORY_*` override set; no config-file writer. |
| GitHub Action | Implemented | `.github/actions/observatory` (`inspect`, `diff`, `compat`); [ci.md](ci.md#github-action) | Three commands only; not a security audit or certification. |
| Fuzzing | Implemented (three targets) | `fuzz/` (`spec_parse`, `wasm_inspect`, `interface_diff`) and scheduled `Fuzz smoke` workflow; [testing.md](testing.md#fuzzing) | Separate nightly `cargo-fuzz` crate; no event-parser target yet. |
| Live RPC | Implemented (opt-in) | `observatory-rpc/src/live.rs` behind `live`, with endpoint validation and `SsrfPolicy`; CLI `deployment inspect`, `verify artifact`, `verify interface`, and `events` wire it when built with `--features live`; [deployment.md](deployment.md#live-https-transport) | Off by default; API and `verify batch` remain fixture-backed. |

## Platform layer

The developer-platform layer wraps the intelligence engine without duplicating
any analysis:

```
HTTP adapter (observatory-api::http)
        │
Router + middleware (observatory-api::api)  ← auth, RBAC, rate limit
        │
Application services (observatory-platform::service::Observatory)
        │
Contract-intelligence engine (wasm/spec/interface/diff/compat/...)
```

- `observatory-platform` owns authentication, authorization, rate limiting,
  configuration and environment overrides, jobs, persistence backends, and
  webhook registration/signed delivery. It depends on the engine; the engine
  never depends on it.
- `observatory-api` owns HTTP concerns, request DTOs, routing, metrics, and
  OpenAPI. It contains no analysis logic.
- `observatory-client` and `sdks/typescript` are transport clients for the REST
  API; they do not depend on the server crates (see [sdk.md](sdk.md)).
- The router is transport-agnostic (`Api::handle` takes a parsed request and
  returns a response), so it is fully testable without sockets.
- Webhook delivery uses an injectable `WebhookTransport`; the built-in
  `HttpTransport` is loopback-HTTP oriented and HTTPS delivery requires a
  TLS-capable implementation (see [webhooks.md](webhooks.md)).

## Platform security model

See [threat-model.md](threat-model.md) for assets, trust boundaries, per-component
STRIDE threats, and residual risks.

- **No execution.** The API only calls the same bounded, non-executing
  inspection path as the CLI.
- **Authentication.** Keys are random, stored only as SHA-256 hashes, and the
  hash is never serialized. The plaintext is returned once at creation.
- **Authorization.** Roles are hierarchical (`viewer ⊂ developer ⊂ maintainer ⊂
  admin`) and checked per endpoint via explicit permissions.
- **Bounds.** HTTP bodies are bounded (`MAX_BODY_BYTES`), artifact payloads are
  bounded (`MAX_WASM_BYTES`), and header counts are bounded.
- **Rate limiting.** Fixed-window, per key or client, with standard headers.
- **Errors.** Stable machine-readable codes; internal messages are mapped to
  statuses without leaking stack details.
- **Outbound HTTP.** Server-initiated requests exist only in explicit paths.
  The live RPC transport (`observatory-rpc` `live` feature) validates every
  endpoint and applies `SsrfPolicy` before each connection, never follows
  redirects, and ignores environment proxies. Webhook registration requires
  `https` URLs without embedded credentials; the built-in webhook transport
  sends plaintext only to loopback receivers unless `allow_insecure_http` is
  explicitly set, and HTTPS delivery requires a TLS-capable transport. The
  residual DNS-rebinding window is documented in
  [deployment.md](deployment.md#address-policy-ssrf).
