# CLI reference

```
stellar-contract-platform [OPTIONS] <COMMAND>
```

## Global options

| Option | Description |
| ------ | ----------- |
| `--json` | Emit a machine-readable JSON report envelope. Equivalent to `--format json`; when both are given, `--json` wins. |
| `--format <human\|json\|sarif>` | Output format; defaults to `human`. `text` is accepted as an alias for `human`. `sarif` is accepted only by `inspect --security`. |
| `--compact` | With JSON output, emit each report as a single compact line ending in one newline. Requires `--json` or `--format json`; rejected for text and SARIF output. Pretty JSON remains the default. |
| `--output <FILE>` | Write the primary command report atomically to `FILE` instead of stdout. Supports human, JSON, SARIF, and JUnit reports. Diagnostics stay on stderr and stdout stays empty. Rejected for `api serve`, directories, and symlink targets. |
| `--config <FILE>` | Project configuration file; discovered automatically when omitted. |
| `--profile <NAME>` | Select a per-network configuration profile. See [configuration.md](configuration.md#per-network-profiles). |
| `-q`, `--quiet` | Suppress non-essential diagnostics (progress/notes and the `api serve` listening banner). Primary results still print, and `--quiet` wins over `--verbose`. |
| `-v`, `--verbose` | Emit diagnostics to stderr (repeatable). Diagnostics never go to stdout, so piped result output stays clean. |
| `-h`, `--help` | Print help. |
| `-V`, `--version` | Print version. |

### Output files (`--output`)

`--output <FILE>` redirects the primary command report from stdout to `FILE`.
The report is produced in memory and written to a unique temporary file in the
target directory, which is renamed into place only when the command completes
successfully. A failed command leaves an existing target file untouched and
cleans up the temporary file, so a report is either written completely or not
at all. Output paths that name a directory or a symbolic link are rejected
(exit `3`), and the parent directory must already exist.

When `--output` is set, stdout stays empty (including for diagnostics such as
`--verbose`; JSON error reports are sent to stderr) and exit codes are
unchanged. Commands that complete with a nonzero verdict such as `compat`
(exit `6`) or `verify artifact` (exit `7`) still write their report.

`--output` only selects the destination; format selection is unchanged:
`--json` still wins over `--format`, and `--format sarif` / `--format junit`
keep their command restrictions. Command-specific secondary output options
such as `verify interface --dump-interface <FILE>` remain independent: they
write their own file as before and may be combined with `--output`. `api serve`
has no report and rejects `--output`.

## Commands

### Reading WASM from stdin (`-`)

Commands that accept a WASM artifact path (`inspect`, `spec`, `fingerprint`,
`verify artifact`, `verify interface`, and `repro`) also accept `-` to read the
artifact bytes from standard input, so build output can be piped directly:

```bash
cargo build --release --target wasm32-unknown-unknown
stellar-contract-platform inspect - --json \
  < target/wasm32-unknown-unknown/release/my_contract.wasm
```

`-` is read only when explicitly supplied; commands never wait on a terminal's
stdin otherwise. The standard input stream is bounded by the same 64 MiB
artifact limit as files and is rejected as soon as the limit is exceeded,
without buffering an oversized stream. Errors name `stdin (`-`)` rather than a
file path. `diff`, `compat`, `deployment compare`, and `repro --reference` accept
`-` for at most one side; using it for both sides is a usage error (exit `2`).
The artifact is read once, so stdin can only be consumed by a single input.

### `inspect <WASM> [--security] [--baseline <FILE>] [--dump-section <NAME>]`

Inspects a WASM artifact: size, version, artifact SHA-256, type/function/table/
global counts, memories, imports, exports, custom sections, and code size. With
`--security`, runs bounded heuristics.

`--baseline <FILE>` (requires `--security`) accepts either a suppression file
(JSON, YAML, or TOML) or a JSON baseline comparison derived from an existing
audit report. Suppression files hide matched findings, report the count
separately, and add a `suppression_summary` with unmatched and near-expiry
entries; comparison baselines report only new findings while keeping existing
findings in `baselined_findings` and stale entries in `removed_findings`. See
[security.md](security.md#baseline-suppressions) and
[security.md](security.md#baseline-comparison).

`--dump-section <NAME>` prints the named custom section payload as lowercase
hex. The dump is bounded at 64 KiB: a larger payload is rejected with an error
rather than truncated. An absent section is reported as absent and does not fail
the command. The section is only read; it is never executed.

`--format sarif` (with `--security`) prints the findings as a SARIF 2.1.0
document instead of the JSON report envelope, for code-scanning dashboards. Rules
are emitted once per finding id with a short description and a default level
mapped from the audit severity (`ERROR` to `error`, `WARN` to `warning`);
results carry the rule id, level, message, and a `locations` entry when the
finding has a path. Rules and results are sorted, so the document is
deterministic. The document describes bounded heuristics and is not a security
certification. See [security.md](security.md#sarif-output).

### `spec <WASM> [--function <NAME> | --type <TYPE>] [--search <QUERY>] [--kind <KIND>]`

Summarizes the contract specification. `--search` filters functions, types,
and events by a case-insensitive substring of their name; `--kind` restricts
results to one of `function`, `struct`, `enum`, `union`, `error-enum`, or
`event`. Empty matches succeed with an empty result. Filters compose with
`--function`/`--type`; contradictory combinations (for example
`--function x --kind struct`, or `--function` with `--type`) fail. `--function` prints a single function;
`--type` prints a single user-defined type.

In human output, documentation strings carried by the specification are
rendered for functions and types, and for the type and per-field/case members
printed by `--type`. Documentation is omitted when empty; nothing is invented.
The `--json` output is unchanged.

### `events [<FILE>] [--rpc-fixture <FILE>] [--rpc-url <URL>] [--network <NET>] [--contract <ID>] [--topic <TEXT>] [--type <TYPE>] [--from-ledger <LEDGER>] [--to-ledger <LEDGER>] [--limit <N>]`

Decodes an event fixture and filters it. `--from-ledger` and `--to-ledger` are
inclusive ledger-sequence bounds; events without a ledger are excluded when
either bound is set. The range is validated (`from <= to`); an inverted range
is an invalid-input error (exit code `2`). `--limit` is applied last.

`--rpc-fixture` reads a mock `getEvents` JSON-RPC fixture and paginates it
offline: provide a `{ "__sequence": [page1, page2, ...] }` fixture where each
page has `events`, and a `cursor` only when another page follows.

With a CLI built using `--features live`, omitting a fixture and file fetches
`getEvents` from `--rpc-url`, then configured `rpc.endpoint`, then the resolved
network's default RPC URL. The live path applies endpoint validation and the
SSRF policy before any request. Without the `live` feature, omitting
`--rpc-fixture` and the file fails with an actionable usage error (exit `2`).
The default unit test suite stays offline.

### `diff <OLD> <NEW> [--allowlist <FILE>] [--markdown] [--breaking-only]`

Diff two contract interfaces. `--allowlist` takes a versioned allowlist file
(`.json`, `.yml`/`.yaml`, or `.toml`) of acknowledged changes matched by
fingerprint or kind/path pattern; see
[`interface-diff.md`](interface-diff.md#allowlist-for-acknowledged-changes).
Malformed or expired allowlists fail before WASM is loaded. Changes are classified as breaking,
non-breaking, or informational. Always exits `0`.

`--breaking-only` restricts human output and `--markdown` to breaking changes
only; the summary header still reports the full diff counts. With `--json`
(or `--format json`), the report is always JSON (taking precedence over
`--markdown`) and retains the full `summary` counts while `changes` is filtered
to breaking entries.

### `compat <OLD> <NEW> [--policy strict|lenient|additive] [--policy-file <FILE>]`

Assess compatibility under a documented policy. `additive` accepts new
functions, types, and events and treats removals/modifications as breaking.
Exits `6` when incompatible.
`--policy-file` loads explicit rules from a `.yml`, `.yaml`, `.toml`, or `.json`
document; see [compatibility.md](compatibility.md). The GitHub Action exposes
`policy-file` (forwarded as `--policy-file`) and `failure-threshold`
(`strict`, `lenient`, or `additive`, forwarded as `--policy`) for this command; see
[ci.md](ci.md#github-action).

### `fingerprint <WASM>`

Prints the artifact SHA-256 and, when a specification is present, the canonical
interface fingerprint. Output always includes the fingerprint metadata:
`algorithm` is `sha256` and `version` is `1` by default.

`--explain` adds a stable per-component list with byte sizes and hex digests
for `artifact`, `contract_spec` (raw `contractspecv0` payload), and
`canonical_interface` (canonical interface JSON). The default fingerprint is
unchanged. Component digests other than the artifact are informational; see
[fingerprinting.md](fingerprinting.md#explain-mode---explain).

### `deployment inspect <CONTRACT_ID> [--rpc-fixture <FILE>] [--rpc-url <URL>] [--network <NET>]`

Inspects a deployed contract. `--rpc-fixture` uses a deterministic RPC fixture.
When it is absent and the CLI was built with `--features live`, the command uses
`--rpc-url`, configured `rpc.endpoint`, or the resolved network default. Without
the `live` feature, omitting `--rpc-fixture` fails with a usage error (exit `2`).
Endpoint validation and the SSRF policy apply before any network request.

### `deployment compare --left-wasm <FILE> | --left-fixture <FILE> --right-wasm <FILE> | --right-fixture <FILE> [--contract <ID>] [--left-network <NET>] [--right-network <NET>]`

Compares one contract across two networks or local artifacts. The hash verdict
and interface verdict are reported separately: each is `match`, `mismatch`, or
`unknown`. When both interfaces are known, `interface_diff` carries per-change
detail. `--contract` is required only when a side uses an RPC fixture. Network
labels default to `mainnet` (left) and `testnet` (right). Always exits `0`. See
[deployment.md](deployment.md#cross-network-comparison).

### `verify artifact <WASM> --contract <ID> [--rpc-fixture <FILE>] [--rpc-url <URL>] [--network <NET>]`

Compares the local artifact hash against the deployed executable hash. Transport
selection matches `deployment inspect`: a fixture wins when given; otherwise a
`--features live` build uses `--rpc-url`, configured `rpc.endpoint`, or the
network default, and a default build fails with a usage error (exit `2`).

- `MATCH` exits `0`.
- `MISMATCH` exits `7`.
- `INSUFFICIENT_DATA` / `ERROR` exit `8`.

These are the defaults. `ci.fail_on` in the project configuration selects which
statuses fail; see [verification.md](verification.md#artifact-verification).

### `audit rules`

Lists every audit rule exactly once, sorted by rule id, with its default
severity, `stable` or `experimental` status, and short description. Text mode
prints tab-separated columns; `--quiet` omits the heading and summary line.
`--json` / `--format json` emits the `audit.rules` report envelope with the same
registry used by `inspect --security`, configuration validation, and
suppressions. See [security.md](security.md#rules).

`verify interface <WASM> --contract <ID> [--rpc-fixture <FILE>] [--rpc-url <URL>] [--network <NET>]`
compares the local interface against the deployed interface using the same
fixture-or-live transport selection as `verify artifact`. It also accepts
`--dump-interface <FILE>` (with optional `--force` to replace an existing file)
to save the fetched deployed canonical interface JSON; see
[verification.md](verification.md#dumping-the-deployed-interface).

### `verify metadata <FILE>` and `verify compare <LEFT> <RIGHT>`

Parse and compare build metadata JSON documents. `verify compare` reports the
semantic `rssdkver` classification and accepts `--sdk-policy
<exact|patch|minor|major>` (default `exact`); see
[verification.md](verification.md#sdk-version-compatibility).

### `repro <WASM> [--reference <WASM>]`

Reports `contractenvmetav0` and `contractmetav0` contents. With `--reference`,
also reports `match`/`mismatch` for the embedded metadata. The report always
states `source_reproduction: not_performed`; the tool never rebuilds from source
and never claims source reproducibility. See
[reproducibility.md](reproducibility.md).

With `--dependencies`, reports `dep:<name>` entries from `contractmetav0` and,
when a reference is supplied, a deterministic comparison of them. Missing
dependency data is reported as `unavailable`, never as an empty list. See
[reproducibility.md](reproducibility.md#dependency-metadata).

With `--sbom`, emits a minimal `observatory-sbom/1` document with the component
identity, SHA-256 artifact hash, and any `dep:` entries. Fields that cannot be
determined are `null` and listed in `unavailable`; the command does not invent
data. Add `--sbom-format cyclonedx` to emit the same dependency data as a
CycloneDX 1.5 document (`kind: repro.sbom.cyclonedx`) instead; the default
remains `observatory`, and `--sbom-format` requires `--sbom`. See
[reproducibility.md](reproducibility.md#minimal-sbom).

### `config show`

Prints the effective merged configuration for the selected profile: values from
built-in defaults, the discovered or `--config` file, and profile overrides,
resolved through the same loaders runtime commands use. Supports the global
`--config`, `--profile`, `--format`, and `--json` options.

Text output is a key/value listing; JSON output uses the standard report
envelope with `kind: config.show`. The resolved view includes the configuration
source path (or built-in defaults when no file is used), selected profile,
project name/network, compatibility policy, RPC endpoint and timeouts, maximum
response size, API authentication/rate-limit/CORS settings, `ci.fail_on`, and
audit settings. Credential material in free-form values such as endpoint URLs is
redacted (for example `?api_key=***`), and no API keys, webhook secrets, or
environment values are included.

A missing explicit `--config` file fails with the same error as other commands.
With no configuration file discovered, the command reports the documented
built-in defaults.

### `doctor`

Prints capabilities, schema version, networks, and the RPC transport capability
of the running build (`fixture/mock only` without the `live` feature; fixture
and live HTTP transport with `--features live`).

### `schema <KIND>` and `schema --list`

Prints the bundled JSON Schema for a report kind to stdout. Every report schema
under `docs/schemas` is embedded in the binary at compile time, so the command
needs neither network access nor a project configuration file. The output is
byte-identical to the repository file and can be piped directly to a JSON
Schema validator.

`--list` prints the available kinds, one per line, in sorted order. `interface`
is the canonical contract interface document rather than a report envelope, so
it is not listed. Missing or unknown kinds are usage errors (exit `2`) that list
the valid kinds. See [schemas/README.md](schemas/README.md).

### `completions <SHELL>`

Prints a completion script for `bash`, `zsh`, `fish`, or `powershell` to stdout.

```bash
# bash
stellar-contract-platform completions bash \
  > ~/.local/share/bash-completion/completions/stellar-contract-platform

# zsh (a directory on $fpath)
stellar-contract-platform completions zsh > "${fpath[1]}/_stellar-contract-platform"

# fish
stellar-contract-platform completions fish \
  > ~/.config/fish/completions/stellar-contract-platform.fish

# PowerShell (add the generated script to your profile, then restart the shell)
stellar-contract-platform completions powershell | Out-File -Encoding utf8 $PROFILE
```

## Exit codes

| Code | Meaning |
| ---- | ------- |
| `0` | success |
| `2` | usage error |
| `3` | input / filesystem error |
| `4` | parse / decode error |
| `5` | unsupported feature |
| `6` | incompatible interface change |
| `7` | verification mismatch |
| `8` | verification inconclusive |

## JSON envelope

Every `--json` report has the shape:

```json
{
  "schema_version": "1.0",
  "kind": "inspect",
  "tool": "stellar-contract-platform",
  "version": "0.1.0",
  "data": { }
}
```

Every report carries producer metadata: `schema_version` (envelope contract),
`kind` (report shape), `tool` (producing tool name), and `version` (producing
package version). The library exposes `report_with_version` /
`ErrorReport::from_error_with_version` so callers and tests can inject a
controlled version.

Errors serialize as `{ "schema_version", "kind", "tool", "version", "code", "message" }`.
Older error reports without `tool`/`version` remain valid against the schema,
and parsers that ignore unknown fields keep working.

## Batch verification

`verify batch <MANIFEST>` verifies several artifacts against the same
fixture-backed RPC transport and exits with an aggregate status (`0` all match,
`7` any mismatch, `8` insufficient data). The manifest is JSON:

```json
{
  "entries": [
    {
      "artifact": "contracts/token.wasm",
      "contract": "C...",
      "rpc_fixture": "fixtures/rpc/token.json",
      "network": "testnet"
    },
    {
      "artifact": "contracts/vault.wasm",
      "contract": "C...",
      "rpc_fixture": "fixtures/rpc/vault.json"
    }
  ]
}
```

`network` is optional per entry and falls back to `--network`, then the project
configuration, then `testnet`. The JSON report (`kind: verify.batch`) contains
each result plus `summary.total`, `matched`, `mismatched`, and
`insufficient_data`. No artifact or repository file is written.

### Recursive batch discovery

`verify batch --recursive <DIR> --contract <ID> --rpc-fixture <FILE>` discovers
built artifacts under a directory tree and verifies each one with the same
batch model, reporting, and exit codes as manifest mode. It cannot be combined
with a positional manifest; use one or the other.

Discovery rules:

- only regular files whose extension is `.wasm` (case-insensitive) are
  candidates;
- hidden directories (names starting with `.`) and `target`/`node_modules` are
  skipped;
- symlinks are never followed, so traversal cannot escape `DIR` or loop;
- `--max-depth <N>` bounds directory recursion (`0` inspects only `DIR`; the
  default and maximum are `32`), and discovery fails past `10,000` artifacts;
- results are sorted lexicographically by path and each result includes its
  `artifact` path.

A missing/non-directory `DIR`, an empty tree, a missing `--contract` or
`--rpc-fixture`, or a malformed fixture is an input/usage error (exit `2`).
Per-artifact read or verification failures become `ERROR` entries in the batch
instead of aborting the remaining artifacts.

`--format junit` renders the same batch as JUnit XML for CI test reporting
(`tests` = total, `failures` = mismatched, `errors` = errors, `skipped` =
insufficient_data). It is only accepted by `verify batch`; other commands reject
it. See [verification.md](verification.md#batch-verification).
