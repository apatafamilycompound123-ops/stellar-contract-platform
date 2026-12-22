# Security

For assets, actors, trust boundaries, per-component STRIDE threats, and accepted
residual risks, see the [threat model](threat-model.md).

## Model

Stellar Contract Observatory treats every artifact, specification, event, and RPC
response as untrusted input. The core guarantees:

- **No execution.** WASM is never run. Inspection is static and streaming.
- **Bounded parsing.** Input sizes and entry counts are limited; failures return
  structured errors, never panics on malformed input.
- **No network by default.** Unit tests and core workflows are offline.
- **Structured errors.** Errors carry stable machine-readable codes.

## Heuristics

`inspect --security` runs bounded, deterministic checks from `observatory-audit`:

- specification validation (duplicates, unknown references, arity),
- empty/duplicate names,
- events with more than two prefix topics,
- artifact checks (no code section, no `contractspecv0`, truncated listings,
  oversized specification sections).

### Rules

Every emitted id is listed here. `docs/security.md` and the rule registry in
`observatory-audit` are checked against each other by a test.

Each rule row starts with an explicit anchor `<a id="<rule id>"></a>` using
the lowercased rule id, for example `<a id="spec.error"></a>`. SARIF rule
descriptors link to these anchors as
`https://github.com/AyinkxLab/stellar-contract-platform/blob/main/docs/security.md#<anchor>`;
keep anchors stable when renaming headings.

| Id | Severity | Experimental | Rationale | Limitations |
| -- | -------- | ------------ | --------- | ----------- |
| <a id="spec.error"></a>`spec.error` | ERROR | no | Specification validation found an inconsistency: a duplicate function or type name, a duplicate enum discriminant, a reference to an unknown type, or more than one return type. | Mirrors `observatory_spec::validate`; it proves internal consistency only, not that the spec matches deployed behaviour. |
| <a id="spec.warning"></a>`spec.warning` | WARN | no | Specification validation found a warning, currently a duplicate event name. | Event payload shape is not validated. |
| <a id="spec.info"></a>`spec.info` | WARN | no | Reserved for an informational specification issue. | No current check emits it. |
| <a id="interface.empty"></a>`interface.empty` | WARN | yes | The interface declares no functions, types, or events, so there is nothing to inspect or call. | A stub or intermediate build artifact can legitimately be empty. |
| <a id="interface.no-functions"></a>`interface.no-functions` | WARN | yes | The interface declares types or events but no functions, so consumers have no entry point. | Event-only or type-only ABI surfaces are possible, although unusual. |
| <a id="naming.mixed-script"></a>`naming.mixed-script` | WARN | yes | A name mixes ASCII and non-ASCII letters, which can be used to create visually confusable (homoglyph) identifiers. | Experimental and low confidence. Identifiers from non-Latin languages legitimately mix scripts; review each finding in context. This is not a vulnerability. |
| <a id="naming.zero-width"></a>`naming.zero-width` | WARN | yes | A name contains zero-width, control, or bidirectional formatting characters that are invisible in many editors and can disguise an identifier. | Experimental and low confidence. Some generated bindings may include unusual characters legitimately. This is not a vulnerability. |
| <a id="interface.duplicate-function"></a>`interface.duplicate-function` | ERROR | no | Two functions with one name cannot both be called unambiguously. | Compares names only; an overload with a distinct name is not reported. |
| <a id="interface.duplicate-type"></a>`interface.duplicate-type` | ERROR | no | A user-defined type name must resolve to a single definition. | Applies to structs, unions, enums, and error enums across the whole interface. |
| <a id="interface.duplicate-event"></a>`interface.duplicate-event` | ERROR | no | Two events with one name cannot be told apart by consumers. | Compares names only, not topics or payloads. |
| <a id="function.empty-name"></a>`function.empty-name` | ERROR | no | A function with a blank name cannot be exported or called by name. | Checks the name after trimming whitespace. |
| <a id="function.duplicate-param"></a>`function.duplicate-param` | WARN | yes | Duplicate parameter names confuse generated clients and documentation even though the ABI is positional. | Compares exact, non-empty names within one function. |
| <a id="function.unknown-type"></a>`function.unknown-type` | ERROR | no | A parameter or return type references a user-defined type with no definition, so the call ABI cannot be resolved. | Checks function signatures only; type and event declarations are covered by `type.unknown-type`. |
| <a id="type.unknown-type"></a>`type.unknown-type` | ERROR | no | A struct field, union case, or event parameter references a user-defined type with no definition, so the declaration cannot be resolved. | Checks declared type references only; unknown types in function signatures are reported by `function.unknown-type`. |
| <a id="event.too-many-prefix-topics"></a>`event.too-many-prefix-topics` | ERROR | no | A Soroban event may declare at most two prefix topics; more cannot be emitted by a conforming contract. | Static declaration check; runtime topic counts are never observed. |
| <a id="type.duplicate-field"></a>`type.duplicate-field` | WARN | yes | A struct with duplicate field names is almost certainly a code-generation bug, although the XDR encoding remains decodable. | Compares names only, not field types or order. |
| <a id="type.duplicate-case"></a>`type.duplicate-case` | WARN | yes | Duplicate union or enum case names break name-based matching, even though numeric encodings may still be distinct. | Compares names only, not the numeric values. |
| <a id="artifact.no-code"></a>`artifact.no-code` | WARN | no | A module with no code section has nothing to deploy or execute. | Does not detect a present but empty code section. |
| <a id="artifact.no-contract-spec"></a>`artifact.no-contract-spec` | WARN | yes | A module with no `contractspecv0` section has no embedded interface and may not be a Soroban contract. | A contract can be valid with its ABI distributed separately from the artifact. |
| <a id="artifact.truncated-report"></a>`artifact.truncated-report` | WARN | no | The import, export, or custom-section listing hit a parser bound, so the report is incomplete. | Reports that truncation happened, not what was omitted. |
| <a id="artifact.no-memory"></a>`artifact.no-memory` | WARN | yes | Soroban contracts normally declare linear memory, so its absence is suspicious. | Some valid modules do not declare memory that this static listing observes. |
| <a id="artifact.memory64"></a>`artifact.memory64` | WARN | yes | A 64-bit linear memory (`memory64` proposal) is unexpected for a Soroban contract, which targets 32-bit linear memory. | Reports the declared flag only; it does not judge whether a non-Soroban module is otherwise valid. |
| <a id="artifact.oversized-spec"></a>`artifact.oversized-spec` | WARN | yes | A `contractspecv0` section larger than 4 MiB is unusual and may indicate generated or padded data. | The 4 MiB threshold is heuristic; large generated interfaces can exceed it legitimately. |
| <a id="artifact.metadata-without-contract-spec"></a>`artifact.metadata-without-contract-spec` | WARN | yes | Soroban metadata with no `contractspecv0` section means the embedded build metadata does not describe an inspectable interface. | Some toolchains may emit metadata before the spec. |
| <a id="artifact.metadata-without-code"></a>`artifact.metadata-without-code` | WARN | yes | Metadata claims a Soroban build but the module has no code section, so the artifact cannot be the built contract. | Metadata-only artifacts are reported even when intentionally produced. |
| <a id="artifact.duplicate-metadata-section"></a>`artifact.duplicate-metadata-section` | WARN | yes | More than one `contractmetav0`/`contractenvmetav0` section makes the effective metadata parser-dependent. | Reports each duplicated section name once; it does not compare section contents. |
| <a id="artifact.unbounded-memory"></a>`artifact.unbounded-memory` | WARN | yes | A defined linear memory with no maximum page limit can grow until the host or runtime limit is reached, so its resource envelope is not bounded by the artifact. | Checks defined memories in module order (one finding per memory, named by index); imported memories are not listed in `WasmReport.memories`, and `memory64` memories are reported by `artifact.memory64` instead of being double-reported. |

All rules read only the in-memory interface or `WasmReport`, use bounded
iteration over already-parsed collections, and are deterministic. Duplicate
checks report each duplicated name once.

Rules marked `experimental` may change. Heuristic ids are stable for CI.

`audit rules` prints the same registry from `observatory-audit` without opening
this document: one line per rule with its id, default severity (`WARN` or
`ERROR`), `stable`/`experimental` status, and short description. With
`--format json` (or `--json`) it emits the `audit.rules` report envelope; the
registry order is deterministic and sorted by rule id. `--quiet` omits the text
heading and summary counts.

### Configuration

`inspect --security` reads the `audit` block from the project configuration:

```yaml
audit:
  enabled:              # default: every non-experimental rule
    - spec.error
    - artifact.no-code
  severity:
    artifact.no-code: ERROR
```

- `enabled` is an allow-list. A rule not listed is skipped. When the field is
  absent, all non-experimental rules run and experimental rules are skipped;
  list an experimental rule by id to opt in.
- `severity` replaces a rule's default severity (`WARN` or `ERROR`) after the
  rule runs. Overriding `WARN` to `ERROR` can change the overall audit status.
- Every id must appear in the rule table and in the crate's `RULE_IDS` registry.
  An unknown id is a configuration error, not a silently ignored rule.

### CLI rule filters

`inspect --security` accepts repeatable `--rule <ID>` and `--ignore-rule <ID>`
flags to select rules directly:

```sh
stellar-contract-platform inspect contract.wasm --security --rule spec.error --rule artifact.no-code
stellar-contract-platform inspect contract.wasm --security --ignore-rule artifact.no-code
stellar-contract-platform inspect contract.wasm --security --rule spec.error --ignore-rule artifact.no-code
```

Precedence, highest first:

1. `--rule` is an include allow-list. When at least one `--rule` is given it
   overrides `audit.enabled` from the configuration file; experimental rules
   may be selected explicitly.
2. Without `--rule`, `audit.enabled` applies, or every non-experimental rule
   when that field is absent.
3. `--ignore-rule` removes rules from the resulting set (`audit.enabled` or the
   default rule set). An id may not appear in both `--rule` and
   `--ignore-rule`; that conflict is rejected.
4. `audit.severity` overrides still apply to the rules that remain.

Validation is strict and errors exit with code `2`:

- every id in `--rule` and `--ignore-rule` must be registered; an unknown id is
  rejected with the list of valid ids and a pointer to `audit rules`;
- an id may not appear in both `--rule` and `--ignore-rule`;
- a non-empty filter that leaves no effective rules (for example ignoring every
  rule in the set) is rejected.

When either filter is used, the JSON report records the effective filter under
`data.audit.rule_filter` as `include`, `ignore`, and `effective` arrays (sorted
and deduplicated), so a run can be reproduced. SARIF output carries the same
metadata in `runs[0].properties.rule_filter` and only contains findings and rule
descriptors for the filtered result. Without filters, existing behavior and
output are unchanged.

### Baseline suppressions

Accepted findings can be hidden with `inspect --security --baseline <FILE>`
(`.json`, `.yml`/`.yaml`, or `.toml`). Suppressed findings are removed from the
report but counted in `suppressed`, and the status is recomputed from the
remaining findings, so the result never pretends a finding was fixed.

```yaml
suppressions:
  - rule: artifact.no-code
    reason: Intermediate build artifact; the deployable module is checked in CI.
    expires: 2026-12-31
  - rule: function.empty-name
    path: function::
    reason: Generated stub retained for ABI compatibility.
```

- `rule` must be a registered rule id.
- `path` is optional. When present it must match the finding's path exactly;
  when absent the rule is suppressed at every path.
- `reason` is required and must be non-empty, so CI history records why the
  waiver exists.
- `expires` is optional and is the last day the suppression applies, in
  `YYYY-MM-DD`. After that date the finding is reported again; expired entries
  are not errors, so stale baselines surface instead of disappearing.
- Unknown fields, unknown rule ids, empty paths or reasons, and malformed dates
  are errors (exit code `2`), never ignored.
- The file is validated even when no finding matches.

When a suppression file is applied, the audit also produces an additive
`suppression_summary` diagnostic (returned alongside the report by
`apply_suppressions_with_summary` and included in the `inspect --security`
JSON payload when a suppression baseline is used). It records per-entry match
counts and reports:

- every unmatched entry once, with its rule id and optional path;
- every active entry expiring within `SUPPRESSION_EXPIRY_WARNING_DAYS` (30 days,
  inclusive) with its expiry date and remaining days;
- no diagnostics for fully matched, non-expiring entries, and none for an empty
  suppression file.

Diagnostics never include suppression reasons, so only rule and path
identifiers plus expiry dates appear. Expired entries remain inactive rather
than parse errors.

### Baseline comparison

`inspect --security --baseline <FILE>` also accepts a JSON baseline derived from
an existing audit report: an `inspect --security` report envelope, a `security`
report envelope, a bare `AuditReport`, or an `audit.baseline` document. When the
input JSON is a `Suppressions` file (`{"suppressions": [...]}`), the suppression
behavior above applies unchanged.

Finding identity in a comparison baseline is `(rule, path, artifact)`; message
text and severity are not part of the identity. `artifact` is optional and is
resolved from the envelope's `wasm.artifact_sha256` or an explicit entry field.
A baseline entry with artifact context matches only the identical artifact
context; an entry without it matches on rule and path.

- Findings not present in the baseline are reported as new in `findings`; the
  report status is recomputed from new findings only.
- Current findings present in the baseline remain visible in the additive
  `baselined_findings` field rather than being hidden.
- Baseline entries that match no current finding are listed in the additive
  `removed_findings` field, so stale entries are visible.
- A new rule id or a changed path never matches an existing entry.
- Identical input against its own report yields zero new findings.
- Malformed JSON, a report of another kind (for example `events`), a missing
  `findings` array, an unknown rule id, or an empty path fails validation with a
  clear error (exit code `2`).

Baselines are deterministic and additive; existing consumers that ignore unknown
fields keep working, and `baselined_findings`/`removed_findings` are omitted when
empty. Because severity and messages are excluded from identity, a baseline can
become stale when rules are renamed or removed; `removed_findings` surfaces
entries that no longer match so the baseline can be refreshed from a current
report. Regenerate the baseline after intentional triage changes.

> These checks are **not** a security audit and provide no guarantees. They catch
> structural inconsistencies, nothing more.

## SSRF policy

The RPC layer ships an address policy (`observatory_rpc::net`) that must be
applied before any live request. It classifies literal addresses and resolves
hostnames, then rejects any non-public result:

- loopback, private (RFC 1918), link-local, and cloud metadata
  (`169.254.169.254`);
- IPv6 unique-local and link-local;
- shared (`100.64.0.0/10`), benchmarking, documentation, unspecified, multicast,
  broadcast, and reserved ranges;
- IPv4-mapped IPv6 addresses are classified as IPv4, so `::ffff:127.0.0.1` is
  rejected.

`SsrfPolicy::strict()` blocks loopback; `SsrfPolicy::local()` permits it for
local development only. Endpoints can be checked with
`Endpoint::validate_ssrf(&policy)`. The live transport calls this before every
request.

The fixture transport performs no network I/O, so SSRF is structurally absent
on that path. The live transport (`observatory-rpc` feature `live`) revalidates
the endpoint and address policy before each connection, does not follow
redirects, does not use environment proxies, and bounds the response body.

The URL rules, accepted and rejected examples, and the endpoint trust model
(including that RPC responses are untrusted input) are documented in
[deployment.md](deployment.md#endpoint-validation-and-trust).

## SARIF output

`inspect --security --format sarif` renders the same findings as a
[SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
document for code-scanning dashboards:

- `tool.driver` names the tool and lists one rule per emitted finding id, each
  with a short description, `help.text`, a `helpUri` pointing at the rule's
  anchor in this document, and a `defaultConfiguration.level` mapped from the
  audit severity (`ERROR` to `error`, `WARN` to `warning`).
- `results` carry `ruleId`, `level`, `message.text`, and a `locations` entry
  with the finding path when one is recorded.
- Rules and results are sorted, so the same report produces the same document.
- When rule filters are used, `runs[0].properties.rule_filter` records the
  effective filter metadata and only filtered findings are emitted.

The document is not a report envelope, so there is no `docs/schemas` JSON
Schema for it; the structural test in `observatory-audit` validates the SARIF
shape instead. Like the findings themselves, it describes structural
inconsistencies and is **not** a security certification.

## What is out of scope

- Detecting malicious contract logic.
- Validating that a deployed contract is safe.
- Trusting or authenticating RPC endpoints (live request authentication is not
  implemented).

## Incident response

For compromised API keys or webhook signing secrets, follow the
[API key and webhook secret compromise runbook](runbooks/api-key-compromise.md)
for detection, containment, rotation, verification, and follow-up.

## Reporting

See [SECURITY.md](../SECURITY.md).
