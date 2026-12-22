# Report schemas

These [JSON Schema](https://json-schema.org/draft/2020-12/) documents describe
the machine-readable reports emitted by the CLI and REST API. There is one
document per report kind, named `<kind>.schema.json`. Versioning, additive
changes, deprecation, and supported versions are defined in
[schema-versioning.md](../schema-versioning.md).

Every report is wrapped in the envelope described by
[`Report`](../../crates/observatory-output/src/lib.rs): `schema_version`,
`kind`, `tool`, `version`, and `data`. The `schema_version` const in each
document is the envelope version from `observatory_core::SCHEMA_VERSION`; the
`kind` const names the report. A schema changes when the envelope version
changes, and `crates/observatory-output` tests assert both stay in sync.

`error.schema.json` describes error reports, which use `code` and `message`
instead of `data`. Current CLI and API error reports also carry `tool` and
`version` producer metadata; those properties are optional in the schema so
older stored error reports remain valid.

## Canonical interface

`interface.schema.json` describes the canonical `ContractInterface` document
produced by `observatory_interface::ContractInterface::canonical_json()`. Its
`schema_version` const is `observatory_interface::INTERFACE_SCHEMA_VERSION`; the
tests in `crates/observatory-interface` assert the two stay in sync and reject a
mismatched version.

The versioned spec JSON input accepted by
`observatory_interface::ContractInterface::from_spec_json` uses the same
`functions`, `structs`, `unions`, `enums`, `error_enums`, and `events` shape
with a required `"schema_version": "1.0"`; see
[interface-diff.md](../interface-diff.md#canonical-interface-from-spec-json).
It is validated with strict unknown-field rejection and JSON-path errors.

## CLI access

Every report schema is bundled into `stellar-contract-platform` at compile
time. Run `stellar-contract-platform schema <kind>` to print it to stdout
byte-for-byte, or `stellar-contract-platform schema --list` to list the
available kinds. `interface.schema.json` is not a report envelope and is not
part of the `schema` command.

## Validation

The tests in `crates/observatory-output/src/lib.rs` validate a representative
instance of each kind and assert that invalid instances are rejected. The CLI
tests compare each bundled schema with its checked-in file.
