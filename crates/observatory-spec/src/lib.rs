//! Parse and normalize the Soroban contract specification.
//!
//! The specification is embedded in a `contractspecv0` custom section as a
//! stream of XDR-encoded `SCSpecEntry` values. This crate decodes that stream
//! with a bounded reader and converts it into the parser-independent
//! [`model::ContractSpec`].

pub mod model;
pub mod validate;

use std::io::Cursor;

use observatory_core::limits::{MAX_SPEC_ENTRIES, MAX_SPEC_SECTION_BYTES};
use observatory_core::{ObservatoryError, Result};
use serde::{Deserialize, Serialize};
use stellar_xdr::{
    Limited, Limits, ReadXdr, ScSpecEntry, ScSpecEventDataFormat, ScSpecEventParamLocationV0,
    ScSpecTypeDef,
};

pub use model::{
    ContractSpec, SpecEnum, SpecEnumCase, SpecErrorEnum, SpecEvent, SpecEventParam, SpecField,
    SpecFunction, SpecParam, SpecStruct, SpecType, SpecUnion, SpecUnionCase,
    SPEC_JSON_SCHEMA_VERSION,
};
pub use validate::{first_unknown_type_reference, validate_udt_references, SpecValidationError};

pub use observatory_core::limits::MAX_SYMBOL_BYTES;

/// Severity of a specification validation issue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SpecSeverity {
    /// Informational.
    Info,
    /// Non-fatal inconsistency.
    Warning,
    /// The specification is internally inconsistent.
    Error,
}

/// A single validation issue.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecIssue {
    /// Severity.
    pub severity: SpecSeverity,
    /// Human-readable description.
    pub message: String,
}

/// Aggregate counts and validation issues for a specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecReport {
    /// Number of functions.
    pub functions: usize,
    /// Number of structs.
    pub structs: usize,
    /// Number of unions.
    pub unions: usize,
    /// Number of enums.
    pub enums: usize,
    /// Number of error enums.
    pub error_enums: usize,
    /// Number of events.
    pub events: usize,
    /// Validation issues.
    pub issues: Vec<SpecIssue>,
}

/// Decode a stream of `SCSpecEntry` values from `bytes`.
///
/// The 4-byte `ScSpecEntryKind` discriminant is checked before each entry is
/// decoded. An unknown kind stops decoding with
/// [`ObservatoryError::Unsupported`], naming the raw discriminant and the
/// number of entries decoded before it, so a newer spec stream does not fail as
/// a malformed one.
pub fn parse_entries(bytes: &[u8]) -> Result<Vec<ScSpecEntry>> {
    if bytes.len() > MAX_SPEC_SECTION_BYTES {
        return Err(ObservatoryError::spec(format!(
            "specification section is {} bytes, exceeding the {} byte limit",
            bytes.len(),
            MAX_SPEC_SECTION_BYTES
        )));
    }
    let mut limited = Limited::new(Cursor::new(bytes), Limits::none());
    let mut entries = Vec::new();
    while (limited.inner.position() as usize) < bytes.len() {
        if entries.len() >= MAX_SPEC_ENTRIES {
            return Err(ObservatoryError::spec(format!(
                "specification has more than {MAX_SPEC_ENTRIES} entries"
            )));
        }
        let offset = limited.inner.position() as usize;
        let raw_kind = bytes.get(offset..offset + 4).ok_or_else(|| {
            ObservatoryError::spec(format!(
                "truncated spec entry at byte offset {offset}: expected a 4-byte kind"
            ))
        })?;
        let kind = i32::from_be_bytes([raw_kind[0], raw_kind[1], raw_kind[2], raw_kind[3]]);
        if !(0..=5).contains(&kind) {
            let decoded = entries.len();
            let noun = if decoded == 1 { "entry" } else { "entries" };
            return Err(ObservatoryError::unsupported(format!(
                "unsupported spec entry kind {kind} at byte offset {offset}; \
                 {decoded} {noun} decoded before it (expected a kind in 0..=5)"
            )));
        }
        let entry = ScSpecEntry::read_xdr(&mut limited).map_err(|error| {
            ObservatoryError::spec(format!(
                "invalid spec entry at byte offset {offset}: {error}"
            ))
        })?;
        entries.push(entry);
    }
    Ok(entries)
}

/// Normalize decoded entries into the parser-independent model.
#[must_use]
pub fn normalize(entries: Vec<ScSpecEntry>) -> ContractSpec {
    let mut spec = ContractSpec::default();
    for entry in entries {
        match entry {
            ScSpecEntry::FunctionV0(function) => spec.functions.push(SpecFunction {
                name: function.name.0.to_string(),
                doc: function.doc.to_string(),
                inputs: function
                    .inputs
                    .into_iter()
                    .map(|input| SpecParam {
                        name: input.name.to_string(),
                        doc: input.doc.to_string(),
                        ty: convert_type(input.type_),
                    })
                    .collect(),
                outputs: function.outputs.into_iter().map(convert_type).collect(),
            }),
            ScSpecEntry::UdtStructV0(item) => spec.structs.push(SpecStruct {
                name: item.name.to_string(),
                doc: item.doc.to_string(),
                fields: item
                    .fields
                    .into_iter()
                    .map(|field| SpecField {
                        name: field.name.to_string(),
                        doc: field.doc.to_string(),
                        ty: convert_type(field.type_),
                    })
                    .collect(),
            }),
            ScSpecEntry::UdtUnionV0(item) => spec.unions.push(SpecUnion {
                name: item.name.to_string(),
                doc: item.doc.to_string(),
                cases: item
                    .cases
                    .into_iter()
                    .map(|case| match case {
                        stellar_xdr::ScSpecUdtUnionCaseV0::VoidV0(void) => SpecUnionCase {
                            name: void.name.to_string(),
                            doc: void.doc.to_string(),
                            types: Vec::new(),
                        },
                        stellar_xdr::ScSpecUdtUnionCaseV0::TupleV0(tuple) => SpecUnionCase {
                            name: tuple.name.to_string(),
                            doc: tuple.doc.to_string(),
                            types: tuple.type_.into_iter().map(convert_type).collect(),
                        },
                    })
                    .collect(),
            }),
            ScSpecEntry::UdtEnumV0(item) => spec.enums.push(SpecEnum {
                name: item.name.to_string(),
                doc: item.doc.to_string(),
                cases: item
                    .cases
                    .into_iter()
                    .map(|case| SpecEnumCase {
                        name: case.name.to_string(),
                        doc: case.doc.to_string(),
                        value: case.value,
                    })
                    .collect(),
            }),
            ScSpecEntry::UdtErrorEnumV0(item) => spec.error_enums.push(SpecErrorEnum {
                name: item.name.to_string(),
                doc: item.doc.to_string(),
                cases: item
                    .cases
                    .into_iter()
                    .map(|case| SpecEnumCase {
                        name: case.name.to_string(),
                        doc: case.doc.to_string(),
                        value: case.value,
                    })
                    .collect(),
            }),
            ScSpecEntry::EventV0(item) => spec.events.push(SpecEvent {
                name: item.name.0.to_string(),
                doc: item.doc.to_string(),
                prefix_topics: item
                    .prefix_topics
                    .into_iter()
                    .map(|topic| topic.0.to_string())
                    .collect(),
                params: item
                    .params
                    .into_iter()
                    .map(|param| SpecEventParam {
                        name: param.name.to_string(),
                        ty: convert_type(param.type_),
                        location: event_location(&param.location).to_string(),
                    })
                    .collect(),
                data_format: event_data_format(&item.data_format).to_string(),
            }),
        }
    }
    spec
}

/// Parse a raw specification section into the normalized model.
pub fn parse(bytes: &[u8]) -> Result<ContractSpec> {
    Ok(normalize(parse_entries(bytes)?))
}

/// Extract and parse the `contractspecv0` section from a WASM module.
pub fn parse_wasm(wasm: &[u8]) -> Result<ContractSpec> {
    let section =
        observatory_wasm::extract_custom_section(wasm, observatory_wasm::CONTRACT_SPEC_SECTION)?
            .ok_or_else(|| {
                ObservatoryError::spec(
                    "WASM module has no `contractspecv0` section; it may not be a Soroban contract",
                )
            })?;
    parse(&section)
}

/// Entity kinds exposed by specification filters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SpecEntityKind {
    /// Contract functions.
    Function,
    /// User-defined structs.
    Struct,
    /// User-defined enums.
    Enum,
    /// User-defined unions.
    Union,
    /// User-defined error enums.
    ErrorEnum,
    /// Contract events.
    Event,
}

impl SpecEntityKind {
    /// Every kind, in stable order.
    pub const ALL: [SpecEntityKind; 6] = [
        SpecEntityKind::Function,
        SpecEntityKind::Struct,
        SpecEntityKind::Enum,
        SpecEntityKind::Union,
        SpecEntityKind::ErrorEnum,
        SpecEntityKind::Event,
    ];

    /// The stable command-line name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            SpecEntityKind::Function => "function",
            SpecEntityKind::Struct => "struct",
            SpecEntityKind::Enum => "enum",
            SpecEntityKind::Union => "union",
            SpecEntityKind::ErrorEnum => "error-enum",
            SpecEntityKind::Event => "event",
        }
    }

    /// Whether this kind is a user-defined type (struct, union, enum, or error
    /// enum).
    #[must_use]
    pub fn is_type(self) -> bool {
        matches!(
            self,
            SpecEntityKind::Struct
                | SpecEntityKind::Union
                | SpecEntityKind::Enum
                | SpecEntityKind::ErrorEnum
        )
    }
}

impl std::str::FromStr for SpecEntityKind {
    type Err = String;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        match value {
            "function" => Ok(SpecEntityKind::Function),
            "struct" => Ok(SpecEntityKind::Struct),
            "enum" => Ok(SpecEntityKind::Enum),
            "union" => Ok(SpecEntityKind::Union),
            "error-enum" => Ok(SpecEntityKind::ErrorEnum),
            "event" => Ok(SpecEntityKind::Event),
            other => Err(format!(
                "unknown kind `{other}`; expected function, struct, enum, union, error-enum, or event"
            )),
        }
    }
}

impl std::fmt::Display for SpecEntityKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl ContractSpec {
    /// Return a copy restricted by a case-insensitive name substring and/or an
    /// entity kind.
    #[must_use]
    pub fn filtered(&self, search: Option<&str>, kind: Option<SpecEntityKind>) -> Self {
        let query = search.map(str::to_lowercase);
        let matches_name = |name: &str| {
            query
                .as_deref()
                .is_none_or(|query| name.to_lowercase().contains(query))
        };
        let include = |entity_kind: SpecEntityKind| kind.is_none_or(|kind| kind == entity_kind);
        ContractSpec {
            functions: if include(SpecEntityKind::Function) {
                self.functions
                    .iter()
                    .filter(|item| matches_name(&item.name))
                    .cloned()
                    .collect()
            } else {
                Vec::new()
            },
            structs: if include(SpecEntityKind::Struct) {
                self.structs
                    .iter()
                    .filter(|item| matches_name(&item.name))
                    .cloned()
                    .collect()
            } else {
                Vec::new()
            },
            unions: if include(SpecEntityKind::Union) {
                self.unions
                    .iter()
                    .filter(|item| matches_name(&item.name))
                    .cloned()
                    .collect()
            } else {
                Vec::new()
            },
            enums: if include(SpecEntityKind::Enum) {
                self.enums
                    .iter()
                    .filter(|item| matches_name(&item.name))
                    .cloned()
                    .collect()
            } else {
                Vec::new()
            },
            error_enums: if include(SpecEntityKind::ErrorEnum) {
                self.error_enums
                    .iter()
                    .filter(|item| matches_name(&item.name))
                    .cloned()
                    .collect()
            } else {
                Vec::new()
            },
            events: if include(SpecEntityKind::Event) {
                self.events
                    .iter()
                    .filter(|item| matches_name(&item.name))
                    .cloned()
                    .collect()
            } else {
                Vec::new()
            },
        }
    }
}

/// Validate a normalized specification and return any issues.
#[must_use]
pub fn validate(spec: &ContractSpec) -> Vec<SpecIssue> {
    let mut issues = Vec::new();

    let mut function_names: Vec<&str> = spec.functions.iter().map(|f| f.name.as_str()).collect();
    function_names.sort_unstable();
    for pair in function_names.windows(2) {
        if pair[0] == pair[1] {
            issues.push(SpecIssue {
                severity: SpecSeverity::Error,
                message: format!("duplicate function name `{}`", pair[0]),
            });
        }
    }

    let mut udt_names = spec.udt_names();
    let original_len = udt_names.len();
    udt_names.dedup();
    if udt_names.len() != original_len {
        issues.push(SpecIssue {
            severity: SpecSeverity::Error,
            message: "duplicate user-defined type name".to_string(),
        });
    }

    if let Some(error) = first_unknown_type_reference(spec) {
        issues.push(SpecIssue {
            severity: SpecSeverity::Error,
            message: error.to_string(),
        });
    }

    let mut event_names: Vec<&str> = spec.events.iter().map(|e| e.name.as_str()).collect();
    event_names.sort_unstable();
    for pair in event_names.windows(2) {
        if pair[0] == pair[1] {
            issues.push(SpecIssue {
                severity: SpecSeverity::Warning,
                message: format!("duplicate event name `{}`", pair[0]),
            });
        }
    }

    for function in &spec.functions {
        if function.outputs.len() > 1 {
            issues.push(SpecIssue {
                severity: SpecSeverity::Error,
                message: format!(
                    "function `{}` declares {} return types; the specification allows at most one",
                    function.name,
                    function.outputs.len()
                ),
            });
        }
    }

    for function in &spec.functions {
        check_name_length(&mut issues, "function", &function.name);
        for input in &function.inputs {
            check_name_length(&mut issues, "parameter", &input.name);
        }
    }
    for item in &spec.structs {
        check_name_length(&mut issues, "struct", &item.name);
        for field in &item.fields {
            check_name_length(&mut issues, "field", &field.name);
        }
    }
    for item in &spec.unions {
        check_name_length(&mut issues, "union", &item.name);
        for case in &item.cases {
            check_name_length(&mut issues, "union case", &case.name);
        }
    }
    for item in &spec.enums {
        check_name_length(&mut issues, "enum", &item.name);
        for case in &item.cases {
            check_name_length(&mut issues, "enum case", &case.name);
        }
        check_enum_discriminants(&mut issues, "enum", &item.name, &item.cases);
    }
    for item in &spec.error_enums {
        check_name_length(&mut issues, "error enum", &item.name);
        for case in &item.cases {
            check_name_length(&mut issues, "error case", &case.name);
        }
        check_enum_discriminants(&mut issues, "error enum", &item.name, &item.cases);
    }
    for event in &spec.events {
        check_name_length(&mut issues, "event", &event.name);
        for topic in &event.prefix_topics {
            check_name_length(&mut issues, "event topic", topic);
        }
        for param in &event.params {
            check_name_length(&mut issues, "event parameter", &param.name);
        }
    }

    issues
}

/// Report a name that exceeds the XDR `SCSymbol` length limit.
fn check_name_length(issues: &mut Vec<SpecIssue>, kind: &str, name: &str) {
    if observatory_core::limits::validate_symbol_bytes(kind, name).is_err() {
        issues.push(SpecIssue {
            severity: SpecSeverity::Error,
            message: format!(
                "{kind} name `{name}` is {} bytes; the maximum is {MAX_SYMBOL_BYTES}",
                name.len()
            ),
        });
    }
}

/// Report duplicated discriminant values within one enum.
fn check_enum_discriminants(
    issues: &mut Vec<SpecIssue>,
    kind: &str,
    name: &str,
    cases: &[SpecEnumCase],
) {
    let mut seen = std::collections::BTreeMap::new();
    let mut reported = std::collections::BTreeSet::new();
    for case in cases {
        if let Some(first) = seen.insert(case.value, case.name.as_str()) {
            if reported.insert(case.value) {
                issues.push(SpecIssue {
                    severity: SpecSeverity::Error,
                    message: format!(
                        "{kind} `{name}` has duplicate discriminant value {} (cases `{first}` and `{}`)",
                        case.value, case.name
                    ),
                });
            }
        }
    }
}

/// Summarize a specification into counts plus validation issues.
#[must_use]
pub fn summarize(spec: &ContractSpec) -> SpecReport {
    SpecReport {
        functions: spec.functions.len(),
        structs: spec.structs.len(),
        unions: spec.unions.len(),
        enums: spec.enums.len(),
        error_enums: spec.error_enums.len(),
        events: spec.events.len(),
        issues: validate(spec),
    }
}

fn convert_type(ty: ScSpecTypeDef) -> SpecType {
    match ty {
        ScSpecTypeDef::Val => SpecType::Val,
        ScSpecTypeDef::Bool => SpecType::Bool,
        ScSpecTypeDef::Void => SpecType::Void,
        ScSpecTypeDef::Error => SpecType::Error,
        ScSpecTypeDef::U32 => SpecType::U32,
        ScSpecTypeDef::I32 => SpecType::I32,
        ScSpecTypeDef::U64 => SpecType::U64,
        ScSpecTypeDef::I64 => SpecType::I64,
        ScSpecTypeDef::Timepoint => SpecType::Timepoint,
        ScSpecTypeDef::Duration => SpecType::Duration,
        ScSpecTypeDef::U128 => SpecType::U128,
        ScSpecTypeDef::I128 => SpecType::I128,
        ScSpecTypeDef::U256 => SpecType::U256,
        ScSpecTypeDef::I256 => SpecType::I256,
        ScSpecTypeDef::Bytes => SpecType::Bytes,
        ScSpecTypeDef::String => SpecType::String,
        ScSpecTypeDef::Symbol => SpecType::Symbol,
        ScSpecTypeDef::Address => SpecType::Address,
        ScSpecTypeDef::MuxedAddress => SpecType::MuxedAddress,
        ScSpecTypeDef::Option(option) => {
            SpecType::Option(Box::new(convert_type(*option.value_type)))
        }
        ScSpecTypeDef::Result(result) => SpecType::Result {
            ok: Box::new(convert_type(*result.ok_type)),
            error: Box::new(convert_type(*result.error_type)),
        },
        ScSpecTypeDef::Vec(vector) => SpecType::Vec(Box::new(convert_type(*vector.element_type))),
        ScSpecTypeDef::Map(map) => SpecType::Map {
            key: Box::new(convert_type(*map.key_type)),
            value: Box::new(convert_type(*map.value_type)),
        },
        ScSpecTypeDef::Tuple(tuple) => {
            SpecType::Tuple(tuple.value_types.into_iter().map(convert_type).collect())
        }
        ScSpecTypeDef::BytesN(bytes) => SpecType::BytesN { bytes: bytes.n },
        ScSpecTypeDef::Udt(udt) => SpecType::Udt {
            name: udt.name.to_string(),
        },
    }
}

fn event_location(location: &ScSpecEventParamLocationV0) -> &'static str {
    match location {
        ScSpecEventParamLocationV0::Data => "data",
        ScSpecEventParamLocationV0::TopicList => "topic_list",
    }
}

fn event_data_format(format: &ScSpecEventDataFormat) -> &'static str {
    match format {
        ScSpecEventDataFormat::SingleValue => "single_value",
        ScSpecEventDataFormat::Vec => "vec",
        ScSpecEventDataFormat::Map => "map",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use observatory_testutil::spec::{
        spec_enum, spec_error_enum, spec_event, spec_function, spec_struct, spec_union, ty_udt,
    };
    use observatory_testutil::{encode_spec_entries, module_with_spec};
    use stellar_xdr::{ScSpecEventParamLocationV0, ScSpecTypeDef, ScSpecTypeOption};

    fn sample_entries() -> Vec<ScSpecEntry> {
        vec![
            spec_function(
                "transfer",
                &[("to", ty_udt("Recipient")), ("amount", ScSpecTypeDef::I128)],
                Some(ScSpecTypeDef::Bool),
            ),
            spec_struct("Recipient", &[("address", ScSpecTypeDef::Address)]),
            spec_enum("Status", &[("Active", 0), ("Paused", 1)]),
            spec_event(
                "transfer",
                &["transfer"],
                &[(
                    "amount",
                    ScSpecTypeDef::I128,
                    ScSpecEventParamLocationV0::Data,
                )],
            ),
        ]
    }

    #[test]
    fn parses_and_normalizes_entries() {
        let bytes = encode_spec_entries(&sample_entries());
        let spec = parse(&bytes).unwrap();
        assert_eq!(spec.functions.len(), 1);
        assert_eq!(spec.structs.len(), 1);
        assert_eq!(spec.enums.len(), 1);
        assert_eq!(spec.events.len(), 1);
        let function = spec.function("transfer").unwrap();
        assert_eq!(function.inputs.len(), 2);
        assert_eq!(
            function.inputs[0].ty,
            SpecType::Udt {
                name: "Recipient".into()
            }
        );
        assert_eq!(function.outputs, vec![SpecType::Bool]);
        assert_eq!(spec.events[0].prefix_topics, vec!["transfer".to_string()]);
    }

    #[test]
    fn parses_from_wasm() {
        let wasm = module_with_spec(&sample_entries());
        let spec = parse_wasm(&wasm).unwrap();
        assert_eq!(spec.functions.len(), 1);
    }

    #[test]
    fn missing_spec_section_errors() {
        let error = parse_wasm(&observatory_testutil::minimal_module()).unwrap_err();
        assert!(matches!(error, ObservatoryError::Spec(_)));
    }

    #[test]
    fn malformed_spec_errors() {
        // A known kind followed by a truncated body is malformed, not unsupported.
        let error = parse(&[0, 0, 0, 0]).unwrap_err();
        assert!(matches!(error, ObservatoryError::Spec(_)));
    }

    #[test]
    fn unknown_entry_kind_is_unsupported_and_reports_decoded_prefix() {
        let mut bytes = encode_spec_entries(&[spec_function("transfer", &[], None)]);
        bytes.extend_from_slice(&6i32.to_be_bytes());
        let error = parse_entries(&bytes).unwrap_err();
        let ObservatoryError::Unsupported(message) = error else {
            panic!("expected unsupported error, got {error:?}");
        };
        assert!(message.contains("kind 6"), "{message}");
        assert!(message.contains("1 entry decoded before it"), "{message}");
    }

    #[test]
    fn truncated_entry_discriminant_is_a_spec_error() {
        let error = parse_entries(&[0, 0, 0]).unwrap_err();
        assert!(matches!(error, ObservatoryError::Spec(_)));
    }

    #[test]
    fn trailing_single_byte_is_rejected() {
        let mut bytes = encode_spec_entries(&sample_entries());
        let offset = bytes.len();
        bytes.push(0);
        let error = parse_entries(&bytes).unwrap_err();
        let ObservatoryError::Spec(message) = error else {
            panic!("expected spec error, got {error:?}");
        };
        assert!(
            message.contains(&format!("truncated spec entry at byte offset {offset}")),
            "{message}"
        );
    }

    #[test]
    fn trailing_incomplete_discriminant_is_rejected() {
        let mut bytes = encode_spec_entries(&sample_entries());
        let offset = bytes.len();
        bytes.extend_from_slice(&[0, 0, 0]);
        let error = parse_entries(&bytes).unwrap_err();
        let ObservatoryError::Spec(message) = error else {
            panic!("expected spec error, got {error:?}");
        };
        assert!(
            message.contains(&format!("truncated spec entry at byte offset {offset}")),
            "{message}"
        );
    }

    #[test]
    fn trailing_partial_entry_is_rejected() {
        let trailing =
            encode_spec_entries(&[spec_struct("Trailing", &[("value", ScSpecTypeDef::U32)])]);
        let mut bytes = encode_spec_entries(&[spec_function("transfer", &[], None)]);
        let offset = bytes.len();
        bytes.extend_from_slice(&trailing[..trailing.len() - 1]);
        let error = parse_entries(&bytes).unwrap_err();
        let ObservatoryError::Spec(message) = error else {
            panic!("expected spec error, got {error:?}");
        };
        assert!(
            message.contains(&format!("invalid spec entry at byte offset {offset}")),
            "{message}"
        );
    }

    #[test]
    fn zero_padding_after_a_valid_entry_is_rejected() {
        let mut bytes = encode_spec_entries(&[spec_function("transfer", &[], None)]);
        let offset = bytes.len();
        bytes.extend_from_slice(&[0, 0, 0, 0]);
        let error = parse_entries(&bytes).unwrap_err();
        let ObservatoryError::Spec(message) = error else {
            panic!("expected spec error, got {error:?}");
        };
        assert!(
            message.contains(&format!("invalid spec entry at byte offset {offset}")),
            "{message}"
        );
    }

    #[test]
    fn valid_multi_entry_stream_is_unaffected() {
        let expected = sample_entries();
        let entries = parse_entries(&encode_spec_entries(&expected)).unwrap();
        assert_eq!(entries.len(), expected.len());
        assert!(parse_entries(&[]).unwrap().is_empty());
    }

    #[test]
    fn validation_flags_duplicates_and_missing_refs() {
        let spec = normalize(vec![
            spec_function("a", &[], None),
            spec_function("a", &[], None),
            spec_function("b", &[("x", ty_udt("Missing"))], None),
        ]);
        let issues = validate(&spec);
        assert!(issues
            .iter()
            .any(|issue| issue.message.contains("duplicate function name `a`")));
        assert!(issues
            .iter()
            .any(|issue| issue.message.contains("unknown type `Missing`")));
    }

    #[test]
    fn validation_reports_missing_udt_with_referencing_path() {
        let spec = normalize(vec![spec_function("b", &[("x", ty_udt("Missing"))], None)]);
        let issues = validate(&spec);
        let issue = issues
            .iter()
            .find(|issue| issue.message.contains("unknown type `Missing`"))
            .expect("missing unknown type issue");
        assert_eq!(issue.severity, SpecSeverity::Error);
        assert!(
            issue.message.contains("function `b` parameter `x`"),
            "{}",
            issue.message
        );
    }

    #[test]
    fn validation_flags_overlong_symbol_names() {
        let spec = ContractSpec {
            functions: vec![SpecFunction {
                name: "a".repeat(MAX_SYMBOL_BYTES + 1),
                doc: String::new(),
                inputs: Vec::new(),
                outputs: Vec::new(),
            }],
            ..ContractSpec::default()
        };
        let issues = validate(&spec);
        assert!(issues.iter().any(|issue| {
            issue.severity == SpecSeverity::Error
                && issue.message.contains("maximum is 32")
                && issue.message.contains("function name")
        }));
    }

    #[test]
    fn validation_flags_duplicate_enum_discriminants() {
        let spec = normalize(vec![
            spec_enum("Status", &[("Active", 0), ("Enabled", 0)]),
            spec_error_enum("Failure", &[("First", 7), ("Second", 7)]),
        ]);
        let issues = validate(&spec);
        assert!(
            issues.iter().any(|issue| {
                issue.severity == SpecSeverity::Error
                    && issue.message.contains("Status")
                    && issue.message.contains('0')
            }),
            "missing enum discriminant issue: {issues:?}"
        );
        assert!(
            issues.iter().any(|issue| {
                issue.severity == SpecSeverity::Error
                    && issue.message.contains("Failure")
                    && issue.message.contains('7')
            }),
            "missing error enum discriminant issue: {issues:?}"
        );

        let clean = normalize(vec![
            spec_enum("Status", &[("Active", 0), ("Paused", 1)]),
            spec_error_enum("Failure", &[("First", 1), ("Second", 2)]),
        ]);
        assert!(validate(&clean)
            .iter()
            .all(|issue| issue.severity != SpecSeverity::Error));
    }

    #[test]
    fn valid_spec_has_no_errors() {
        let spec = normalize(sample_entries());
        let issues = validate(&spec);
        assert!(
            issues
                .iter()
                .all(|issue| issue.severity != SpecSeverity::Error),
            "unexpected issues: {issues:?}"
        );
    }

    #[test]
    fn converts_complex_types() {
        let option = ScSpecTypeDef::Option(Box::new(ScSpecTypeOption {
            value_type: Box::new(ScSpecTypeDef::U32),
        }));
        let spec = normalize(vec![spec_function("f", &[("o", option)], None)]);
        assert_eq!(spec.functions[0].inputs[0].ty.to_string(), "option<u32>");
    }

    #[test]
    fn union_void_and_tuple_cases() {
        let spec = normalize(vec![spec_union(
            "Choice",
            &[("None", None), ("Some", Some(vec![ScSpecTypeDef::U32]))],
        )]);
        assert_eq!(spec.unions[0].cases[0].types.len(), 0);
        assert_eq!(spec.unions[0].cases[1].types, vec![SpecType::U32]);
    }

    #[test]
    fn summarize_counts_entities() {
        let report = summarize(&normalize(sample_entries()));
        assert_eq!(report.functions, 1);
        assert_eq!(report.events, 1);
        assert!(report
            .issues
            .iter()
            .all(|i| i.severity != SpecSeverity::Error));
    }
}
