//! Canonical contract interface model and deterministic fingerprinting.
//!
//! The interface is derived from the parsed [`observatory_spec::ContractSpec`]
//! and canonicalized so that two semantically identical interfaces produce the
//! same fingerprint regardless of declaration order.
//!
//! # Ordering semantics
//!
//! * Functions, structs, unions, enums, error enums, and events are **sorted by
//!   name**; their declaration order is not semantic.
//! * Function parameters, struct fields, union cases, and enum cases **retain
//!   their declared order**, which is semantic for XDR encoding and call ABI.
//!
//! A fingerprint covers the *interface only*. Two contracts with the same
//! interface can have different implementations, so interface equality does not
//! imply implementation equality.
//!
//! Documentation strings are part of the canonical interface by default, so a
//! doc-only edit changes the fingerprint. Pass
//! [`CanonicalizeOptions::ignoring_docs`] to [`ContractInterface::fingerprint_with`]
//! or [`ContractInterface::canonicalize_with`] to clear doc strings first. That
//! makes the fingerprint insensitive to documentation edits at the cost of not
//! covering the public documentation itself.

use observatory_core::hash::{sha256_hex, HashAlgorithm};
use observatory_core::limits::{validate_symbol_bytes, MAX_SPEC_ENTRIES, MAX_SPEC_SECTION_BYTES};
use observatory_core::{ObservatoryError, Result};
use observatory_spec::{
    ContractSpec, SpecEnum, SpecErrorEnum, SpecEvent, SpecFunction, SpecStruct, SpecType, SpecUnion,
};
pub use observatory_wasm::{FingerprintAlgorithm, FINGERPRINT_VERSION};
use serde::{Deserialize, Serialize};

/// Version of the canonical interface representation.
pub const INTERFACE_SCHEMA_VERSION: &str = "1.0";

/// Schema version of the versioned JSON specification input accepted by
/// [`ContractInterface::from_spec_json`].
pub const SPEC_JSON_SCHEMA_VERSION: &str = observatory_spec::SPEC_JSON_SCHEMA_VERSION;

/// Options controlling how an interface is canonicalized and fingerprinted.
///
/// The default keeps documentation strings included, preserving the existing
/// canonical JSON and fingerprint digests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CanonicalizeOptions {
    /// Clear documentation strings from every entity before serialization.
    ///
    /// Enabling this makes documentation-only edits invisible to the canonical
    /// JSON and fingerprint. The trade-off is that public documentation is no
    /// longer covered by the digest, so doc changes alone cannot be detected
    /// through it.
    pub ignore_docs: bool,
}

impl CanonicalizeOptions {
    /// Default options: documentation strings are kept.
    #[must_use]
    pub const fn standard() -> Self {
        Self { ignore_docs: false }
    }

    /// Clear documentation strings before serialization.
    #[must_use]
    pub const fn ignoring_docs() -> Self {
        Self { ignore_docs: true }
    }
}

/// Canonical interface digest, algorithm, and covered JSON size.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceFingerprint {
    /// Canonical JSON byte size.
    pub size_bytes: usize,
    /// SHA-256 of the canonical JSON, lowercase hex.
    pub sha256: String,
    /// Hash algorithm used to produce `digest`.
    pub algorithm: HashAlgorithm,
    /// Lowercase hex digest of the canonical interface JSON.
    pub digest: String,
}

/// A canonical, order-independent view of a contract's public interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContractInterface {
    /// Schema version of this representation.
    pub schema_version: String,
    /// Functions, sorted by name.
    pub functions: Vec<SpecFunction>,
    /// Structs, sorted by name.
    pub structs: Vec<SpecStruct>,
    /// Unions, sorted by name.
    pub unions: Vec<SpecUnion>,
    /// Enums, sorted by name.
    pub enums: Vec<SpecEnum>,
    /// Error enums, sorted by name.
    pub error_enums: Vec<SpecErrorEnum>,
    /// Events, sorted by name.
    pub events: Vec<SpecEvent>,
}

impl ContractInterface {
    /// Build a canonical interface from a normalized specification.
    ///
    /// Symbol and entity names are validated against the 32-byte Soroban limit
    /// during canonicalization.
    pub fn from_spec(spec: ContractSpec) -> Result<Self> {
        let mut interface = ContractInterface {
            schema_version: INTERFACE_SCHEMA_VERSION.to_string(),
            functions: spec.functions,
            structs: spec.structs,
            unions: spec.unions,
            enums: spec.enums,
            error_enums: spec.error_enums,
            events: spec.events,
        };
        interface.canonicalize()?;
        Ok(interface)
    }

    /// Build a canonical interface from a versioned JSON specification.
    ///
    /// The document has a required `schema_version` equal to
    /// [`SPEC_JSON_SCHEMA_VERSION`] plus the six arrays of
    /// [`observatory_spec::ContractSpec`] (`functions`, `structs`, `unions`,
    /// `enums`, `error_enums`, `events`). Unknown and missing fields are
    /// rejected with their JSON path. The input is bounded by
    /// [`MAX_SPEC_SECTION_BYTES`] and [`MAX_SPEC_ENTRIES`], and the result
    /// goes through the same canonicalization and validation path as WASM
    /// extraction.
    pub fn from_spec_json(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_SPEC_SECTION_BYTES {
            return Err(ObservatoryError::spec(format!(
                "specification JSON is {} bytes, exceeding the {} byte limit",
                bytes.len(),
                MAX_SPEC_SECTION_BYTES
            )));
        }
        let text = std::str::from_utf8(bytes)
            .map_err(|error| ObservatoryError::spec(format!("invalid spec JSON: {error}")))?;
        let mut value: serde_json::Value = serde_json::from_str(text)
            .map_err(|error| ObservatoryError::spec(format!("invalid spec JSON: {error}")))?;
        validate_spec_json(&value)?;
        if let Some(object) = value.as_object_mut() {
            object.remove("schema_version");
        }
        let spec: ContractSpec = serde_json::from_value(value).map_err(|error| {
            ObservatoryError::spec(format!("invalid spec JSON at `$`: {error}"))
        })?;
        ContractInterface::from_spec(spec)
    }

    /// Parse a contract specification directly from WASM bytes.
    pub fn from_wasm(wasm: &[u8]) -> Result<Self> {
        ContractInterface::from_spec(observatory_spec::parse_wasm(wasm)?)
    }

    /// Parse a contract interface from a raw specification section.
    pub fn from_spec_bytes(bytes: &[u8]) -> Result<Self> {
        ContractInterface::from_spec(observatory_spec::parse(bytes)?)
    }

    /// Parse and validate a canonical interface JSON document.
    ///
    /// The document must be a JSON object matching the interface model with a
    /// supported `schema_version`. On success the interface is canonicalized so
    /// that functionally identical interfaces compare deterministically.
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let interface: ContractInterface = serde_json::from_slice(bytes).map_err(|error| {
            ObservatoryError::decode(format!("invalid interface JSON: {error}"))
        })?;
        if interface.schema_version != INTERFACE_SCHEMA_VERSION {
            return Err(ObservatoryError::decode(format!(
                "unsupported interface schema version `{}`; expected `{INTERFACE_SCHEMA_VERSION}`",
                interface.schema_version
            )));
        }
        let mut interface = interface;
        interface.canonicalize()?;
        Ok(interface)
    }

    /// Parse and validate a canonical interface JSON string.
    pub fn from_json_str(text: &str) -> Result<Self> {
        Self::from_json(text.as_bytes())
    }

    /// Sort all name-keyed collections. Field/parameter/case order is preserved.
    ///
    /// Returns a typed validation error when any symbol name exceeds
    /// [`observatory_core::limits::MAX_SYMBOL_BYTES`].
    pub fn canonicalize(&mut self) -> Result<()> {
        self.canonicalize_with(CanonicalizeOptions::standard())
    }

    /// Canonicalize with explicit options, optionally clearing documentation.
    pub fn canonicalize_with(&mut self, options: CanonicalizeOptions) -> Result<()> {
        validate_interface_symbols(self)?;
        self.functions.sort_by(|a, b| a.name.cmp(&b.name));
        self.structs.sort_by(|a, b| a.name.cmp(&b.name));
        self.unions.sort_by(|a, b| a.name.cmp(&b.name));
        self.enums.sort_by(|a, b| a.name.cmp(&b.name));
        self.error_enums.sort_by(|a, b| a.name.cmp(&b.name));
        self.events.sort_by(|a, b| a.name.cmp(&b.name));
        if options.ignore_docs {
            self.clear_docs();
        }
        Ok(())
    }

    fn clear_docs(&mut self) {
        for function in &mut self.functions {
            function.doc.clear();
            for input in &mut function.inputs {
                input.doc.clear();
            }
        }
        for item in &mut self.structs {
            item.doc.clear();
            for field in &mut item.fields {
                field.doc.clear();
            }
        }
        for item in &mut self.unions {
            item.doc.clear();
            for case in &mut item.cases {
                case.doc.clear();
            }
        }
        for item in &mut self.enums {
            item.doc.clear();
            for case in &mut item.cases {
                case.doc.clear();
            }
        }
        for item in &mut self.error_enums {
            item.doc.clear();
            for case in &mut item.cases {
                case.doc.clear();
            }
        }
        for event in &mut self.events {
            event.doc.clear();
        }
    }

    /// Whether the interface declares nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.functions.is_empty()
            && self.structs.is_empty()
            && self.unions.is_empty()
            && self.enums.is_empty()
            && self.error_enums.is_empty()
            && self.events.is_empty()
    }

    /// Whether every entity in `self` structurally exists, identically, in
    /// `other`.
    ///
    /// A function/type/event is considered identical when its **canonical
    /// shape** matches: the same name, the same ordered parameters/fields/cases,
    /// the same type references, and the same event prefix topics, parameter
    /// locations, and data format. Documentation strings are not part of the
    /// shape and are ignored.
    ///
    /// This is a **structural** relation, not a behavioral one. It says nothing
    /// about implementation, gas cost, or runtime semantics: two contracts can
    /// expose the same structural interface and behave differently. It is also
    /// not a compatibility verdict; see `observatory-compat` for that.
    ///
    /// The check is deterministic and does not depend on declaration order.
    #[must_use]
    pub fn is_subset_of(&self, other: &ContractInterface) -> bool {
        self.functions.iter().all(|item| {
            other
                .function(&item.name)
                .is_some_and(|candidate| function_shape(item) == function_shape(candidate))
        }) && self.structs.iter().all(|item| {
            other
                .structs
                .iter()
                .find(|candidate| candidate.name == item.name)
                .is_some_and(|candidate| struct_shape(item) == struct_shape(candidate))
        }) && self.unions.iter().all(|item| {
            other
                .unions
                .iter()
                .find(|candidate| candidate.name == item.name)
                .is_some_and(|candidate| union_shape(item) == union_shape(candidate))
        }) && self.enums.iter().all(|item| {
            other
                .enums
                .iter()
                .find(|candidate| candidate.name == item.name)
                .is_some_and(|candidate| enum_shape(item) == enum_shape(candidate))
        }) && self.error_enums.iter().all(|item| {
            other
                .error_enums
                .iter()
                .find(|candidate| candidate.name == item.name)
                .is_some_and(|candidate| error_enum_shape(item) == error_enum_shape(candidate))
        }) && self.events.iter().all(|item| {
            other
                .events
                .iter()
                .find(|candidate| candidate.name == item.name)
                .is_some_and(|candidate| event_shape(item) == event_shape(candidate))
        })
    }

    /// Find a function by name.
    #[must_use]
    pub fn function(&self, name: &str) -> Option<&SpecFunction> {
        self.functions.iter().find(|function| function.name == name)
    }

    /// Find a user-defined type by name across all type kinds.
    #[must_use]
    pub fn has_type(&self, name: &str) -> bool {
        self.structs.iter().any(|item| item.name == name)
            || self.unions.iter().any(|item| item.name == name)
            || self.enums.iter().any(|item| item.name == name)
            || self.error_enums.iter().any(|item| item.name == name)
    }

    /// All type names, sorted.
    #[must_use]
    pub fn type_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .structs
            .iter()
            .map(|item| item.name.clone())
            .chain(self.unions.iter().map(|item| item.name.clone()))
            .chain(self.enums.iter().map(|item| item.name.clone()))
            .chain(self.error_enums.iter().map(|item| item.name.clone()))
            .collect();
        names.sort();
        names
    }

    /// Total number of interface entities.
    #[must_use]
    pub fn entity_count(&self) -> usize {
        self.functions.len()
            + self.structs.len()
            + self.unions.len()
            + self.enums.len()
            + self.error_enums.len()
            + self.events.len()
    }

    /// The canonical JSON encoding used for fingerprinting.
    ///
    /// `serde_json` orders object keys deterministically, so this encoding is
    /// stable for a given interface.
    pub fn canonical_json(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(self).map_err(|error| {
            ObservatoryError::internal(format!("interface serialization: {error}"))
        })
    }

    /// The canonical JSON encoding with explicit canonicalization options.
    ///
    /// With [`CanonicalizeOptions::ignoring_docs`] the docs are cleared on a
    /// copy, so `self` is unchanged.
    pub fn canonical_json_with(&self, options: CanonicalizeOptions) -> Result<Vec<u8>> {
        if !options.ignore_docs {
            return self.canonical_json();
        }
        let mut normalized = self.clone();
        normalized.clear_docs();
        normalized.canonical_json()
    }

    /// The deterministic SHA-256 fingerprint of the canonical interface.
    ///
    /// [`FINGERPRINT_VERSION`] identifies the hashing input definition and
    /// [`FingerprintAlgorithm`] identifies the digest algorithm.
    pub fn fingerprint(&self) -> Result<String> {
        self.fingerprint_with(CanonicalizeOptions::standard())
    }

    /// The deterministic SHA-256 fingerprint with explicit canonicalization
    /// options.
    pub fn fingerprint_with(&self, options: CanonicalizeOptions) -> Result<String> {
        Ok(self.fingerprint_details_with(options)?.sha256)
    }

    /// The deterministic SHA-256 fingerprint and canonical JSON byte size.
    pub fn fingerprint_details(&self) -> Result<InterfaceFingerprint> {
        self.fingerprint_details_with(CanonicalizeOptions::standard())
    }

    /// The deterministic SHA-256 fingerprint and canonical JSON byte size with
    /// explicit canonicalization options.
    pub fn fingerprint_details_with(
        &self,
        options: CanonicalizeOptions,
    ) -> Result<InterfaceFingerprint> {
        let canonical = self.canonical_json_with(options)?;
        let size_bytes = canonical.len();
        let sha256 = sha256_hex(&canonical);
        Ok(InterfaceFingerprint {
            size_bytes,
            sha256: sha256.clone(),
            algorithm: HashAlgorithm::Sha256,
            digest: sha256,
        })
    }

    /// The deterministic fingerprint of the canonical interface using
    /// `algorithm`, reporting the algorithm alongside the digest.
    ///
    /// Uses the default canonicalization options. [`HashAlgorithm::Sha256`]
    /// produces the same digest as [`ContractInterface::fingerprint`].
    pub fn fingerprint_with_algorithm(
        &self,
        algorithm: HashAlgorithm,
    ) -> Result<InterfaceFingerprint> {
        self.fingerprint_with_algorithm_and_options(algorithm, CanonicalizeOptions::standard())
    }

    /// The deterministic fingerprint with explicit canonicalization options
    /// and hash algorithm, reporting the algorithm alongside the digest.
    pub fn fingerprint_with_algorithm_and_options(
        &self,
        algorithm: HashAlgorithm,
        options: CanonicalizeOptions,
    ) -> Result<InterfaceFingerprint> {
        let canonical = self.canonical_json_with(options)?;
        let size_bytes = canonical.len();
        let digest = algorithm.hash_hex(&canonical);
        Ok(InterfaceFingerprint {
            size_bytes,
            sha256: digest.clone(),
            algorithm,
            digest,
        })
    }

    /// Reconstruct a normalized specification for validation or summarization.
    #[must_use]
    pub fn to_spec(&self) -> ContractSpec {
        ContractSpec {
            functions: self.functions.clone(),
            structs: self.structs.clone(),
            unions: self.unions.clone(),
            enums: self.enums.clone(),
            error_enums: self.error_enums.clone(),
            events: self.events.clone(),
        }
    }
}

fn function_shape(function: &SpecFunction) -> SpecFunction {
    let mut shape = function.clone();
    shape.doc.clear();
    for input in &mut shape.inputs {
        input.doc.clear();
    }
    shape
}

fn struct_shape(item: &SpecStruct) -> SpecStruct {
    let mut shape = item.clone();
    shape.doc.clear();
    for field in &mut shape.fields {
        field.doc.clear();
    }
    shape
}

fn union_shape(item: &SpecUnion) -> SpecUnion {
    let mut shape = item.clone();
    shape.doc.clear();
    for case in &mut shape.cases {
        case.doc.clear();
    }
    shape
}

fn enum_shape(item: &SpecEnum) -> SpecEnum {
    let mut shape = item.clone();
    shape.doc.clear();
    shape
}

fn error_enum_shape(item: &SpecErrorEnum) -> SpecErrorEnum {
    let mut shape = item.clone();
    shape.doc.clear();
    shape
}

fn event_shape(item: &SpecEvent) -> SpecEvent {
    let mut shape = item.clone();
    shape.doc.clear();
    shape
}

/// Whether `ty` references a named user-defined type.
#[must_use]
pub fn type_references_udt(ty: &SpecType) -> bool {
    ty.references_udt()
}

fn validate_interface_symbols(interface: &ContractInterface) -> Result<()> {
    for (index, function) in interface.functions.iter().enumerate() {
        validate_symbol_bytes(&format!("functions[{index}].name"), &function.name)?;
        for (param, input) in function.inputs.iter().enumerate() {
            validate_symbol_bytes(
                &format!("functions[{index}].inputs[{param}].name"),
                &input.name,
            )?;
        }
    }
    for (index, item) in interface.structs.iter().enumerate() {
        validate_symbol_bytes(&format!("structs[{index}].name"), &item.name)?;
        for (field, item_field) in item.fields.iter().enumerate() {
            validate_symbol_bytes(
                &format!("structs[{index}].fields[{field}].name"),
                &item_field.name,
            )?;
        }
    }
    for (index, item) in interface.unions.iter().enumerate() {
        validate_symbol_bytes(&format!("unions[{index}].name"), &item.name)?;
        for (case, item_case) in item.cases.iter().enumerate() {
            validate_symbol_bytes(
                &format!("unions[{index}].cases[{case}].name"),
                &item_case.name,
            )?;
        }
    }
    for (index, item) in interface.enums.iter().enumerate() {
        validate_symbol_bytes(&format!("enums[{index}].name"), &item.name)?;
        for (case, item_case) in item.cases.iter().enumerate() {
            validate_symbol_bytes(
                &format!("enums[{index}].cases[{case}].name"),
                &item_case.name,
            )?;
        }
    }
    for (index, item) in interface.error_enums.iter().enumerate() {
        validate_symbol_bytes(&format!("error_enums[{index}].name"), &item.name)?;
        for (case, item_case) in item.cases.iter().enumerate() {
            validate_symbol_bytes(
                &format!("error_enums[{index}].cases[{case}].name"),
                &item_case.name,
            )?;
        }
    }
    for (index, event) in interface.events.iter().enumerate() {
        validate_symbol_bytes(&format!("events[{index}].name"), &event.name)?;
        for (topic, prefix) in event.prefix_topics.iter().enumerate() {
            validate_symbol_bytes(&format!("events[{index}].prefix_topics[{topic}]"), prefix)?;
        }
        for (param, item_param) in event.params.iter().enumerate() {
            validate_symbol_bytes(
                &format!("events[{index}].params[{param}].name"),
                &item_param.name,
            )?;
        }
    }
    Ok(())
}

fn json_error(path: &str, message: impl std::fmt::Display) -> ObservatoryError {
    ObservatoryError::spec(format!("invalid spec JSON at `{path}`: {message}"))
}

fn child_path(path: &str, field: &str) -> String {
    format!("{path}.{field}")
}

fn index_path(path: &str, index: usize) -> String {
    format!("{path}[{index}]")
}

fn json_object<'a>(
    value: &'a serde_json::Value,
    path: &str,
) -> Result<&'a serde_json::Map<String, serde_json::Value>> {
    value
        .as_object()
        .ok_or_else(|| json_error(path, "expected an object"))
}

fn check_keys(
    object: &serde_json::Map<String, serde_json::Value>,
    path: &str,
    required: &[&str],
    optional: &[&str],
) -> Result<()> {
    for key in object.keys() {
        if !required.contains(&key.as_str()) && !optional.contains(&key.as_str()) {
            return Err(json_error(
                &child_path(path, key),
                format!("unknown field `{key}`"),
            ));
        }
    }
    for name in required {
        if !object.contains_key(*name) {
            return Err(json_error(
                &child_path(path, name),
                format!("missing required field `{name}`"),
            ));
        }
    }
    Ok(())
}

fn json_value<'a>(
    object: &'a serde_json::Map<String, serde_json::Value>,
    path: &str,
    name: &str,
) -> Result<&'a serde_json::Value> {
    object.get(name).ok_or_else(|| {
        json_error(
            &child_path(path, name),
            format!("missing required field `{name}`"),
        )
    })
}

fn json_string<'a>(value: &'a serde_json::Value, path: &str) -> Result<&'a str> {
    value
        .as_str()
        .ok_or_else(|| json_error(path, "expected a string"))
}

fn json_array<'a>(value: &'a serde_json::Value, path: &str) -> Result<&'a [serde_json::Value]> {
    value
        .as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| json_error(path, "expected an array"))
}

fn json_u32(value: &serde_json::Value, path: &str) -> Result<u32> {
    value
        .as_u64()
        .and_then(|number| u32::try_from(number).ok())
        .ok_or_else(|| json_error(path, "expected an unsigned 32-bit integer"))
}

fn validate_json_type(value: &serde_json::Value, path: &str) -> Result<()> {
    if let Some(name) = value.as_str() {
        const PRIMITIVES: &[&str] = &[
            "val",
            "bool",
            "void",
            "error",
            "u32",
            "i32",
            "u64",
            "i64",
            "timepoint",
            "duration",
            "u128",
            "i128",
            "u256",
            "i256",
            "bytes",
            "string",
            "symbol",
            "address",
            "muxed_address",
        ];
        if PRIMITIVES.contains(&name) {
            return Ok(());
        }
        return Err(json_error(path, format!("unknown type variant `{name}`")));
    }
    let object = json_object(value, path)?;
    const VARIANTS: &[&str] = &["option", "vec", "result", "map", "tuple", "bytes_n", "udt"];
    if let Some(key) = object.keys().find(|key| !VARIANTS.contains(&key.as_str())) {
        return Err(json_error(
            &child_path(path, key),
            format!("unknown type variant `{key}`"),
        ));
    }
    if object.len() != 1 {
        return Err(json_error(
            path,
            "expected an object with exactly one type variant",
        ));
    }
    let (variant, inner) = object.iter().next().expect("one key");
    let inner_path = child_path(path, variant);
    match variant.as_str() {
        "option" | "vec" => validate_json_type(inner, &inner_path),
        "result" => {
            let inner_object = json_object(inner, &inner_path)?;
            check_keys(inner_object, &inner_path, &["ok", "error"], &[])?;
            validate_json_type(
                json_value(inner_object, &inner_path, "ok")?,
                &child_path(&inner_path, "ok"),
            )?;
            validate_json_type(
                json_value(inner_object, &inner_path, "error")?,
                &child_path(&inner_path, "error"),
            )
        }
        "map" => {
            let inner_object = json_object(inner, &inner_path)?;
            check_keys(inner_object, &inner_path, &["key", "value"], &[])?;
            validate_json_type(
                json_value(inner_object, &inner_path, "key")?,
                &child_path(&inner_path, "key"),
            )?;
            validate_json_type(
                json_value(inner_object, &inner_path, "value")?,
                &child_path(&inner_path, "value"),
            )
        }
        "tuple" => {
            for (index, item) in json_array(inner, &inner_path)?.iter().enumerate() {
                validate_json_type(item, &index_path(&inner_path, index))?;
            }
            Ok(())
        }
        "bytes_n" => {
            let inner_object = json_object(inner, &inner_path)?;
            check_keys(inner_object, &inner_path, &["bytes"], &[])?;
            let bytes_path = child_path(&inner_path, "bytes");
            json_u32(json_value(inner_object, &inner_path, "bytes")?, &bytes_path)?;
            Ok(())
        }
        "udt" => {
            let inner_object = json_object(inner, &inner_path)?;
            check_keys(inner_object, &inner_path, &["name"], &[])?;
            let name_path = child_path(&inner_path, "name");
            json_string(json_value(inner_object, &inner_path, "name")?, &name_path)?;
            Ok(())
        }
        _ => unreachable!("variant list checked above"),
    }
}

fn validate_named_entry(
    value: &serde_json::Value,
    path: &str,
    fields: &[(&str, &str)],
) -> Result<()> {
    let object = json_object(value, path)?;
    let required: Vec<&str> = fields.iter().map(|(name, _)| *name).collect();
    check_keys(object, path, &required, &[])?;
    for (name, kind) in fields {
        let field_path = child_path(path, name);
        let field = json_value(object, path, name)?;
        match *kind {
            "string" => {
                json_string(field, &field_path)?;
            }
            "type" => validate_json_type(field, &field_path)?,
            "u32" => {
                json_u32(field, &field_path)?;
            }
            "strings" => {
                for (index, item) in json_array(field, &field_path)?.iter().enumerate() {
                    json_string(item, &index_path(&field_path, index))?;
                }
            }
            "types" => {
                for (index, item) in json_array(field, &field_path)?.iter().enumerate() {
                    validate_json_type(item, &index_path(&field_path, index))?;
                }
            }
            "params" => {
                for (index, item) in json_array(field, &field_path)?.iter().enumerate() {
                    validate_named_entry(
                        item,
                        &index_path(&field_path, index),
                        &[("name", "string"), ("doc", "string"), ("ty", "type")],
                    )?;
                }
            }
            "fields" => {
                for (index, item) in json_array(field, &field_path)?.iter().enumerate() {
                    validate_named_entry(
                        item,
                        &index_path(&field_path, index),
                        &[("name", "string"), ("doc", "string"), ("ty", "type")],
                    )?;
                }
            }
            "union_cases" => {
                for (index, item) in json_array(field, &field_path)?.iter().enumerate() {
                    validate_named_entry(
                        item,
                        &index_path(&field_path, index),
                        &[("name", "string"), ("doc", "string"), ("types", "types")],
                    )?;
                }
            }
            "enum_cases" => {
                for (index, item) in json_array(field, &field_path)?.iter().enumerate() {
                    let case_path = index_path(&field_path, index);
                    let case = json_object(item, &case_path)?;
                    check_keys(case, &case_path, &["name", "value"], &["doc"])?;
                    json_string(
                        json_value(case, &case_path, "name")?,
                        &child_path(&case_path, "name"),
                    )?;
                    if let Some(doc) = case.get("doc") {
                        json_string(doc, &child_path(&case_path, "doc"))?;
                    }
                    json_u32(
                        json_value(case, &case_path, "value")?,
                        &child_path(&case_path, "value"),
                    )?;
                }
            }
            "event_params" => {
                for (index, item) in json_array(field, &field_path)?.iter().enumerate() {
                    let param_path = index_path(&field_path, index);
                    let param = json_object(item, &param_path)?;
                    check_keys(param, &param_path, &["name", "ty", "location"], &[])?;
                    json_string(
                        json_value(param, &param_path, "name")?,
                        &child_path(&param_path, "name"),
                    )?;
                    validate_json_type(
                        json_value(param, &param_path, "ty")?,
                        &child_path(&param_path, "ty"),
                    )?;
                    json_string(
                        json_value(param, &param_path, "location")?,
                        &child_path(&param_path, "location"),
                    )?;
                }
            }
            _ => unreachable!("field kinds are internal"),
        }
    }
    Ok(())
}

fn validate_spec_json(value: &serde_json::Value) -> Result<()> {
    let root = json_object(value, "$")?;
    check_keys(
        root,
        "$",
        &[
            "schema_version",
            "functions",
            "structs",
            "unions",
            "enums",
            "error_enums",
            "events",
        ],
        &[],
    )?;
    let version_path = child_path("$", "schema_version");
    let version = json_string(json_value(root, "$", "schema_version")?, &version_path)?;
    if version != SPEC_JSON_SCHEMA_VERSION {
        return Err(json_error(
            &version_path,
            format!(
                "unsupported schema_version `{version}`; expected `{SPEC_JSON_SCHEMA_VERSION}`"
            ),
        ));
    }

    let function_fields: &[(&str, &str)] = &[
        ("name", "string"),
        ("doc", "string"),
        ("inputs", "params"),
        ("outputs", "types"),
    ];
    let struct_fields: &[(&str, &str)] =
        &[("name", "string"), ("doc", "string"), ("fields", "fields")];
    let union_fields: &[(&str, &str)] = &[
        ("name", "string"),
        ("doc", "string"),
        ("cases", "union_cases"),
    ];
    let enum_fields: &[(&str, &str)] = &[
        ("name", "string"),
        ("doc", "string"),
        ("cases", "enum_cases"),
    ];
    // `SpecParam` includes `doc`; event params do not.
    let mut entry_count = 0usize;
    for (field, fields) in [
        ("functions", function_fields),
        ("structs", struct_fields),
        ("unions", union_fields),
        ("enums", enum_fields),
        ("error_enums", enum_fields),
        (
            "events",
            &[
                ("name", "string"),
                ("doc", "string"),
                ("prefix_topics", "strings"),
                ("params", "event_params"),
                ("data_format", "string"),
            ] as &[(&str, &str)],
        ),
    ] {
        let field_path = child_path("$", field);
        let items = json_array(json_value(root, "$", field)?, &field_path)?;
        entry_count = entry_count.saturating_add(items.len());
        if entry_count > MAX_SPEC_ENTRIES {
            return Err(json_error(
                &field_path,
                format!("specification has more than {MAX_SPEC_ENTRIES} entries"),
            ));
        }
        for (index, item) in items.iter().enumerate() {
            validate_named_entry(item, &index_path(&field_path, index), fields)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use observatory_spec::normalize;
    use observatory_testutil::spec::{spec_enum, spec_function, spec_struct, ty_udt};
    use stellar_xdr::{ScSpecEntry, ScSpecTypeDef};

    fn from_spec(spec: ContractSpec) -> ContractInterface {
        ContractInterface::from_spec(spec).expect("valid spec")
    }

    fn spec(entries: Vec<ScSpecEntry>) -> ContractSpec {
        normalize(entries)
    }

    #[test]
    fn canonicalizes_by_name() {
        let a = from_spec(spec(vec![
            spec_function("b", &[], None),
            spec_function("a", &[], None),
        ]));
        let b = from_spec(spec(vec![
            spec_function("a", &[], None),
            spec_function("b", &[], None),
        ]));
        let names: Vec<_> = a.functions.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, vec!["a", "b"]);
        assert_eq!(a.fingerprint().unwrap(), b.fingerprint().unwrap());
    }

    #[test]
    fn fingerprint_changes_with_interface() {
        let a = from_spec(spec(vec![spec_function(
            "f",
            &[("x", ScSpecTypeDef::U32)],
            None,
        )]));
        let b = from_spec(spec(vec![spec_function(
            "f",
            &[("x", ScSpecTypeDef::I64)],
            None,
        )]));
        assert_ne!(a.fingerprint().unwrap(), b.fingerprint().unwrap());
    }

    #[test]
    fn parameter_order_is_semantic() {
        let a = from_spec(spec(vec![spec_function(
            "f",
            &[("x", ScSpecTypeDef::U32), ("y", ScSpecTypeDef::U32)],
            None,
        )]));
        let b = from_spec(spec(vec![spec_function(
            "f",
            &[("y", ScSpecTypeDef::U32), ("x", ScSpecTypeDef::U32)],
            None,
        )]));
        assert_ne!(a.fingerprint().unwrap(), b.fingerprint().unwrap());
    }

    #[test]
    fn type_lookup_and_counts() {
        let interface = from_spec(spec(vec![
            spec_function("f", &[("s", ty_udt("S"))], None),
            spec_struct("S", &[("a", ScSpecTypeDef::U32)]),
            spec_enum("E", &[("A", 0)]),
        ]));
        assert!(interface.has_type("S"));
        assert!(interface.has_type("E"));
        assert!(!interface.has_type("Missing"));
        assert_eq!(interface.entity_count(), 3);
        assert_eq!(
            interface.type_names(),
            vec!["E".to_string(), "S".to_string()]
        );
    }

    #[test]
    fn subset_requires_every_entity_to_match() {
        use observatory_testutil::spec::{spec_error_enum, spec_event, spec_union};
        use stellar_xdr::ScSpecEventParamLocationV0;

        let subset = from_spec(spec(vec![
            spec_function(
                "ping",
                &[("n", ScSpecTypeDef::U32)],
                Some(ScSpecTypeDef::Bool),
            ),
            spec_struct("Config", &[("owner", ScSpecTypeDef::Address)]),
            spec_enum("Status", &[("Active", 0), ("Paused", 1)]),
            spec_union(
                "Payload",
                &[("None", None), ("Some", Some(vec![ScSpecTypeDef::U32]))],
            ),
            spec_error_enum("Error", &[("NotFound", 1)]),
            spec_event(
                "transfer",
                &["transfer", "v1"],
                &[(
                    "amount",
                    ScSpecTypeDef::I128,
                    ScSpecEventParamLocationV0::Data,
                )],
            ),
        ]));
        let superset = from_spec(spec(vec![
            spec_function(
                "ping",
                &[("n", ScSpecTypeDef::U32)],
                Some(ScSpecTypeDef::Bool),
            ),
            spec_function("extra", &[], None),
            spec_struct("Config", &[("owner", ScSpecTypeDef::Address)]),
            spec_struct("Extra", &[("value", ScSpecTypeDef::U64)]),
            spec_enum("Status", &[("Active", 0), ("Paused", 1)]),
            spec_union(
                "Payload",
                &[("None", None), ("Some", Some(vec![ScSpecTypeDef::U32]))],
            ),
            spec_error_enum("Error", &[("NotFound", 1)]),
            spec_event(
                "transfer",
                &["transfer", "v1"],
                &[(
                    "amount",
                    ScSpecTypeDef::I128,
                    ScSpecEventParamLocationV0::Data,
                )],
            ),
        ]));

        assert!(subset.is_subset_of(&superset));
        assert!(!superset.is_subset_of(&subset));
        assert!(subset.is_subset_of(&subset));
    }

    #[test]
    fn subset_rejects_shape_changes_and_missing_entities() {
        use observatory_testutil::spec::spec_event;
        use stellar_xdr::ScSpecEventParamLocationV0;

        let base = from_spec(spec(vec![
            spec_function("f", &[("x", ScSpecTypeDef::U32)], None),
            spec_struct("S", &[("a", ScSpecTypeDef::U32)]),
        ]));

        let changed_parameter = from_spec(spec(vec![
            spec_function("f", &[("x", ScSpecTypeDef::U64)], None),
            spec_struct("S", &[("a", ScSpecTypeDef::U32)]),
        ]));
        let changed_field = from_spec(spec(vec![
            spec_function("f", &[("x", ScSpecTypeDef::U32)], None),
            spec_struct("S", &[("a", ScSpecTypeDef::Bool)]),
        ]));
        let missing_entity = from_spec(spec(vec![spec_function(
            "f",
            &[("x", ScSpecTypeDef::U32)],
            None,
        )]));
        let different_event = from_spec(spec(vec![
            spec_function("f", &[("x", ScSpecTypeDef::U32)], None),
            spec_struct("S", &[("a", ScSpecTypeDef::U32)]),
            spec_event(
                "evt",
                &["one"],
                &[(
                    "amount",
                    ScSpecTypeDef::I128,
                    ScSpecEventParamLocationV0::Data,
                )],
            ),
        ]));

        assert!(!base.is_subset_of(&changed_parameter));
        assert!(!base.is_subset_of(&changed_field));
        assert!(!base.is_subset_of(&missing_entity));
        assert!(!different_event.is_subset_of(&base));
    }

    #[test]
    fn subset_ignores_documentation() {
        let plain = from_spec(spec(vec![spec_function(
            "f",
            &[("x", ScSpecTypeDef::U32)],
            None,
        )]));
        let documented = {
            use stellar_xdr::StringM;
            let mut entry = spec_function("f", &[("x", ScSpecTypeDef::U32)], None);
            if let ScSpecEntry::FunctionV0(function) = &mut entry {
                function.doc = StringM::try_from("docs").unwrap();
            }
            from_spec(spec(vec![entry]))
        };
        assert!(plain.is_subset_of(&documented));
        assert!(documented.is_subset_of(&plain));
    }

    #[test]
    fn ignore_docs_option_ignores_documentation_only_edits() {
        use observatory_testutil::spec::{spec_error_enum, spec_event, spec_union};
        use stellar_xdr::ScSpecEventParamLocationV0;

        let plain = from_spec(spec(vec![
            spec_function("f", &[("x", ScSpecTypeDef::U32)], Some(ScSpecTypeDef::Bool)),
            spec_struct("S", &[("a", ScSpecTypeDef::U32)]),
            spec_union("U", &[("A", Some(vec![ScSpecTypeDef::U32]))]),
            spec_enum("E", &[("A", 0)]),
            spec_error_enum("Err", &[("Bad", 1)]),
            spec_event(
                "evt",
                &["evt"],
                &[(
                    "amount",
                    ScSpecTypeDef::I128,
                    ScSpecEventParamLocationV0::Data,
                )],
            ),
        ]));

        let mut documented = plain.clone();
        documented.functions[0].doc = "function docs".to_string();
        documented.functions[0].inputs[0].doc = "parameter docs".to_string();
        documented.structs[0].doc = "struct docs".to_string();
        documented.structs[0].fields[0].doc = "field docs".to_string();
        documented.unions[0].doc = "union docs".to_string();
        documented.unions[0].cases[0].doc = "case docs".to_string();
        documented.enums[0].doc = "enum docs".to_string();
        documented.enums[0].cases[0].doc = "enum case docs".to_string();
        documented.error_enums[0].doc = "error docs".to_string();
        documented.error_enums[0].cases[0].doc = "error case docs".to_string();
        documented.events[0].doc = "event docs".to_string();

        // The default keeps documentation, so doc-only edits change the digest.
        assert_ne!(
            plain.fingerprint().unwrap(),
            documented.fingerprint().unwrap()
        );

        let ignoring = CanonicalizeOptions::ignoring_docs();
        assert_eq!(
            plain.fingerprint_with(ignoring).unwrap(),
            documented.fingerprint_with(ignoring).unwrap()
        );
        assert_eq!(
            plain.canonical_json_with(ignoring).unwrap(),
            documented.canonical_json_with(ignoring).unwrap()
        );
        assert_eq!(
            plain
                .fingerprint_with(CanonicalizeOptions::default())
                .unwrap(),
            plain.fingerprint().unwrap()
        );
        // Serializing with the option does not mutate the interface.
        assert_eq!(documented.functions[0].doc, "function docs");

        let mut cleared = documented.clone();
        cleared.canonicalize_with(ignoring).unwrap();
        assert_eq!(cleared.fingerprint().unwrap(), plain.fingerprint().unwrap());
        assert!(cleared.functions[0].doc.is_empty());
        assert!(cleared.functions[0].inputs[0].doc.is_empty());
        assert!(cleared.structs[0].fields[0].doc.is_empty());
        assert!(cleared.unions[0].cases[0].doc.is_empty());
        assert!(cleared.enums[0].cases[0].doc.is_empty());
        assert!(cleared.error_enums[0].cases[0].doc.is_empty());
        assert!(cleared.events[0].doc.is_empty());
    }

    #[test]
    fn empty_interface_is_empty() {
        let interface = from_spec(ContractSpec::default());
        assert!(interface.is_empty());
        assert_eq!(interface.entity_count(), 0);
    }

    #[test]
    fn udt_reference_detection() {
        assert!(type_references_udt(&SpecType::Udt { name: "S".into() }));
        assert!(type_references_udt(&SpecType::Vec(Box::new(
            SpecType::Udt { name: "S".into() }
        ))));
        assert!(!type_references_udt(&SpecType::U32));
    }

    #[test]
    fn json_round_trip_preserves_udts_and_events() {
        use observatory_testutil::spec::{spec_error_enum, spec_event, spec_union};
        use stellar_xdr::ScSpecEventParamLocationV0;

        let interface = from_spec(spec(vec![
            spec_struct(
                "Config",
                &[
                    ("owner", ScSpecTypeDef::Address),
                    ("limit", ScSpecTypeDef::U32),
                ],
            ),
            spec_enum("Status", &[("Active", 0), ("Paused", 1)]),
            spec_union(
                "Payload",
                &[("None", None), ("Some", Some(vec![ty_udt("Config")]))],
            ),
            spec_error_enum("Error", &[("NotFound", 1), ("Denied", 2)]),
            spec_event(
                "transfer",
                &["transfer", "v1"],
                &[
                    (
                        "from",
                        ScSpecTypeDef::Address,
                        ScSpecEventParamLocationV0::TopicList,
                    ),
                    (
                        "amount",
                        ScSpecTypeDef::I128,
                        ScSpecEventParamLocationV0::Data,
                    ),
                ],
            ),
            spec_function(
                "store",
                &[("config", ty_udt("Config"))],
                Some(ty_udt("Status")),
            ),
        ]));

        let encoded = interface.canonical_json().expect("serialize interface");
        let decoded: ContractInterface =
            serde_json::from_slice(&encoded).expect("deserialize interface");

        assert_eq!(decoded, interface);
        assert_eq!(
            decoded.fingerprint().unwrap(),
            interface.fingerprint().unwrap()
        );
        assert_eq!(decoded.structs.len(), 1);
        assert_eq!(decoded.error_enums.len(), 1);
        assert_eq!(decoded.events.len(), 1);
    }

    #[test]
    fn known_fingerprint_vector() {
        let interface = from_spec(spec(vec![spec_function(
            "ping",
            &[("n", ScSpecTypeDef::U32)],
            Some(ScSpecTypeDef::Bool),
        )]));
        assert_eq!(
            interface.fingerprint().unwrap(),
            "55b4750964574865fa8ecb0a1b6c772fd9b666cf5e6f556832011ad1f3a0f1d4"
        );
        let default = interface
            .fingerprint_with_algorithm(HashAlgorithm::default())
            .unwrap();
        assert_eq!(default.algorithm, HashAlgorithm::Sha256);
        assert_eq!(default.digest, interface.fingerprint().unwrap());
    }

    #[test]
    fn selectable_hash_algorithm_is_reported() {
        let interface = ContractInterface::from_spec(spec(vec![spec_function(
            "ping",
            &[("n", ScSpecTypeDef::U32)],
            Some(ScSpecTypeDef::Bool),
        )]))
        .unwrap();
        let canonical = interface.canonical_json().unwrap();
        let sha256 = interface
            .fingerprint_with_algorithm(HashAlgorithm::Sha256)
            .unwrap();
        let sha512 = interface
            .fingerprint_with_algorithm(HashAlgorithm::Sha512)
            .unwrap();

        assert_eq!(sha256.algorithm, HashAlgorithm::Sha256);
        assert_eq!(sha256.digest, HashAlgorithm::Sha256.hash_hex(&canonical));
        assert_eq!(sha512.algorithm, HashAlgorithm::Sha512);
        assert_eq!(sha512.digest, HashAlgorithm::Sha512.hash_hex(&canonical));
        assert_eq!(sha512.digest.len(), 128);
        assert_ne!(sha256.digest, sha512.digest);

        let value = serde_json::to_value(&sha512).unwrap();
        assert_eq!(value["algorithm"], "sha512");
        assert_eq!(value["digest"], sha512.digest);
    }

    #[test]
    fn algorithm_selection_respects_canonicalize_options() {
        let plain = ContractInterface::from_spec(spec(vec![spec_function(
            "f",
            &[("x", ScSpecTypeDef::U32)],
            None,
        )]))
        .unwrap();
        let mut documented = plain.clone();
        documented.functions[0].doc = "function docs".to_string();

        let options = CanonicalizeOptions::ignoring_docs();
        assert_eq!(
            plain
                .fingerprint_with_algorithm_and_options(HashAlgorithm::Sha512, options)
                .unwrap(),
            documented
                .fingerprint_with_algorithm_and_options(HashAlgorithm::Sha512, options)
                .unwrap()
        );
    }

    /// Deterministic interfaces covering the shapes that the canonical
    /// serialization must handle: primitives, composites, user-defined types,
    /// events, and a large interface.
    fn known_vectors() -> Vec<(&'static str, ContractInterface)> {
        use observatory_testutil::spec::{spec_error_enum, spec_event, spec_union};
        use stellar_xdr::{
            ScSpecEventParamLocationV0, ScSpecTypeBytesN, ScSpecTypeMap, ScSpecTypeOption,
            ScSpecTypeResult, ScSpecTypeTuple, ScSpecTypeVec, VecM,
        };

        let primitives = from_spec(spec(vec![spec_function(
            "primitives",
            &[
                ("bool", ScSpecTypeDef::Bool),
                ("u32", ScSpecTypeDef::U32),
                ("i32", ScSpecTypeDef::I32),
                ("u64", ScSpecTypeDef::U64),
                ("i64", ScSpecTypeDef::I64),
                ("u128", ScSpecTypeDef::U128),
                ("i128", ScSpecTypeDef::I128),
                ("symbol", ScSpecTypeDef::Symbol),
                ("string", ScSpecTypeDef::String),
                ("bytes", ScSpecTypeDef::Bytes),
                ("address", ScSpecTypeDef::Address),
            ],
            Some(ScSpecTypeDef::Void),
        )]));

        let composites = from_spec(spec(vec![spec_function(
            "composites",
            &[
                (
                    "opt",
                    ScSpecTypeDef::Option(Box::new(ScSpecTypeOption {
                        value_type: Box::new(ScSpecTypeDef::U32),
                    })),
                ),
                (
                    "vec",
                    ScSpecTypeDef::Vec(Box::new(ScSpecTypeVec {
                        element_type: Box::new(ScSpecTypeDef::I128),
                    })),
                ),
                (
                    "map",
                    ScSpecTypeDef::Map(Box::new(ScSpecTypeMap {
                        key_type: Box::new(ScSpecTypeDef::Symbol),
                        value_type: Box::new(ScSpecTypeDef::U64),
                    })),
                ),
                (
                    "res",
                    ScSpecTypeDef::Result(Box::new(ScSpecTypeResult {
                        ok_type: Box::new(ScSpecTypeDef::U32),
                        error_type: Box::new(ty_udt("Error")),
                    })),
                ),
                (
                    "tup",
                    ScSpecTypeDef::Tuple(Box::new(ScSpecTypeTuple {
                        value_types: VecM::try_from(vec![ScSpecTypeDef::U32, ScSpecTypeDef::Bool])
                            .expect("within limit"),
                    })),
                ),
                ("bytesn", ScSpecTypeDef::BytesN(ScSpecTypeBytesN { n: 32 })),
            ],
            None,
        )]));

        let udts = from_spec(spec(vec![
            spec_struct(
                "Config",
                &[
                    ("owner", ScSpecTypeDef::Address),
                    ("limit", ScSpecTypeDef::U32),
                ],
            ),
            spec_enum("Status", &[("Active", 0), ("Paused", 1)]),
            spec_union(
                "Payload",
                &[("None", None), ("Some", Some(vec![ty_udt("Config")]))],
            ),
            spec_error_enum("Error", &[("NotFound", 1), ("Denied", 2)]),
            spec_function(
                "store",
                &[("config", ty_udt("Config"))],
                Some(ty_udt("Status")),
            ),
        ]));

        let events = from_spec(spec(vec![
            spec_event(
                "transfer",
                &["transfer", "v1"],
                &[
                    (
                        "from",
                        ScSpecTypeDef::Address,
                        ScSpecEventParamLocationV0::TopicList,
                    ),
                    (
                        "amount",
                        ScSpecTypeDef::I128,
                        ScSpecEventParamLocationV0::Data,
                    ),
                ],
            ),
            spec_event(
                "mint",
                &["mint"],
                &[(
                    "to",
                    ScSpecTypeDef::Address,
                    ScSpecEventParamLocationV0::Data,
                )],
            ),
        ]));

        let mut large_entries = Vec::new();
        for index in 0..20 {
            large_entries.push(spec_function(
                &format!("fn_{index:02}"),
                &[("value", ScSpecTypeDef::U64)],
                Some(ScSpecTypeDef::Bool),
            ));
            large_entries.push(spec_struct(
                &format!("Type{index:02}"),
                &[("field", ScSpecTypeDef::U32)],
            ));
        }
        let large = from_spec(spec(large_entries));

        vec![
            ("primitives", primitives),
            ("composites", composites),
            ("udts", udts),
            ("events", events),
            ("large", large),
        ]
    }

    #[test]
    fn canonical_interfaces_validate_against_the_published_schema() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/schemas/interface.schema.json"
        );
        let schema: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).expect("read interface schema"))
                .expect("parse interface schema");
        assert_eq!(
            schema["properties"]["schema_version"]["const"], INTERFACE_SCHEMA_VERSION,
            "docs/schemas/interface.schema.json is out of sync with INTERFACE_SCHEMA_VERSION"
        );

        let validator = jsonschema::validator_for(&schema).expect("compiled schema");
        for (name, interface) in known_vectors() {
            let value = serde_json::from_slice::<serde_json::Value>(
                &interface.canonical_json().expect("canonical JSON"),
            )
            .expect("parse canonical JSON");
            if let Err(error) = validator.validate(&value) {
                panic!("`{name}` does not validate against interface.schema.json: {error}");
            }
        }
    }

    #[test]
    fn a_mismatched_schema_version_fails_validation() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/schemas/interface.schema.json"
        );
        let schema: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).expect("read interface schema"))
                .expect("parse interface schema");
        let validator = jsonschema::validator_for(&schema).expect("compiled schema");

        let mut value = serde_json::to_value(&known_vectors()[0].1).expect("serialize");
        value["schema_version"] = serde_json::json!("999");
        assert!(!validator.is_valid(&value));
    }

    #[test]
    fn known_fingerprint_vectors_are_stable() {
        // Each vector pins the canonical JSON serialization *format*, not
        // interface semantics. A serialization change that alters the bytes for
        // any of these interfaces must update these digests deliberately.
        let expected = [
            (
                "primitives",
                "a36fd01c938664e61ca7ba28b3f699cdab1e8eba8eae92758a4cad8ba278dd70",
            ),
            (
                "composites",
                "c22fb5358b7caf19b2ebc0255ea51db50edd29e9ea24408d3f4f050f70ef37ab",
            ),
            (
                "udts",
                "fc7c9ae5bc2773533bf3ae7ffd6ba8afd124284e92daa574205edcd81f108bf3",
            ),
            (
                "events",
                "bfa29909a24d3e6b9c35dda8c65db6c8f1bd8a0aeac47e53a8e82c6f8660e5fb",
            ),
            (
                "large",
                "0e2c381f2903816551f613f07556660759a97e1836c5574dac2d2dd747ff3d09",
            ),
        ];

        let vectors = known_vectors();
        assert_eq!(vectors.len(), expected.len());
        for ((name, interface), (expected_name, digest)) in vectors.iter().zip(expected.iter()) {
            assert_eq!(name, expected_name);
            assert_eq!(
                interface.fingerprint().unwrap(),
                *digest,
                "fingerprint vector `{name}` changed; update the digest only for a deliberate serialization change"
            );
        }
    }

    fn model_function(name: &str) -> SpecFunction {
        SpecFunction {
            name: name.to_string(),
            doc: String::new(),
            inputs: Vec::new(),
            outputs: Vec::new(),
        }
    }

    #[test]
    fn symbol_byte_limits_enforced_for_all_entity_kinds() {
        use observatory_spec::SpecEnumCase;

        let exact = "a".repeat(observatory_spec::MAX_SYMBOL_BYTES);
        assert!(ContractInterface::from_spec(ContractSpec {
            functions: vec![model_function(&exact)],
            ..Default::default()
        })
        .is_ok());

        let above = "a".repeat(observatory_spec::MAX_SYMBOL_BYTES + 1);
        let long = above.as_str();
        let cases = [
            (
                "functions[0].name",
                ContractSpec {
                    functions: vec![model_function(long)],
                    ..Default::default()
                },
            ),
            (
                "structs[0].name",
                ContractSpec {
                    structs: vec![SpecStruct {
                        name: long.to_string(),
                        doc: String::new(),
                        fields: Vec::new(),
                    }],
                    ..Default::default()
                },
            ),
            (
                "structs[0].fields[0].name",
                ContractSpec {
                    structs: vec![SpecStruct {
                        name: "S".to_string(),
                        doc: String::new(),
                        fields: vec![observatory_spec::SpecField {
                            name: long.to_string(),
                            doc: String::new(),
                            ty: SpecType::U32,
                        }],
                    }],
                    ..Default::default()
                },
            ),
            (
                "unions[0].cases[0].name",
                ContractSpec {
                    unions: vec![SpecUnion {
                        name: "U".to_string(),
                        doc: String::new(),
                        cases: vec![observatory_spec::SpecUnionCase {
                            name: long.to_string(),
                            doc: String::new(),
                            types: Vec::new(),
                        }],
                    }],
                    ..Default::default()
                },
            ),
            (
                "enums[0].cases[0].name",
                ContractSpec {
                    enums: vec![SpecEnum {
                        name: "E".to_string(),
                        doc: String::new(),
                        cases: vec![SpecEnumCase {
                            name: long.to_string(),
                            doc: String::new(),
                            value: 0,
                        }],
                    }],
                    ..Default::default()
                },
            ),
            (
                "error_enums[0].cases[0].name",
                ContractSpec {
                    error_enums: vec![SpecErrorEnum {
                        name: "Err".to_string(),
                        doc: String::new(),
                        cases: vec![SpecEnumCase {
                            name: long.to_string(),
                            doc: String::new(),
                            value: 1,
                        }],
                    }],
                    ..Default::default()
                },
            ),
            (
                "events[0].name",
                ContractSpec {
                    events: vec![SpecEvent {
                        name: long.to_string(),
                        doc: String::new(),
                        prefix_topics: Vec::new(),
                        params: Vec::new(),
                        data_format: "single_value".to_string(),
                    }],
                    ..Default::default()
                },
            ),
        ];
        for (path, spec) in cases {
            let error = ContractInterface::from_spec(spec).unwrap_err();
            assert!(matches!(error, ObservatoryError::Spec(_)));
            let message = error.to_string();
            assert!(message.contains(path), "{path}: {message}");
            assert!(message.contains("33 bytes"), "{path}: {message}");
            assert!(
                !message.contains(long),
                "error must not echo the oversized name: {message}"
            );
        }
    }

    #[test]
    fn symbol_limit_counts_utf8_bytes() {
        let sixteen = "é".repeat(16);
        assert_eq!(sixteen.len(), 32);
        assert!(ContractInterface::from_spec(ContractSpec {
            functions: vec![model_function(&sixteen)],
            ..Default::default()
        })
        .is_ok());

        let seventeen = "é".repeat(17);
        assert_eq!(seventeen.len(), 34);
        let error = ContractInterface::from_spec(ContractSpec {
            functions: vec![model_function(&seventeen)],
            ..Default::default()
        })
        .unwrap_err();
        let message = error.to_string();
        assert!(message.contains("34 bytes"), "{message}");
        assert!(message.contains("functions[0].name"), "{message}");
        assert!(!message.contains(seventeen.as_str()), "{message}");
    }

    #[test]
    fn from_spec_json_matches_xdr_interface_and_fingerprint() {
        use observatory_testutil::spec::{spec_error_enum, spec_event, spec_union};
        use stellar_xdr::ScSpecEventParamLocationV0;

        let spec = spec(vec![
            spec_function(
                "store",
                &[("config", ty_udt("Config"))],
                Some(ty_udt("Status")),
            ),
            spec_struct(
                "Config",
                &[
                    ("owner", ScSpecTypeDef::Address),
                    ("limit", ScSpecTypeDef::U32),
                ],
            ),
            spec_union(
                "Payload",
                &[("None", None), ("Some", Some(vec![ty_udt("Config")]))],
            ),
            spec_enum("Status", &[("Active", 0), ("Paused", 1)]),
            spec_error_enum("Error", &[("NotFound", 1)]),
            spec_event(
                "transfer",
                &["transfer", "v1"],
                &[(
                    "amount",
                    ScSpecTypeDef::I128,
                    ScSpecEventParamLocationV0::Data,
                )],
            ),
        ]);
        let expected = ContractInterface::from_spec(spec.clone()).unwrap();
        let mut document = serde_json::to_value(&spec).unwrap();
        document["schema_version"] = serde_json::json!(SPEC_JSON_SCHEMA_VERSION);
        let bytes = serde_json::to_vec(&document).unwrap();
        let from_json = ContractInterface::from_spec_json(&bytes).unwrap();
        assert_eq!(from_json, expected);
        assert_eq!(
            from_json.fingerprint().unwrap(),
            expected.fingerprint().unwrap()
        );
    }

    #[test]
    fn from_spec_json_reports_paths_for_invalid_fields() {
        let valid = r#"{
            "schema_version": "1.0",
            "functions": [{"name":"f","doc":"","inputs":[],"outputs":[]}],
            "structs": [], "unions": [], "enums": [], "error_enums": [], "events": []
        }"#;
        assert!(ContractInterface::from_spec_json(valid.as_bytes()).is_ok());

        let cases = [
            (
                valid.replace("\"functions\"", "\"extra\": 1, \"functions\""),
                "$.extra",
                "unknown field",
            ),
            (
                valid.replace("\"functions\": [", "\"functions\": [{\"bogus\": 1},"),
                "$.functions[0].bogus",
                "unknown field",
            ),
            (
                valid.replace("\"name\":\"f\",", ""),
                "$.functions[0].name",
                "missing required field",
            ),
            (
                valid.replace("\"schema_version\": \"1.0\"", "\"schema_version\": \"2.0\""),
                "$.schema_version",
                "unsupported schema_version",
            ),
            (
                valid.replace("\"structs\": []", "\"structs\": {}, \"extra\": 2"),
                "$.extra",
                "unknown field",
            ),
            (
                valid.replace("\"schema_version\": \"1.0\",", ""),
                "$.schema_version",
                "missing required field",
            ),
        ];
        for (input, path, needle) in cases {
            let error = ContractInterface::from_spec_json(input.as_bytes()).unwrap_err();
            let message = error.to_string();
            assert!(message.contains(path), "{path}: {message}");
            assert!(message.contains(needle), "{needle}: {message}");
        }

        let wrong_type = valid.replace(
            r#""inputs":[],"outputs":[]"#,
            r#""inputs":[{"name":"x","doc":"","ty":"not_a_type"}],"outputs":[]"#,
        );
        let error = ContractInterface::from_spec_json(wrong_type.as_bytes()).unwrap_err();
        let message = error.to_string();
        assert!(message.contains("$.functions[0].inputs[0].ty"), "{message}");
    }

    #[test]
    fn from_spec_json_bounds_input_size_and_entry_count() {
        let oversized = vec![b' '; MAX_SPEC_SECTION_BYTES + 1];
        let error = ContractInterface::from_spec_json(&oversized).unwrap_err();
        assert!(error.to_string().contains("byte limit"), "{error}");

        // One over MAX_SPEC_ENTRIES minimal functions.
        let mut document = String::from(r#"{"schema_version":"1.0","functions":["#);
        let count = MAX_SPEC_ENTRIES + 1;
        for index in 0..count {
            if index > 0 {
                document.push(',');
            }
            document.push_str(r#"{"name":"f","doc":"","inputs":[],"outputs":[]}"#);
        }
        document.push_str(r#"],"structs":[],"unions":[],"enums":[],"error_enums":[],"events":[]}"#);
        let error = ContractInterface::from_spec_json(document.as_bytes()).unwrap_err();
        let message = error.to_string();
        assert!(message.contains("$.functions"), "{message}");
        assert!(message.contains("more than"), "{message}");
    }
}
