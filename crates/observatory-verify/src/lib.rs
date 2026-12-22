//! Local-versus-deployed verification and reproducibility metadata analysis.
//!
//! # What verification means here
//!
//! Verification compares the **artifact identity** of a local WASM file against
//! the deployed contract's executable hash. It does **not** reproduce the build
//! from source and therefore does not claim source-level reproducibility. Build
//! metadata parsing is provided to reason about reproducibility separately.
//!
//! Metadata is read from the real Soroban custom sections:
//!
//! * `contractenvmetav0` — `SCEnvMetaEntry` with protocol and pre-release.
//! * `contractmetav0` — `SCMetaEntry` key/value pairs.

use std::collections::BTreeMap;
use std::io::Cursor;
use std::path::{Path, PathBuf};

use observatory_compat::{assess, CompatibilityAssessment, CompatibilityPolicy};
use observatory_core::limits::MAX_SPEC_ENTRIES;
use observatory_core::{ObservatoryError, Result};
use observatory_diff::{diff, InterfaceDiff};
use observatory_interface::ContractInterface;
use observatory_rpc::{RpcClient, Transport};
use serde::{Deserialize, Serialize};
use stellar_xdr::{Limited, Limits, ReadXdr, ScEnvMetaEntry, ScMetaEntry, ScMetaV0};

/// The outcome of a local-versus-deployed comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum VerificationStatus {
    /// The local artifact matches the deployed executable hash.
    Match,
    /// The local artifact does not match the deployed executable hash.
    Mismatch,
    /// There was not enough on-chain data to decide.
    InsufficientData,
    /// The comparison could not be completed.
    Error,
}

/// The result of verifying a local artifact against a deployment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerificationResult {
    /// The verdict.
    pub status: VerificationStatus,
    /// The contract id that was queried.
    pub contract_id: String,
    /// The network label used.
    pub network: String,
    /// SHA-256 of the local artifact.
    pub local_wasm_hash: String,
    /// The deployed executable hash, if known.
    pub deployed_wasm_hash: Option<String>,
    /// A human-readable explanation.
    pub detail: String,
    /// Artifact path for batch results produced by recursive discovery, when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub artifact: Option<String>,
}

/// Environment metadata embedded in `contractenvmetav0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct EnvMeta {
    /// Protocol version the contract targets.
    pub protocol: u32,
    /// Pre-release version.
    pub pre_release: u32,
}

/// Build metadata embedded in `contractmetav0`.
///
/// Known keys are exposed through typed accessors; the raw map is preserved so
/// unknown keys survive comparison and round-tripping.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BuildMetadata {
    /// Metadata key/value pairs.
    pub entries: BTreeMap<String, String>,
}

impl BuildMetadata {
    /// Compiler version key (`rsver`).
    pub const COMPILER_KEY: &'static str = "rsver";
    /// SDK version key (`rssdkver`).
    pub const SDK_KEY: &'static str = "rssdkver";
    /// Build target key (`target`).
    pub const TARGET_KEY: &'static str = "target";
    /// Build profile key (`profile`).
    pub const PROFILE_KEY: &'static str = "profile";
    /// Dependency key prefix (`dep:<name>`).
    pub const DEPENDENCY_PREFIX: &'static str = "dep:";
    /// Component name key (`name`), read only by the minimal SBOM.
    pub const NAME_KEY: &'static str = "name";
    /// Component version key (`version`), read only by the minimal SBOM.
    pub const VERSION_KEY: &'static str = "version";

    /// Look up a metadata value.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&str> {
        self.entries.get(key).map(String::as_str)
    }

    /// The compiler version (`rsver`), when recorded.
    #[must_use]
    pub fn compiler(&self) -> Option<&str> {
        self.get(Self::COMPILER_KEY)
    }

    /// The Soroban SDK version (`rssdkver`), when recorded.
    #[must_use]
    pub fn sdk(&self) -> Option<&str> {
        self.get(Self::SDK_KEY)
    }

    /// The build target (`target`), when recorded.
    #[must_use]
    pub fn target(&self) -> Option<&str> {
        self.get(Self::TARGET_KEY)
    }

    /// The build profile (`profile`), when recorded.
    #[must_use]
    pub fn profile(&self) -> Option<&str> {
        self.get(Self::PROFILE_KEY)
    }

    /// Dependency entries recorded as `dep:<name>` keys, sorted by name.
    ///
    /// Returns `None` when no such key is present: absence of dependency data is
    /// reported as unavailable, never as an empty dependency list. The `dep:`
    /// namespace is an Observatory convention, not an upstream Stellar standard;
    /// `dep:<name>:license` carries optional license metadata and other keys are
    /// left in `entries` verbatim.
    #[must_use]
    pub fn dependencies(&self) -> Option<Vec<DependencyEntry>> {
        let mut dependencies = BTreeMap::<String, DependencyEntry>::new();
        for (key, value) in &self.entries {
            let Some(remainder) = key.strip_prefix(Self::DEPENDENCY_PREFIX) else {
                continue;
            };
            let (name, is_license) = match remainder.strip_suffix(":license") {
                Some(name) => (name, true),
                None => (remainder, false),
            };
            let dependency =
                dependencies
                    .entry(name.to_string())
                    .or_insert_with(|| DependencyEntry {
                        name: name.to_string(),
                        version: None,
                        license_expression: None,
                    });
            if is_license {
                dependency.license_expression = (!value.trim().is_empty()).then(|| value.clone());
            } else {
                dependency.version = (!value.is_empty()).then(|| value.clone());
            }
        }
        if dependencies.is_empty() {
            return None;
        }
        Some(dependencies.into_values().collect())
    }

    /// Parse a metadata document from JSON (`{ "key": "value", ... }`).
    pub fn from_json(value: &serde_json::Value) -> Result<Self> {
        let object = value
            .as_object()
            .ok_or_else(|| ObservatoryError::invalid("build metadata must be a JSON object"))?;
        let mut entries = BTreeMap::new();
        for (key, value) in object {
            let value = value.as_str().ok_or_else(|| {
                ObservatoryError::invalid(format!("metadata `{key}` is not a string"))
            })?;
            entries.insert(key.clone(), value.to_string());
        }
        Ok(BuildMetadata { entries })
    }
}

/// A dependency recorded in build metadata under a `dep:<name>` key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DependencyEntry {
    /// Dependency name taken from the key, verbatim.
    pub name: String,
    /// Version string taken from the value, or `null` when the value was empty.
    pub version: Option<String>,
    /// Optional SPDX license expression from `dep:<name>:license`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub license_expression: Option<String>,
}

/// The outcome of comparing dependency metadata across two artifacts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DependencyComparisonState {
    /// At least one artifact has no dependency metadata to compare.
    Unavailable,
    /// Both artifacts record identical dependency entries.
    Match,
    /// The recorded dependency entries differ.
    Mismatch,
}

/// A single differing dependency entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DependencyDifference {
    /// Dependency name.
    pub name: String,
    /// Version on the left, if present.
    pub left: Option<String>,
    /// Version on the right, if present.
    pub right: Option<String>,
    /// License difference, when the dependency version is unchanged but its
    /// license metadata differs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub license_expression: Option<LicenseExpressionDifference>,
}

/// License expressions recorded on each side of a dependency comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LicenseExpressionDifference {
    pub left: Option<String>,
    pub right: Option<String>,
}

/// The comparison of dependency metadata from two builds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DependencyComparison {
    /// Comparison state.
    pub state: DependencyComparisonState,
    /// Number of dependencies compared (union of both name sets).
    pub compared_dependencies: usize,
    /// Differences, sorted by dependency name.
    pub differences: Vec<DependencyDifference>,
    /// Human-readable explanation.
    pub detail: String,
}

/// Dependency metadata for an artifact and its comparison with a reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DependencyReport {
    /// `dep:` entries from the artifact, or `null` when none were recorded.
    pub dependencies: Option<Vec<DependencyEntry>>,
    /// Comparison with a reference artifact, if one was supplied.
    pub comparison: DependencyComparison,
}

/// A single differing metadata key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MetadataDifference {
    /// The key.
    pub key: String,
    /// Value on the left, if present.
    pub left: Option<String>,
    /// Value on the right, if present.
    pub right: Option<String>,
}

/// A Soroban SDK version parsed conservatively into semantic components.
///
/// Only `major.minor.patch` with optional `-pre-release` and `+build` / `#revision`
/// suffixes is accepted; anything else is reported as unparsable rather than
/// guessed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ParsedSdkVersion {
    /// Major version.
    pub major: u64,
    /// Minor version.
    pub minor: u64,
    /// Patch version.
    pub patch: u64,
    /// Pre-release identifiers, without the leading `-`.
    pub pre_release: Option<String>,
    /// Build or revision metadata, without the leading `+` or `#`.
    pub build: Option<String>,
}

/// Parse a Soroban SDK version string, or return `None` when it is not a
/// conservative `major.minor.patch` version with optional suffixes.
#[must_use]
pub fn parse_sdk_version(raw: &str) -> Option<ParsedSdkVersion> {
    if raw.is_empty() || raw.trim() != raw {
        return None;
    }
    let build_separator = raw.find(['+', '#']);
    let (core_and_pre, build) = match build_separator {
        Some(index) => {
            let suffix = &raw[index + 1..];
            if !valid_identifiers(suffix) || suffix.contains(['+', '#']) {
                return None;
            }
            (&raw[..index], Some(suffix.to_string()))
        }
        None => (raw, None),
    };
    let (core, pre_release) = match core_and_pre.split_once('-') {
        Some((core, suffix)) => {
            if !valid_identifiers(suffix) {
                return None;
            }
            (core, Some(suffix.to_string()))
        }
        None => (core_and_pre, None),
    };
    let mut parts = core.split('.');
    let major = parse_version_number(parts.next()?)?;
    let minor = parse_version_number(parts.next()?)?;
    let patch = parse_version_number(parts.next()?)?;
    if parts.next().is_some() {
        return None;
    }
    Some(ParsedSdkVersion {
        major,
        minor,
        patch,
        pre_release,
        build,
    })
}

fn parse_version_number(part: &str) -> Option<u64> {
    if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    if part.len() > 1 && part.starts_with('0') {
        return None;
    }
    part.parse().ok()
}

fn valid_identifiers(suffix: &str) -> bool {
    !suffix.is_empty()
        && suffix.split('.').all(|identifier| {
            !identifier.is_empty()
                && identifier
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

/// How two SDK versions differ, classified by semantic version components.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SdkVersionClassification {
    /// Raw version strings are identical and both parse.
    Equal,
    /// Same `major.minor.patch` and pre-release; only build/revision differs.
    Build,
    /// Same `major.minor.patch`; pre-release identifiers differ.
    PreRelease,
    /// Same major and minor; patch differs.
    Patch,
    /// Same major; minor differs.
    Minor,
    /// Major differs.
    Major,
    /// A version is missing or did not parse conservatively.
    Unknown,
}

/// The highest SDK version difference accepted as compatible.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SdkCompatibilityPolicy {
    /// Only byte-identical SDK version strings are compatible (default).
    Exact,
    /// Patch, pre-release, and build differences with the same major/minor.
    Patch,
    /// Minor differences with the same major are also compatible.
    Minor,
    /// Any parsed difference is compatible; unknown versions never are.
    Major,
}

impl SdkCompatibilityPolicy {
    /// Whether `classification` is accepted under this policy.
    #[must_use]
    pub fn accepts(self, classification: SdkVersionClassification) -> bool {
        use SdkVersionClassification::{Build, Equal, Minor, Patch, PreRelease, Unknown};
        match self {
            Self::Exact => classification == Equal,
            Self::Patch => matches!(classification, Equal | Build | PreRelease | Patch),
            Self::Minor => matches!(classification, Equal | Build | PreRelease | Patch | Minor),
            Self::Major => !matches!(classification, Unknown),
        }
    }
}

/// Semantic comparison of the `rssdkver` values recorded by two builds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SdkVersionComparison {
    /// Raw left `rssdkver` value, preserved verbatim.
    pub left: Option<String>,
    /// Raw right `rssdkver` value, preserved verbatim.
    pub right: Option<String>,
    /// Parsed left version, or `null` when missing or unparsable.
    pub left_parsed: Option<ParsedSdkVersion>,
    /// Parsed right version, or `null` when missing or unparsable.
    pub right_parsed: Option<ParsedSdkVersion>,
    /// Difference classification.
    pub classification: SdkVersionClassification,
    /// Whether both parsed versions share a major component.
    pub same_major: Option<bool>,
    /// Whether both parsed versions share major and minor components.
    pub same_minor: Option<bool>,
    /// Policy applied to decide `compatible`.
    pub policy: SdkCompatibilityPolicy,
    /// Whether the difference is accepted under `policy`.
    pub compatible: bool,
    /// Human-readable explanation.
    pub detail: String,
}

/// Compare two optional SDK version strings under a compatibility policy.
#[must_use]
pub fn compare_sdk_versions(
    left: Option<&str>,
    right: Option<&str>,
    policy: SdkCompatibilityPolicy,
) -> SdkVersionComparison {
    let left_parsed = left.and_then(parse_sdk_version);
    let right_parsed = right.and_then(parse_sdk_version);
    let classification = match (left, right, &left_parsed, &right_parsed) {
        (Some(left), Some(right), Some(left_version), Some(right_version)) => {
            if left == right {
                SdkVersionClassification::Equal
            } else if left_version.major != right_version.major {
                SdkVersionClassification::Major
            } else if left_version.minor != right_version.minor {
                SdkVersionClassification::Minor
            } else if left_version.patch != right_version.patch {
                SdkVersionClassification::Patch
            } else if left_version.pre_release != right_version.pre_release {
                SdkVersionClassification::PreRelease
            } else {
                SdkVersionClassification::Build
            }
        }
        _ => SdkVersionClassification::Unknown,
    };
    let (same_major, same_minor) = match (&left_parsed, &right_parsed) {
        (Some(left), Some(right)) => (
            Some(left.major == right.major),
            Some(left.major == right.major && left.minor == right.minor),
        ),
        _ => (None, None),
    };
    let detail = match classification {
        SdkVersionClassification::Equal => "SDK versions are identical",
        SdkVersionClassification::Build => {
            "SDK versions share major.minor.patch; only build metadata differs"
        }
        SdkVersionClassification::PreRelease => {
            "SDK versions share major.minor.patch; pre-release identifiers differ"
        }
        SdkVersionClassification::Patch => {
            "SDK versions differ in patch only (same major and minor)"
        }
        SdkVersionClassification::Minor => "SDK versions differ in minor (same major)",
        SdkVersionClassification::Major => "SDK versions differ in major",
        SdkVersionClassification::Unknown => {
            "SDK version difference is unknown because a version is missing or unparsable"
        }
    };
    SdkVersionComparison {
        left: left.map(str::to_string),
        right: right.map(str::to_string),
        left_parsed,
        right_parsed,
        classification,
        same_major,
        same_minor,
        policy,
        compatible: policy.accepts(classification),
        detail: detail.to_string(),
    }
}

/// The comparison of two build metadata documents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MetadataComparison {
    /// Whether the two documents are identical.
    pub equal: bool,
    /// Number of keys compared (union of both key sets).
    pub compared_keys: usize,
    /// Differences, sorted by key.
    pub differences: Vec<MetadataDifference>,
    /// Semantic comparison of `rssdkver`, present when either document records it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sdk_version: Option<SdkVersionComparison>,
}

/// Whether embedded metadata was compared against a reference artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MetadataComparisonState {
    /// No reference artifact was supplied.
    NotCompared,
    /// Embedded environment and build metadata match the reference.
    Match,
    /// At least one embedded metadata value differs from the reference.
    Mismatch,
}

/// The comparison portion of a reproducibility report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReproducibilityComparison {
    /// Comparison state.
    pub state: MetadataComparisonState,
    /// Whether `contractenvmetav0` matches, when a reference was supplied.
    pub env_meta_equal: Option<bool>,
    /// Build metadata comparison, when both artifacts carry it.
    pub build_metadata: Option<MetadataComparison>,
    /// Human-readable explanation.
    pub detail: String,
}

/// What is known about a build artifact's reproducibility.
///
/// This report never claims source reproducibility: no build is performed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReproducibilityReport {
    /// Parsed `contractenvmetav0`, if present.
    pub env_meta: Option<EnvMeta>,
    /// Parsed `contractmetav0`, if present.
    pub build_metadata: Option<BuildMetadata>,
    /// Comparison against a reference artifact, if one was supplied.
    pub comparison: ReproducibilityComparison,
    /// Always `not_performed`; source is never rebuilt.
    pub source_reproduction: String,
}

/// The format identifier emitted by [`sbom`].
///
/// This is a minimal, honest document, not SPDX or CycloneDX.
pub const SBOM_FORMAT: &str = "observatory-sbom/1";

/// A hash of the SBOM component.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SbomHash {
    /// Hash algorithm name.
    pub algorithm: String,
    /// Hash value, lowercase hexadecimal.
    pub value: String,
}

/// The component described by a minimal SBOM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SbomComponent {
    /// Component name from the `name` metadata key, or `null` when absent.
    pub name: Option<String>,
    /// Component version from the `version` metadata key, or `null` when absent.
    pub version: Option<String>,
    /// Hashes computed from the artifact bytes.
    pub hashes: Vec<SbomHash>,
}

/// A minimal software bill of materials for one artifact.
///
/// Every field is derived from the artifact bytes or from build metadata that
/// the artifact actually carries. Fields that could not be determined are
/// `null` and listed in [`Sbom::unavailable`]; nothing is inferred.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Sbom {
    /// Format identifier; see [`SBOM_FORMAT`].
    pub format: String,
    /// Component identity and hashes.
    pub component: SbomComponent,
    /// `dep:` entries, or `null` when none were recorded.
    pub dependencies: Option<Vec<DependencyEntry>>,
    /// Field paths that could not be determined from the artifact.
    pub unavailable: Vec<String>,
}

/// Build a minimal SBOM from artifact bytes and embedded build metadata.
///
/// `component.name` and `component.version` use the `name` and `version`
/// metadata keys when present. Those keys are not an upstream Stellar
/// standard, so their absence is reported as `null` and in `unavailable`
/// rather than guessed. Dependency data comes only from `dep:` keys.
pub fn sbom(wasm: &[u8]) -> Result<Sbom> {
    let metadata = parse_build_metadata(wasm)?;
    let name = metadata
        .as_ref()
        .and_then(|metadata| metadata.get(BuildMetadata::NAME_KEY))
        .map(str::to_string);
    let version = metadata
        .as_ref()
        .and_then(|metadata| metadata.get(BuildMetadata::VERSION_KEY))
        .map(str::to_string);
    let dependencies = metadata.as_ref().and_then(BuildMetadata::dependencies);

    let mut unavailable = Vec::new();
    if name.is_none() {
        unavailable.push("component.name".to_string());
    }
    if version.is_none() {
        unavailable.push("component.version".to_string());
    }
    if dependencies.is_none() {
        unavailable.push("dependencies".to_string());
    }

    Ok(Sbom {
        format: SBOM_FORMAT.to_string(),
        component: SbomComponent {
            name,
            version,
            hashes: vec![SbomHash {
                algorithm: "sha256".to_string(),
                value: observatory_wasm::artifact_fingerprint(wasm),
            }],
        },
        dependencies,
        unavailable,
    })
}

/// CycloneDX specification version emitted by [`cyclonedx_sbom`].
pub const CYCLONEDX_SPEC_VERSION: &str = "1.5";

/// A CycloneDX 1.5 JSON document rendered from the minimal SBOM data.
///
/// Every field is derived deterministically from the artifact bytes and its
/// embedded metadata. No wall-clock timestamp is emitted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CycloneDxSbom {
    /// Always `CycloneDX`.
    #[serde(rename = "bomFormat")]
    pub bom_format: String,
    /// Always `1.5`; see [`CYCLONEDX_SPEC_VERSION`].
    #[serde(rename = "specVersion")]
    pub spec_version: String,
    /// Document version; always `1`.
    pub version: u32,
    /// Artifact metadata.
    pub metadata: CycloneDxMetadata,
    /// One component per recorded dependency, sorted by name.
    pub components: Vec<CycloneDxComponent>,
}

/// CycloneDX metadata section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CycloneDxMetadata {
    /// Tool that generated the document.
    pub tools: Vec<CycloneDxTool>,
    /// The artifact described by the document.
    pub component: CycloneDxComponent,
}

/// A CycloneDX tool entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CycloneDxTool {
    /// Tool vendor.
    pub vendor: String,
    /// Tool name.
    pub name: String,
    /// Tool version.
    pub version: String,
}

/// A CycloneDX component entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CycloneDxComponent {
    /// Component type (`application` or `library`).
    #[serde(rename = "type")]
    pub component_type: String,
    /// Component name.
    pub name: String,
    /// Component version, when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Package URL, when derivable from the name and version.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub purl: Option<String>,
    /// Available hashes for the component.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub hashes: Vec<CycloneDxHash>,
}

/// A CycloneDX hash entry (`alg` uses the CycloneDX algorithm name).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CycloneDxHash {
    /// CycloneDX hash algorithm name.
    pub alg: String,
    /// Lowercase hexadecimal digest.
    pub content: String,
}

/// Build a CycloneDX 1.5 document from artifact bytes and embedded metadata.
///
/// The dependency set matches [`sbom`]; the artifact hash is mapped to
/// `metadata.component.hashes` and each dependency becomes a `library`
/// component with a `pkg:cargo/...` purl when its version is known.
pub fn cyclonedx_sbom(wasm: &[u8]) -> Result<CycloneDxSbom> {
    let sbom = sbom(wasm)?;
    Ok(cyclonedx_from_sbom(&sbom))
}

/// Render a CycloneDX 1.5 document from an existing minimal [`Sbom`].
#[must_use]
pub fn cyclonedx_from_sbom(sbom: &Sbom) -> CycloneDxSbom {
    let hashes = sbom
        .component
        .hashes
        .iter()
        .map(|hash| CycloneDxHash {
            alg: match hash.algorithm.as_str() {
                "sha256" => "SHA-256".to_string(),
                other => other.to_string(),
            },
            content: hash.value.clone(),
        })
        .collect();
    let metadata_component = CycloneDxComponent {
        component_type: "application".to_string(),
        name: sbom
            .component
            .name
            .clone()
            .unwrap_or_else(|| "contract".to_string()),
        version: sbom.component.version.clone(),
        purl: None,
        hashes,
    };
    let components = sbom
        .dependencies
        .iter()
        .flatten()
        .map(|dependency| {
            let purl = match &dependency.version {
                Some(version) => Some(format!("pkg:cargo/{}@{version}", dependency.name)),
                None => Some(format!("pkg:cargo/{}", dependency.name)),
            };
            CycloneDxComponent {
                component_type: "library".to_string(),
                name: dependency.name.clone(),
                version: dependency.version.clone(),
                purl,
                hashes: Vec::new(),
            }
        })
        .collect();
    CycloneDxSbom {
        bom_format: "CycloneDX".to_string(),
        spec_version: CYCLONEDX_SPEC_VERSION.to_string(),
        version: 1,
        metadata: CycloneDxMetadata {
            tools: vec![CycloneDxTool {
                vendor: "Tech-Cred".to_string(),
                name: observatory_core::TOOL_NAME.to_string(),
                version: env!("CARGO_PKG_VERSION").to_string(),
            }],
            component: metadata_component,
        },
        components,
    }
}

/// Build a reproducibility report from embedded metadata.
///
/// When `reference` is supplied, both artifacts' metadata is compared. The
/// result describes metadata equality only, never source-level reproducibility.
pub fn reproducibility_report(
    wasm: &[u8],
    reference: Option<&[u8]>,
) -> Result<ReproducibilityReport> {
    let env_meta = parse_env_meta(wasm)?;
    let build_metadata = parse_build_metadata(wasm)?;

    let comparison = match reference {
        None => ReproducibilityComparison {
            state: MetadataComparisonState::NotCompared,
            env_meta_equal: None,
            build_metadata: None,
            detail: "no reference artifact supplied; metadata comparison was not performed"
                .to_string(),
        },
        Some(reference) => {
            let reference_env = parse_env_meta(reference)?;
            let reference_build = parse_build_metadata(reference)?;
            let env_meta_equal = env_meta == reference_env;
            let (build_metadata, build_equal) = match (&build_metadata, &reference_build) {
                (Some(left), Some(right)) => {
                    let comparison = compare_build_metadata(left, right);
                    let equal = comparison.equal;
                    (Some(comparison), equal)
                }
                (None, None) => (None, true),
                _ => (None, false),
            };
            let equal = env_meta_equal && build_equal;
            ReproducibilityComparison {
                state: if equal {
                    MetadataComparisonState::Match
                } else {
                    MetadataComparisonState::Mismatch
                },
                env_meta_equal: Some(env_meta_equal),
                build_metadata,
                detail: if equal {
                    "embedded environment and build metadata match the reference artifact"
                        .to_string()
                } else {
                    "embedded environment or build metadata differs from the reference artifact"
                        .to_string()
                },
            }
        }
    };

    Ok(ReproducibilityReport {
        env_meta,
        build_metadata,
        comparison,
        source_reproduction: "not_performed".to_string(),
    })
}

/// Compare two build metadata documents with the default exact SDK policy.
#[must_use]
pub fn compare_build_metadata(left: &BuildMetadata, right: &BuildMetadata) -> MetadataComparison {
    compare_build_metadata_with_policy(left, right, SdkCompatibilityPolicy::Exact)
}

/// Compare two build metadata documents and classify `rssdkver` differences
/// under `policy`.
///
/// `equal` remains raw equality of every metadata value; `sdk_version` adds the
/// semantic classification and compatibility verdict without changing it.
#[must_use]
pub fn compare_build_metadata_with_policy(
    left: &BuildMetadata,
    right: &BuildMetadata,
    policy: SdkCompatibilityPolicy,
) -> MetadataComparison {
    let mut keys: Vec<&String> = left.entries.keys().chain(right.entries.keys()).collect();
    keys.sort();
    keys.dedup();
    let mut differences = Vec::new();
    for key in &keys {
        let l = left.entries.get(*key);
        let r = right.entries.get(*key);
        if l != r {
            differences.push(MetadataDifference {
                key: (*key).clone(),
                left: l.cloned(),
                right: r.cloned(),
            });
        }
    }
    let left_sdk = left.sdk();
    let right_sdk = right.sdk();
    let sdk_version = (left_sdk.is_some() || right_sdk.is_some())
        .then(|| compare_sdk_versions(left_sdk, right_sdk, policy));
    MetadataComparison {
        equal: differences.is_empty(),
        compared_keys: keys.len(),
        differences,
        sdk_version,
    }
}

/// Compare dependency metadata from two builds.
///
/// Differences are sorted by dependency name. When either build records no
/// dependency metadata, the result is [`DependencyComparisonState::Unavailable`]
/// rather than an empty difference list, because absence cannot be compared.
#[must_use]
pub fn compare_dependencies(left: &BuildMetadata, right: &BuildMetadata) -> DependencyComparison {
    let (Some(left), Some(right)) = (left.dependencies(), right.dependencies()) else {
        return unavailable_dependency_comparison(
            "dependency metadata is missing from one or both artifacts; dependency comparison was not performed",
        );
    };

    let mut names: Vec<&str> = left
        .iter()
        .chain(right.iter())
        .map(|dependency| dependency.name.as_str())
        .collect();
    names.sort_unstable();
    names.dedup();

    let mut differences = Vec::new();
    for name in &names {
        let left_dependency = find_dependency(&left, name);
        let right_dependency = find_dependency(&right, name);
        let l = left_dependency.and_then(|dependency| dependency.version.as_ref());
        let r = right_dependency.and_then(|dependency| dependency.version.as_ref());
        let left_license =
            left_dependency.and_then(|dependency| dependency.license_expression.as_ref());
        let right_license =
            right_dependency.and_then(|dependency| dependency.license_expression.as_ref());
        if l != r || left_license != right_license {
            differences.push(DependencyDifference {
                name: (*name).to_string(),
                left: l.cloned(),
                right: r.cloned(),
                license_expression: (left_license != right_license).then(|| {
                    LicenseExpressionDifference {
                        left: left_license.cloned(),
                        right: right_license.cloned(),
                    }
                }),
            });
        }
    }

    let state = if differences.is_empty() {
        DependencyComparisonState::Match
    } else {
        DependencyComparisonState::Mismatch
    };
    DependencyComparison {
        state,
        compared_dependencies: names.len(),
        differences,
        detail: match state {
            DependencyComparisonState::Match => {
                "dependency metadata matches the reference artifact".to_string()
            }
            DependencyComparisonState::Mismatch => {
                "dependency metadata differs from the reference artifact".to_string()
            }
            DependencyComparisonState::Unavailable => unreachable!(),
        },
    }
}

fn find_dependency<'a>(
    dependencies: &'a [DependencyEntry],
    name: &str,
) -> Option<&'a DependencyEntry> {
    dependencies
        .iter()
        .find(|dependency| dependency.name == name)
}

fn unavailable_dependency_comparison(detail: &str) -> DependencyComparison {
    DependencyComparison {
        state: DependencyComparisonState::Unavailable,
        compared_dependencies: 0,
        differences: Vec::new(),
        detail: detail.to_string(),
    }
}

/// Build a dependency report from embedded metadata.
///
/// When `reference` is supplied, both artifacts' `dep:` entries are compared.
pub fn dependency_report(wasm: &[u8], reference: Option<&[u8]>) -> Result<DependencyReport> {
    let metadata = parse_build_metadata(wasm)?;
    let dependencies = metadata.as_ref().and_then(BuildMetadata::dependencies);
    let comparison = match (metadata.as_ref(), reference) {
        (_, None) => unavailable_dependency_comparison(
            "no reference artifact supplied; dependency comparison was not performed",
        ),
        (None, Some(_)) => unavailable_dependency_comparison(
            "this artifact has no build metadata; dependency comparison was not performed",
        ),
        (Some(left), Some(reference)) => match parse_build_metadata(reference)? {
            Some(right) => compare_dependencies(left, &right),
            None => unavailable_dependency_comparison(
                "the reference artifact has no build metadata; dependency comparison was not performed",
            ),
        },
    };
    Ok(DependencyReport {
        dependencies,
        comparison,
    })
}

/// Parse `contractenvmetav0` from a WASM artifact, if present.
pub fn parse_env_meta(wasm: &[u8]) -> Result<Option<EnvMeta>> {
    let Some(section) = observatory_wasm::extract_custom_section(
        wasm,
        observatory_wasm::CONTRACT_ENV_META_SECTION,
    )?
    else {
        return Ok(None);
    };
    let entries: Vec<ScEnvMetaEntry> = parse_stream(&section)?;
    if let Some(ScEnvMetaEntry::ScEnvMetaKindInterfaceVersion(version)) = entries.into_iter().next()
    {
        return Ok(Some(EnvMeta {
            protocol: version.protocol,
            pre_release: version.pre_release,
        }));
    }
    Ok(None)
}

/// Parse `contractmetav0` from a WASM artifact, if present.
pub fn parse_build_metadata(wasm: &[u8]) -> Result<Option<BuildMetadata>> {
    let Some(section) =
        observatory_wasm::extract_custom_section(wasm, observatory_wasm::CONTRACT_META_SECTION)?
    else {
        return Ok(None);
    };
    let entries: Vec<ScMetaEntry> = parse_stream(&section)?;
    let mut metadata = BuildMetadata::default();
    for entry in entries {
        let ScMetaEntry::ScMetaV0(ScMetaV0 { key, val }) = entry;
        metadata.entries.insert(key.to_string(), val.to_string());
    }
    Ok(Some(metadata))
}

/// Verify a local artifact against a deployed contract by executable hash.
pub fn verify_local_vs_deployed<T: Transport>(
    local_wasm: &[u8],
    client: &RpcClient<T>,
    contract_id: &str,
    network: &str,
) -> Result<VerificationResult> {
    let local_hash = observatory_wasm::artifact_fingerprint(local_wasm);
    let deployment = observatory_deployment::inspect(client, contract_id)?;

    let (status, detail) = match (deployment.found, deployment.wasm_hash.clone()) {
        (false, _) => (
            VerificationStatus::InsufficientData,
            "no contract instance entry was returned for the contract id".to_string(),
        ),
        (true, None) => (
            VerificationStatus::InsufficientData,
            "the deployed contract is not WASM-backed, so there is no hash to compare".to_string(),
        ),
        (true, Some(deployed)) if deployed == local_hash => (
            VerificationStatus::Match,
            "local artifact hash matches the deployed executable hash".to_string(),
        ),
        (true, Some(deployed)) => (
            VerificationStatus::Mismatch,
            format!("local artifact hash does not match the deployed hash {deployed}"),
        ),
    };

    Ok(VerificationResult {
        status,
        contract_id: contract_id.to_string(),
        network: network.to_string(),
        local_wasm_hash: local_hash,
        deployed_wasm_hash: deployment.wasm_hash,
        detail,
        artifact: None,
    })
}

/// Maximum recursion depth used by [`discover_wasm_artifacts`] when no explicit
/// limit is supplied, and the largest explicit limit accepted.
pub const MAX_DISCOVERY_DEPTH: usize = 32;
/// Maximum number of artifacts one recursive discovery returns.
pub const MAX_DISCOVERED_ARTIFACTS: usize = 10_000;
const IGNORED_DISCOVERY_DIRECTORIES: &[&str] = &["node_modules", "target"];

/// Recursively discover `.wasm` files beneath `root` in lexicographic order.
///
/// Rules: only regular files with a case-insensitive `.wasm` extension count;
/// hidden directories (leading `.`) and `target`/`node_modules` are skipped;
/// symlinks are never followed; traversal depth is bounded by `max_depth`
/// (0 inspects only `root`, the default is [`MAX_DISCOVERY_DEPTH`]) and the
/// result count by [`MAX_DISCOVERED_ARTIFACTS`]. A missing, non-directory, or
/// unreadable root is a validation error; an empty result is returned to the
/// caller to reject.
pub fn discover_wasm_artifacts(root: &Path, max_depth: Option<usize>) -> Result<Vec<PathBuf>> {
    let metadata = std::fs::metadata(root).map_err(|error| {
        ObservatoryError::invalid(format!(
            "cannot read recursive directory `{}`: {error}",
            root.display()
        ))
    })?;
    if !metadata.is_dir() {
        return Err(ObservatoryError::invalid(format!(
            "recursive path `{}` is not a directory",
            root.display()
        )));
    }
    let limit = max_depth
        .unwrap_or(MAX_DISCOVERY_DEPTH)
        .min(MAX_DISCOVERY_DEPTH);
    let mut artifacts = Vec::new();
    let mut pending = vec![(root.to_path_buf(), 0usize)];
    while let Some((directory, depth)) = pending.pop() {
        let entries = std::fs::read_dir(&directory).map_err(|error| {
            ObservatoryError::invalid(format!(
                "cannot read directory `{}`: {error}",
                directory.display()
            ))
        })?;
        for entry in entries {
            let entry = entry.map_err(|error| {
                ObservatoryError::invalid(format!(
                    "cannot read directory entry in `{}`: {error}",
                    directory.display()
                ))
            })?;
            let file_type = entry.file_type().map_err(|error| {
                ObservatoryError::invalid(format!(
                    "cannot inspect `{}`: {error}",
                    entry.path().display()
                ))
            })?;
            if file_type.is_symlink() {
                continue;
            }
            let path = entry.path();
            if file_type.is_dir() {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if name.starts_with('.') || IGNORED_DISCOVERY_DIRECTORIES.contains(&name.as_ref()) {
                    continue;
                }
                if depth < limit {
                    pending.push((path, depth + 1));
                }
            } else if file_type.is_file()
                && path
                    .extension()
                    .and_then(|extension| extension.to_str())
                    .is_some_and(|extension| extension.eq_ignore_ascii_case("wasm"))
            {
                artifacts.push(path);
                if artifacts.len() > MAX_DISCOVERED_ARTIFACTS {
                    return Err(ObservatoryError::invalid(format!(
                        "recursive discovery exceeded the {MAX_DISCOVERED_ARTIFACTS} artifact limit"
                    )));
                }
            }
        }
    }
    artifacts.sort();
    Ok(artifacts)
}

/// Aggregate counts for a batch verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Default)]
pub struct BatchSummary {
    /// Number of artifacts verified.
    pub total: usize,
    /// Artifacts whose hashes matched.
    pub matched: usize,
    /// Artifacts whose hashes did not match.
    pub mismatched: usize,
    /// Artifacts with insufficient data.
    pub insufficient_data: usize,
    /// Artifacts whose verification could not be completed.
    pub errors: usize,
}

/// The summarized result of verifying several artifacts in one run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BatchVerification {
    /// Per-artifact results, in manifest order.
    pub results: Vec<VerificationResult>,
    /// Aggregate counts.
    pub summary: BatchSummary,
}

impl BatchVerification {
    /// Summarize per-artifact results.
    #[must_use]
    pub fn from_results(results: Vec<VerificationResult>) -> Self {
        let mut summary = BatchSummary {
            total: results.len(),
            ..BatchSummary::default()
        };
        for result in &results {
            match result.status {
                VerificationStatus::Match => summary.matched += 1,
                VerificationStatus::Mismatch => summary.mismatched += 1,
                VerificationStatus::InsufficientData => summary.insufficient_data += 1,
                VerificationStatus::Error => summary.errors += 1,
            }
        }
        BatchVerification { results, summary }
    }

    /// The aggregate status: errors dominate, then mismatches, then missing data.
    #[must_use]
    pub fn status(&self) -> VerificationStatus {
        if self.summary.errors > 0 {
            VerificationStatus::Error
        } else if self.summary.mismatched > 0 {
            VerificationStatus::Mismatch
        } else if self.summary.insufficient_data > 0 {
            VerificationStatus::InsufficientData
        } else {
            VerificationStatus::Match
        }
    }
}

/// Maximum number of characters placed in a JUnit XML attribute.
///
/// Longer messages are truncated in attributes (and kept in full in the element
/// body) so a runaway error cannot produce an unbounded XML attribute.
const JUNIT_ATTRIBUTE_CHAR_LIMIT: usize = 256;

/// Escape `input` for an XML attribute and bound the escaped length.
///
/// Entities are never split; when the escaped text exceeds `limit` characters,
/// it is cut at an entity boundary and suffixed with `...`.
fn bounded_xml_attr(input: &str, limit: usize) -> String {
    let escaped = escape_xml(input);
    if escaped.chars().count() <= limit {
        return escaped;
    }
    let mut out = String::new();
    let mut used = 0usize;
    let mut chars = escaped.chars().peekable();
    while let Some(ch) = chars.next() {
        let mut piece = String::new();
        piece.push(ch);
        if ch == '&' {
            for next in chars.by_ref() {
                piece.push(next);
                if next == ';' {
                    break;
                }
            }
        }
        let piece_len = piece.chars().count();
        if used + piece_len + 3 > limit {
            break;
        }
        out.push_str(&piece);
        used += piece_len;
    }
    out.push_str("...");
    out
}

/// Escape text for use in XML element content or attribute values.
///
/// Escapes the five XML markup characters and replaces control characters that
/// are not legal in XML 1.0.
fn escape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\t' | '\n' | '\r' => out.push(ch),
            ch if (ch as u32) < 0x20 => out.push(' '),
            ch => out.push(ch),
        }
    }
    out
}

/// Render a [`BatchVerification`] as a JUnit XML document.
///
/// Mapping:
/// - `MATCH` → passing test case,
/// - `MISMATCH` → `<failure>`,
/// - `ERROR` → `<error>`,
/// - `INSUFFICIENT_DATA` → `<skipped>`.
///
/// Counts therefore match [`BatchSummary`]: `tests = total`,
/// `failures = mismatched`, `errors = errors`, `skipped = insufficient_data`.
#[must_use]
pub fn render_junit_xml(batch: &BatchVerification) -> String {
    use std::fmt::Write as _;

    let summary = &batch.summary;
    let mut out = String::new();
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    let _ = writeln!(
        out,
        "<testsuites tests=\"{}\" failures=\"{}\" errors=\"{}\" skipped=\"{}\">",
        summary.total, summary.mismatched, summary.errors, summary.insufficient_data
    );
    let _ = writeln!(
        out,
        "  <testsuite name=\"verify.batch\" tests=\"{}\" failures=\"{}\" errors=\"{}\" skipped=\"{}\">",
        summary.total, summary.mismatched, summary.errors, summary.insufficient_data
    );
    for result in &batch.results {
        let classname = escape_xml(&result.network);
        let name = escape_xml(&result.contract_id);
        match result.status {
            VerificationStatus::Match => {
                let _ = writeln!(
                    out,
                    "    <testcase classname=\"{classname}\" name=\"{name}\"/>"
                );
            }
            VerificationStatus::Mismatch
            | VerificationStatus::Error
            | VerificationStatus::InsufficientData => {
                let _ = writeln!(
                    out,
                    "    <testcase classname=\"{classname}\" name=\"{name}\">"
                );
                let message = bounded_xml_attr(&result.detail, JUNIT_ATTRIBUTE_CHAR_LIMIT);
                let body = escape_xml(&result.detail);
                match result.status {
                    VerificationStatus::Mismatch => {
                        let _ =
                            writeln!(out, "      <failure message=\"{message}\">{body}</failure>");
                    }
                    VerificationStatus::Error => {
                        let _ = writeln!(out, "      <error message=\"{message}\">{body}</error>");
                    }
                    VerificationStatus::InsufficientData => {
                        let _ = writeln!(out, "      <skipped message=\"{message}\"/>");
                    }
                    VerificationStatus::Match => unreachable!(),
                }
                out.push_str("    </testcase>\n");
            }
        }
    }
    out.push_str("  </testsuite>\n");
    out.push_str("</testsuites>\n");
    out
}

/// A source of deployed contract code, keyed by executable hash.
///
/// Live RPC fetching is blocked on issue #14; this trait keeps the interface
/// comparison independent of the transport so callers and tests can inject a
/// deterministic source. Implementations must never execute the returned code.
pub trait DeployedCodeSource {
    /// Return the deployed WASM for `wasm_hash`, or `None` when it is missing.
    fn deployed_wasm(&self, wasm_hash: &str) -> Result<Option<Vec<u8>>>;
}

impl<T: Transport> DeployedCodeSource for RpcClient<T> {
    fn deployed_wasm(&self, wasm_hash: &str) -> Result<Option<Vec<u8>>> {
        observatory_deployment::deployed_wasm(self, wasm_hash)
    }
}

/// Verification that separates artifact identity from interface identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InterfaceVerification {
    /// The hash-based artifact verification.
    pub artifact: VerificationResult,
    /// Whether the local and deployed interfaces are identical, when both are
    /// known.
    pub interface_match: Option<bool>,
    /// Canonical fingerprint of the local interface, when present.
    pub local_interface_sha256: Option<String>,
    /// Canonical fingerprint of the deployed interface, when present.
    pub deployed_interface_sha256: Option<String>,
    /// Interface diff with the local interface as the baseline, when both are
    /// known.
    pub diff: Option<InterfaceDiff>,
    /// Compatibility of the deployed interface against the local interface,
    /// when both are known.
    pub compatibility: Option<CompatibilityAssessment>,
    /// Consistency check between the deployed executable hash and the fetched
    /// deployed WASM bytes.
    pub executable_hash_check: observatory_deployment::ExecutableHashCheck,
    /// Always `not_performed`: this comparison never verifies source.
    pub source_verification: String,
    /// A human-readable explanation.
    pub detail: String,
}

/// Compare a local artifact's interface against the deployed contract's code.
///
/// This never claims source-level verification: it compares interface identity
/// (canonical fingerprints), separately from the artifact hash comparison.
pub fn verify_interface<T: Transport>(
    local_wasm: &[u8],
    client: &RpcClient<T>,
    contract_id: &str,
    network: &str,
) -> Result<InterfaceVerification> {
    let artifact = verify_local_vs_deployed(local_wasm, client, contract_id, network)?;
    verify_interface_with_source(local_wasm, artifact, client)
}

/// Like [`verify_interface`], also returning the canonical deployed interface
/// that was used for the comparison when the deployed code was fetched and
/// carried a contract specification.
pub fn verify_interface_with_deployed_code<T: Transport>(
    local_wasm: &[u8],
    client: &RpcClient<T>,
    contract_id: &str,
    network: &str,
) -> Result<(InterfaceVerification, Option<ContractInterface>)> {
    let artifact = verify_local_vs_deployed(local_wasm, client, contract_id, network)?;
    verify_interface_with_source_and_deployed(local_wasm, artifact, client)
}

/// Compare interfaces using an injected deployed-code source.
///
/// The artifact identity comes from `artifact`; the deployed interface is loaded
/// through `source` so the comparison can be tested without RPC.
pub fn verify_interface_with_source<S: DeployedCodeSource>(
    local_wasm: &[u8],
    artifact: VerificationResult,
    source: &S,
) -> Result<InterfaceVerification> {
    Ok(verify_interface_with_source_and_deployed(local_wasm, artifact, source)?.0)
}

/// Compare interfaces using an injected source and return the canonical
/// deployed interface used for the comparison, when one was available.
pub fn verify_interface_with_source_and_deployed<S: DeployedCodeSource>(
    local_wasm: &[u8],
    artifact: VerificationResult,
    source: &S,
) -> Result<(InterfaceVerification, Option<ContractInterface>)> {
    let (local_interface, local_spec_error) = extract_interface(local_wasm);
    let deployed_wasm = match &artifact.deployed_wasm_hash {
        Some(hash) => source.deployed_wasm(hash)?,
        None => None,
    };
    let executable_hash_check = observatory_deployment::check_executable_hash(
        artifact.deployed_wasm_hash.as_deref(),
        deployed_wasm.as_deref(),
    );
    let (deployed_interface, deployed_spec_error) = match deployed_wasm.as_deref() {
        Some(bytes) => extract_interface(bytes),
        None => (None, None),
    };

    let local_fingerprint = local_interface
        .as_ref()
        .map(ContractInterface::fingerprint)
        .transpose()?;
    let deployed_fingerprint = deployed_interface
        .as_ref()
        .map(ContractInterface::fingerprint)
        .transpose()?;

    let (interface_match, detail) = match (&local_spec_error, &deployed_spec_error) {
        (Some(local), Some(deployed)) => (
            None,
            format!(
                "local artifact contract specification is invalid: {local}; \
                 deployed contract specification is invalid: {deployed}"
            ),
        ),
        (Some(error), None) => (
            None,
            format!("local artifact contract specification is invalid: {error}"),
        ),
        (None, Some(error)) => (
            None,
            format!("deployed contract specification is invalid: {error}"),
        ),
        (None, None) => match (&local_fingerprint, &deployed_fingerprint) {
            (Some(local), Some(deployed)) if local == deployed => (
                Some(true),
                "local and deployed interfaces are identical".to_string(),
            ),
            (Some(_), Some(_)) => (
                Some(false),
                "local and deployed interfaces differ".to_string(),
            ),
            (None, _) => (
                None,
                "local artifact has no contract specification to compare".to_string(),
            ),
            (Some(_), None) => (
                None,
                "deployed code could not be fetched or has no contract specification".to_string(),
            ),
        },
    };

    let (interface_diff, compatibility) = match (&local_interface, &deployed_interface) {
        (Some(local), Some(deployed)) => (
            Some(diff(local, deployed)),
            Some(assess(local, deployed, CompatibilityPolicy::strict())),
        ),
        _ => (None, None),
    };

    Ok((
        InterfaceVerification {
            artifact,
            interface_match,
            local_interface_sha256: local_fingerprint,
            deployed_interface_sha256: deployed_fingerprint,
            diff: interface_diff,
            compatibility,
            executable_hash_check,
            source_verification: "not_performed".to_string(),
            detail,
        },
        deployed_interface,
    ))
}

/// Extract a contract interface, distinguishing an absent spec section from a
/// present-but-invalid one.
fn extract_interface(wasm: &[u8]) -> (Option<ContractInterface>, Option<String>) {
    match observatory_wasm::extract_custom_section(wasm, observatory_wasm::CONTRACT_SPEC_SECTION) {
        Ok(None) => (None, None),
        Ok(Some(section)) => match ContractInterface::from_spec_bytes(&section) {
            Ok(interface) => (Some(interface), None),
            Err(error) => (None, Some(error.to_string())),
        },
        Err(error) => (None, Some(error.to_string())),
    }
}

fn parse_stream<T: ReadXdr>(bytes: &[u8]) -> Result<Vec<T>> {
    let mut limited = Limited::new(Cursor::new(bytes), Limits::none());
    let mut entries = Vec::new();
    while (limited.inner.position() as usize) < bytes.len() {
        if entries.len() >= MAX_SPEC_ENTRIES {
            return Err(ObservatoryError::decode(
                "metadata stream exceeds the entry limit",
            ));
        }
        let entry = T::read_xdr(&mut limited).map_err(|error| {
            ObservatoryError::decode(format!("invalid metadata entry: {error}"))
        })?;
        entries.push(entry);
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use observatory_rpc::{Endpoint, MockTransport};
    use observatory_testutil::spec::spec_function;
    use observatory_testutil::{
        custom_section, minimal_module, module_with_custom_section, module_with_spec,
        CONTRACT_SPEC_SECTION,
    };
    use serde_json::json;
    use stellar_xdr::{
        ContractCodeCostInputs, ContractCodeEntry, ContractCodeEntryExt, ContractCodeEntryV1,
        ContractDataDurability, ContractDataEntry, ContractExecutable, ContractId, ExtensionPoint,
        Hash, LedgerEntryData, ScAddress, ScContractInstance, ScSpecTypeDef, ScVal, WriteXdr,
    };

    fn module_with_env_meta() -> Vec<u8> {
        let entry = ScEnvMetaEntry::ScEnvMetaKindInterfaceVersion(
            stellar_xdr::ScEnvMetaEntryInterfaceVersion {
                protocol: 22,
                pre_release: 0,
            },
        );
        let payload = entry.to_xdr(Limits::none()).unwrap();
        let mut module = minimal_module();
        module.extend(custom_section(
            observatory_wasm::CONTRACT_ENV_META_SECTION,
            &payload,
        ));
        module
    }

    fn module_with_build_meta() -> Vec<u8> {
        module_with_meta_entries(&[("rsver", "1.85.0"), ("rssdkver", "22.0.0")])
    }

    fn module_with_meta_entries(entries: &[(&str, &str)]) -> Vec<u8> {
        let mut payload = Vec::new();
        for (key, value) in entries {
            let entry = ScMetaEntry::ScMetaV0(ScMetaV0 {
                key: (*key).try_into().unwrap(),
                val: (*value).try_into().unwrap(),
            });
            payload.extend(entry.to_xdr(Limits::none()).unwrap());
        }
        let mut module = minimal_module();
        module.extend(custom_section(
            observatory_wasm::CONTRACT_META_SECTION,
            &payload,
        ));
        module
    }

    #[test]
    fn parses_env_meta() {
        let meta = parse_env_meta(&module_with_env_meta()).unwrap().unwrap();
        assert_eq!(meta.protocol, 22);
        assert_eq!(parse_env_meta(&minimal_module()).unwrap(), None);
    }

    #[test]
    fn parses_build_metadata() {
        let metadata = parse_build_metadata(&module_with_build_meta())
            .unwrap()
            .unwrap();
        assert_eq!(metadata.get("rsver"), Some("1.85.0"));
        assert_eq!(metadata.get("rssdkver"), Some("22.0.0"));
    }

    #[test]
    fn exposes_known_build_metadata_keys_and_preserves_unknown_ones() {
        let metadata = BuildMetadata::from_json(&json!({
            "rsver": "1.85.0",
            "rssdkver": "22.0.0",
            "target": "wasm32v1-none",
            "profile": "release",
            "custom_key": "kept"
        }))
        .unwrap();

        assert_eq!(metadata.compiler(), Some("1.85.0"));
        assert_eq!(metadata.sdk(), Some("22.0.0"));
        assert_eq!(metadata.target(), Some("wasm32v1-none"));
        assert_eq!(metadata.profile(), Some("release"));
        assert_eq!(metadata.get("custom_key"), Some("kept"));

        let round_tripped: BuildMetadata =
            serde_json::from_value(serde_json::to_value(&metadata).unwrap()).unwrap();
        assert_eq!(round_tripped, metadata);
        assert_eq!(round_tripped.get("custom_key"), Some("kept"));
    }

    #[test]
    fn missing_build_metadata_keys_are_none() {
        let metadata = BuildMetadata::from_json(&json!({ "custom_key": "only" })).unwrap();
        assert_eq!(metadata.compiler(), None);
        assert_eq!(metadata.sdk(), None);
        assert_eq!(metadata.target(), None);
        assert_eq!(metadata.profile(), None);
    }

    #[test]
    fn compares_build_metadata() {
        let a =
            BuildMetadata::from_json(&json!({ "rsver": "1.85.0", "profile": "release" })).unwrap();
        let b = BuildMetadata::from_json(&json!({ "rsver": "1.86.0" })).unwrap();
        let comparison = compare_build_metadata(&a, &b);
        assert!(!comparison.equal);
        assert_eq!(comparison.compared_keys, 2);
        assert_eq!(comparison.differences.len(), 2);

        let same = compare_build_metadata(&a, &a);
        assert!(same.equal);
        assert!(same.differences.is_empty());
    }

    #[test]
    fn parses_dependency_entries_and_preserves_other_keys() {
        let metadata = BuildMetadata::from_json(&json!({
            "dep:serde": "1.0.200",
            "dep:serde:license": "MIT OR Apache-2.0",
            "dep:soroban-sdk": "22.0.0#abc123",
            "dep:empty": "",
            "rsver": "1.85.0",
            "custom": "kept"
        }))
        .unwrap();

        let dependencies = metadata.dependencies().unwrap();
        assert_eq!(
            dependencies
                .iter()
                .map(|dependency| dependency.name.as_str())
                .collect::<Vec<_>>(),
            vec!["empty", "serde", "soroban-sdk"]
        );
        assert_eq!(dependencies[0].version, None);
        assert_eq!(dependencies[1].version.as_deref(), Some("1.0.200"));
        assert_eq!(
            dependencies[1].license_expression.as_deref(),
            Some("MIT OR Apache-2.0")
        );
        assert_eq!(dependencies[2].version.as_deref(), Some("22.0.0#abc123"));
        assert_eq!(metadata.get("rsver"), Some("1.85.0"));
        assert_eq!(metadata.get("custom"), Some("kept"));

        let without = BuildMetadata::from_json(&json!({ "rsver": "1.85.0" })).unwrap();
        assert!(without.dependencies().is_none());
    }

    #[test]
    fn compares_dependency_licenses_when_versions_are_unchanged() {
        let left = BuildMetadata::from_json(&json!({
            "dep:serde": "1.0.200",
            "dep:serde:license": "MIT"
        }))
        .unwrap();
        let right = BuildMetadata::from_json(&json!({
            "dep:serde": "1.0.200",
            "dep:serde:license": "Apache-2.0"
        }))
        .unwrap();

        let comparison = compare_dependencies(&left, &right);
        assert_eq!(comparison.state, DependencyComparisonState::Mismatch);
        assert_eq!(comparison.differences.len(), 1);
        let license = comparison.differences[0]
            .license_expression
            .as_ref()
            .unwrap();
        assert_eq!(license.left.as_deref(), Some("MIT"));
        assert_eq!(license.right.as_deref(), Some("Apache-2.0"));
    }

    #[test]
    fn compares_dependencies_deterministically() {
        let left = BuildMetadata::from_json(&json!({
            "dep:zeta": "1",
            "dep:alpha": "1",
            "dep:beta": "1"
        }))
        .unwrap();
        let right = BuildMetadata::from_json(&json!({
            "dep:zeta": "2",
            "dep:alpha": "1",
            "dep:beta": "2"
        }))
        .unwrap();

        let comparison = compare_dependencies(&left, &right);
        assert_eq!(comparison.state, DependencyComparisonState::Mismatch);
        assert_eq!(comparison.compared_dependencies, 3);
        assert_eq!(
            comparison
                .differences
                .iter()
                .map(|difference| difference.name.as_str())
                .collect::<Vec<_>>(),
            vec!["beta", "zeta"]
        );
        assert_eq!(comparison, compare_dependencies(&left, &right));

        let same = compare_dependencies(&left, &left);
        assert_eq!(same.state, DependencyComparisonState::Match);
        assert!(same.differences.is_empty());
    }

    #[test]
    fn dependency_comparison_is_unavailable_without_data() {
        let with = BuildMetadata::from_json(&json!({ "dep:serde": "1.0.200" })).unwrap();
        let without = BuildMetadata::from_json(&json!({ "rsver": "1.85.0" })).unwrap();

        let comparison = compare_dependencies(&with, &without);
        assert_eq!(comparison.state, DependencyComparisonState::Unavailable);
        assert_eq!(comparison.compared_dependencies, 0);
        assert!(comparison.differences.is_empty());

        let report = dependency_report(&minimal_module(), None).unwrap();
        assert!(report.dependencies.is_none());
        assert_eq!(
            report.comparison.state,
            DependencyComparisonState::Unavailable
        );
    }

    fn module_with_all_metadata() -> Vec<u8> {
        let mut module = module_with_build_meta();
        module.extend(
            module_with_env_meta()
                .into_iter()
                .skip(minimal_module().len()),
        );
        module
    }

    #[test]
    fn reproducibility_report_reports_without_claiming_source_reproduction() {
        let wasm = module_with_all_metadata();
        let report = reproducibility_report(&wasm, None).unwrap();
        assert_eq!(report.env_meta.map(|meta| meta.protocol), Some(22));
        assert_eq!(
            report
                .build_metadata
                .as_ref()
                .and_then(|metadata| metadata.get("rsver")),
            Some("1.85.0")
        );
        assert_eq!(
            report.comparison.state,
            MetadataComparisonState::NotCompared
        );
        assert_eq!(report.source_reproduction, "not_performed");
    }

    #[test]
    fn reproducibility_report_compares_a_reference_artifact() {
        let wasm = module_with_all_metadata();
        let matching = reproducibility_report(&wasm, Some(&wasm)).unwrap();
        assert_eq!(matching.comparison.state, MetadataComparisonState::Match);
        assert_eq!(matching.comparison.env_meta_equal, Some(true));
        assert_eq!(
            matching
                .comparison
                .build_metadata
                .as_ref()
                .map(|comparison| comparison.equal),
            Some(true)
        );

        let differing = reproducibility_report(&wasm, Some(&minimal_module())).unwrap();
        assert_eq!(
            differing.comparison.state,
            MetadataComparisonState::Mismatch
        );
        assert_eq!(differing.comparison.env_meta_equal, Some(false));
    }

    #[test]
    fn sbom_reports_identity_hashes_and_dependencies() {
        let wasm = module_with_meta_entries(&[
            ("name", "example-contract"),
            ("version", "1.2.3"),
            ("dep:soroban-sdk", "22.0.0"),
            ("custom", "kept"),
        ]);
        let sbom = sbom(&wasm).unwrap();
        assert_eq!(sbom.format, SBOM_FORMAT);
        assert_eq!(sbom.component.name.as_deref(), Some("example-contract"));
        assert_eq!(sbom.component.version.as_deref(), Some("1.2.3"));
        assert_eq!(
            sbom.component.hashes,
            vec![SbomHash {
                algorithm: "sha256".to_string(),
                value: observatory_wasm::artifact_fingerprint(&wasm),
            }]
        );
        assert_eq!(
            sbom.dependencies
                .as_ref()
                .map(|dependencies| dependencies[0].name.as_str()),
            Some("soroban-sdk")
        );
        assert!(sbom.unavailable.is_empty());

        let json = serde_json::to_string(&sbom).unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["component"]["hashes"][0]["algorithm"], "sha256");
        assert_eq!(
            value["component"]["hashes"][0]["value"],
            observatory_wasm::artifact_fingerprint(&wasm)
        );
    }

    #[test]
    fn sbom_marks_absent_data_as_unavailable() {
        let wasm = minimal_module();
        let sbom = sbom(&wasm).unwrap();
        assert_eq!(sbom.component.name, None);
        assert_eq!(sbom.component.version, None);
        assert_eq!(sbom.dependencies, None);
        assert_eq!(
            sbom.unavailable,
            vec!["component.name", "component.version", "dependencies"]
        );

        let json = serde_json::to_string(&sbom).unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert!(value["component"]["name"].is_null());
        assert!(value["dependencies"].is_null());
        assert_eq!(value["format"], SBOM_FORMAT);
    }

    #[test]
    fn cyclonedx_sbom_maps_dependencies_deterministically() {
        let wasm = module_with_meta_entries(&[
            ("name", "example-contract"),
            ("version", "1.2.3"),
            ("dep:soroban-sdk", "22.0.0"),
            ("dep:serde", "1.0.200"),
        ]);
        let document = cyclonedx_sbom(&wasm).unwrap();
        assert_eq!(document.bom_format, "CycloneDX");
        assert_eq!(document.spec_version, CYCLONEDX_SPEC_VERSION);
        assert_eq!(document.version, 1);
        assert_eq!(document.metadata.component.name, "example-contract");
        assert_eq!(
            document.metadata.component.version.as_deref(),
            Some("1.2.3")
        );
        assert_eq!(
            document.metadata.component.hashes,
            vec![CycloneDxHash {
                alg: "SHA-256".to_string(),
                content: observatory_wasm::artifact_fingerprint(&wasm),
            }]
        );

        let sbom = sbom(&wasm).unwrap();
        let dependencies = sbom.dependencies.clone().unwrap();
        let component_names: Vec<String> = document
            .components
            .iter()
            .map(|component| component.name.clone())
            .collect();
        assert_eq!(
            component_names,
            dependencies
                .iter()
                .map(|dependency| dependency.name.clone())
                .collect::<Vec<_>>()
        );
        assert_eq!(component_names, vec!["serde", "soroban-sdk"]);
        assert_eq!(
            document.components[0].purl.as_deref(),
            Some("pkg:cargo/serde@1.0.200")
        );

        let first = serde_json::to_string(&document).unwrap();
        let second = serde_json::to_string(&cyclonedx_sbom(&wasm).unwrap()).unwrap();
        assert_eq!(first, second);
        let value: serde_json::Value = serde_json::from_str(&first).unwrap();
        assert_eq!(value["bomFormat"], "CycloneDX");
        assert_eq!(value["specVersion"], "1.5");
        assert!(value.get("timestamp").is_none());
        assert!(value["metadata"].get("timestamp").is_none());
    }

    #[test]
    fn cyclonedx_sbom_handles_absent_data() {
        let wasm = minimal_module();
        let document = cyclonedx_sbom(&wasm).unwrap();
        assert_eq!(document.metadata.component.name, "contract");
        assert_eq!(document.metadata.component.version, None);
        assert!(document.components.is_empty());
    }

    fn sample_batch() -> BatchVerification {
        let result =
            |status: VerificationStatus, contract: &str, detail: &str| VerificationResult {
                status,
                contract_id: contract.to_string(),
                network: "testnet".to_string(),
                local_wasm_hash: "aa".repeat(32),
                deployed_wasm_hash: Some("bb".repeat(32)),
                detail: detail.to_string(),
                artifact: None,
            };
        BatchVerification::from_results(vec![
            result(VerificationStatus::Match, "Cmatch", "all good"),
            result(
                VerificationStatus::Mismatch,
                "C<&\"mismatch'\">",
                "expected <a> & \"b\" but got 'c'",
            ),
            result(VerificationStatus::Error, "Cerror", "rpc failed"),
            result(
                VerificationStatus::InsufficientData,
                "Cmissing",
                "no instance",
            ),
        ])
    }

    fn assert_well_formed_xml(xml: &str) {
        let mut stack: Vec<String> = Vec::new();
        let mut rest = xml;
        while let Some(start) = rest.find('<') {
            rest = &rest[start + 1..];
            if let Some(after_decl) = rest.strip_prefix('?') {
                let end = after_decl.find("?>").expect("declaration closed");
                rest = &after_decl[end + 2..];
                continue;
            }
            let end = rest.find('>').expect("tag closed");
            let tag = &rest[..end];
            rest = &rest[end + 1..];
            if let Some(name) = tag.strip_prefix('/') {
                let expected = stack.pop().expect("closing tag has opening");
                assert_eq!(expected, name.trim());
            } else if !tag.ends_with('/') {
                let body = tag.trim_end_matches('/').trim();
                let name = body
                    .split_whitespace()
                    .next()
                    .expect("tag has a name")
                    .to_string();
                stack.push(name);
            }
        }
        assert!(stack.is_empty(), "unclosed tags: {stack:?}");
    }

    #[test]
    fn junit_renderer_maps_statuses_and_counts() {
        let batch = sample_batch();
        let xml = render_junit_xml(&batch);
        assert!(xml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"));
        assert!(xml.contains("<testsuites tests=\"4\" failures=\"1\" errors=\"1\" skipped=\"1\">"));
        assert!(xml.contains(
            "<testsuite name=\"verify.batch\" tests=\"4\" failures=\"1\" errors=\"1\" skipped=\"1\">"
        ));
        assert!(xml.contains("<testcase classname=\"testnet\" name=\"Cmatch\"/>"));
        assert!(xml.contains("<failure message="));
        assert!(xml.contains("<error message="));
        assert!(xml.contains("<skipped message="));
        assert!(xml.contains("name=\"C&lt;&amp;&quot;mismatch&apos;&quot;&gt;\""));
        assert!(xml.contains("expected &lt;a&gt; &amp; &quot;b&quot; but got &apos;c&apos;"));
        assert!(!xml.contains("<a>"));
        assert_well_formed_xml(&xml);
    }

    #[test]
    fn junit_renderer_bounds_large_messages_in_attributes() {
        let result = VerificationResult {
            status: VerificationStatus::Mismatch,
            contract_id: "Clong".to_string(),
            network: "testnet".to_string(),
            local_wasm_hash: "aa".repeat(32),
            deployed_wasm_hash: None,
            detail: format!("prefix <&> {}", "x".repeat(1000)),
            artifact: None,
        };
        let batch = BatchVerification::from_results(vec![result]);
        let xml = render_junit_xml(&batch);
        let start = xml.find("message=\"").unwrap() + "message=\"".len();
        let end = xml[start..].find('"').unwrap() + start;
        let attribute = &xml[start..end];
        assert!(
            attribute.chars().count() <= JUNIT_ATTRIBUTE_CHAR_LIMIT,
            "attribute length {}",
            attribute.chars().count()
        );
        assert!(attribute.ends_with("..."));
        assert_well_formed_xml(&xml);
    }

    #[test]
    fn interface_verification_reports_executable_hash_check() {
        let wasm = module_with_spec(&[spec_function("hello", &[], Some(ScSpecTypeDef::Bool))]);
        let hash = observatory_wasm::artifact_fingerprint(&wasm);
        let mut artifact = artifact_for(&wasm);
        artifact.deployed_wasm_hash = Some(hash.clone());

        let verified =
            verify_interface_with_source(&wasm, artifact.clone(), &MockSource(Some(wasm.clone())))
                .unwrap();
        assert_eq!(
            verified.executable_hash_check.status,
            observatory_deployment::ExecutableHashStatus::Verified
        );

        let mut altered = wasm.clone();
        altered.extend(observatory_testutil::custom_section("build", b"altered"));
        let mismatch =
            verify_interface_with_source(&wasm, artifact.clone(), &MockSource(Some(altered)))
                .unwrap();
        assert_eq!(
            mismatch.executable_hash_check.status,
            observatory_deployment::ExecutableHashStatus::Mismatch
        );
        assert_ne!(
            mismatch.executable_hash_check.expected_hash,
            mismatch.executable_hash_check.actual_hash
        );

        let unavailable =
            verify_interface_with_source(&wasm, artifact.clone(), &MockSource(None)).unwrap();
        assert_eq!(
            unavailable.executable_hash_check.status,
            observatory_deployment::ExecutableHashStatus::Unavailable
        );

        let mut non_wasm = artifact;
        non_wasm.deployed_wasm_hash = None;
        let not_applicable =
            verify_interface_with_source(&wasm, non_wasm, &MockSource(None)).unwrap();
        assert_eq!(
            not_applicable.executable_hash_check.status,
            observatory_deployment::ExecutableHashStatus::NotApplicable
        );
    }

    fn deployed_transport(hash_byte: u8) -> MockTransport {
        let data = LedgerEntryData::ContractData(ContractDataEntry {
            ext: ExtensionPoint::V0,
            contract: ScAddress::Contract(ContractId(Hash([9u8; 32]))),
            key: ScVal::LedgerKeyContractInstance,
            durability: ContractDataDurability::Persistent,
            val: ScVal::ContractInstance(ScContractInstance {
                executable: ContractExecutable::Wasm(Hash([hash_byte; 32])),
                storage: None,
            }),
        });
        MockTransport::new().with_result(
            "getLedgerEntries",
            json!({ "entries": [ { "key": "k", "xdr": data.to_xdr_base64(Limits::none()).unwrap() } ] }),
        )
    }

    #[test]
    fn verifies_match_and_mismatch() {
        let contract_id = format!("{}", stellar_strkey::Contract([9u8; 32]));
        let local = minimal_module();
        let local_hash = observatory_wasm::artifact_fingerprint(&local);

        // Deployed hash equal to local: build a transport whose decoded hash we control.
        let matching = MockTransport::new().with_result(
            "getLedgerEntries",
            json!({ "entries": [ { "key": "k", "xdr": wasm_instance_xdr(&local_hash) } ] }),
        );
        let client = RpcClient::new(Endpoint::parse("https://example.org").unwrap(), matching);
        let result = verify_local_vs_deployed(&local, &client, &contract_id, "testnet").unwrap();
        assert_eq!(result.status, VerificationStatus::Match);

        let mismatching = deployed_transport(1);
        let client = RpcClient::new(Endpoint::parse("https://example.org").unwrap(), mismatching);
        let result = verify_local_vs_deployed(&local, &client, &contract_id, "testnet").unwrap();
        assert_eq!(result.status, VerificationStatus::Mismatch);
    }

    /// Build a ledger entry whose executable is the WASM hash derived from
    /// `hex_hash`; used to exercise the match path deterministically.
    fn wasm_instance_xdr(hex_hash: &str) -> String {
        let bytes = hex::decode(hex_hash).unwrap();
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&bytes);
        let data = LedgerEntryData::ContractData(ContractDataEntry {
            ext: ExtensionPoint::V0,
            contract: ScAddress::Contract(ContractId(Hash([9u8; 32]))),
            key: ScVal::LedgerKeyContractInstance,
            durability: ContractDataDurability::Persistent,
            val: ScVal::ContractInstance(ScContractInstance {
                executable: ContractExecutable::Wasm(Hash(hash)),
                storage: None,
            }),
        });
        data.to_xdr_base64(Limits::none()).unwrap()
    }

    #[test]
    fn missing_deployment_is_insufficient_data() {
        let contract_id = format!("{}", stellar_strkey::Contract([9u8; 32]));
        let transport =
            MockTransport::new().with_result("getLedgerEntries", json!({ "entries": [] }));
        let client = RpcClient::new(Endpoint::parse("https://example.org").unwrap(), transport);
        let result =
            verify_local_vs_deployed(&minimal_module(), &client, &contract_id, "testnet").unwrap();
        assert_eq!(result.status, VerificationStatus::InsufficientData);
    }

    fn instance_xdr(hash: [u8; 32]) -> String {
        let data = LedgerEntryData::ContractData(ContractDataEntry {
            ext: ExtensionPoint::V0,
            contract: ScAddress::Contract(ContractId(Hash([9u8; 32]))),
            key: ScVal::LedgerKeyContractInstance,
            durability: ContractDataDurability::Persistent,
            val: ScVal::ContractInstance(ScContractInstance {
                executable: ContractExecutable::Wasm(Hash(hash)),
                storage: None,
            }),
        });
        data.to_xdr_base64(Limits::none()).unwrap()
    }

    fn code_xdr(wasm: &[u8], hash: [u8; 32]) -> String {
        let data = LedgerEntryData::ContractCode(ContractCodeEntry {
            ext: ContractCodeEntryExt::V1(ContractCodeEntryV1 {
                ext: ExtensionPoint::V0,
                cost_inputs: ContractCodeCostInputs {
                    ext: ExtensionPoint::V0,
                    n_instructions: 1,
                    n_functions: 1,
                    n_globals: 0,
                    n_table_entries: 0,
                    n_types: 0,
                    n_data_segments: 0,
                    n_elem_segments: 0,
                    n_imports: 0,
                    n_exports: 1,
                    n_data_segment_bytes: 0,
                },
            }),
            hash: Hash(hash),
            code: wasm.to_vec().try_into().unwrap(),
        });
        data.to_xdr_base64(Limits::none()).unwrap()
    }

    #[test]
    fn compares_local_and_deployed_interfaces() {
        let wasm = module_with_spec(&[spec_function("hello", &[], Some(ScSpecTypeDef::Bool))]);
        let contract_id = format!("{}", stellar_strkey::Contract([9u8; 32]));
        let transport = MockTransport::new().with_sequence(
            "getLedgerEntries",
            vec![
                json!({ "entries": [ { "key": "", "xdr": instance_xdr([7u8; 32]) } ] }),
                json!({ "entries": [ { "key": "", "xdr": code_xdr(&wasm, [7u8; 32]) } ] }),
            ],
        );
        let client = RpcClient::new(Endpoint::parse("https://example.org").unwrap(), transport);
        let result = verify_interface(&wasm, &client, &contract_id, "testnet").unwrap();
        assert_eq!(result.interface_match, Some(true));
        assert!(result.local_interface_sha256.is_some());
        assert_eq!(
            result.local_interface_sha256,
            result.deployed_interface_sha256
        );
    }

    #[test]
    fn detects_differing_deployed_interface() {
        let local = module_with_spec(&[spec_function("hello", &[], Some(ScSpecTypeDef::Bool))]);
        let deployed =
            module_with_spec(&[spec_function("goodbye", &[], Some(ScSpecTypeDef::Bool))]);
        let contract_id = format!("{}", stellar_strkey::Contract([9u8; 32]));
        let transport = MockTransport::new().with_sequence(
            "getLedgerEntries",
            vec![
                json!({ "entries": [ { "key": "", "xdr": instance_xdr([7u8; 32]) } ] }),
                json!({ "entries": [ { "key": "", "xdr": code_xdr(&deployed, [7u8; 32]) } ] }),
            ],
        );
        let client = RpcClient::new(Endpoint::parse("https://example.org").unwrap(), transport);
        let result = verify_interface(&local, &client, &contract_id, "testnet").unwrap();
        assert_eq!(result.interface_match, Some(false));
    }

    struct MockSource(Option<Vec<u8>>);

    impl DeployedCodeSource for MockSource {
        fn deployed_wasm(&self, _wasm_hash: &str) -> Result<Option<Vec<u8>>> {
            Ok(self.0.clone())
        }
    }

    fn artifact_for(local_wasm: &[u8]) -> VerificationResult {
        VerificationResult {
            status: VerificationStatus::Mismatch,
            contract_id: "C...".to_string(),
            network: "testnet".to_string(),
            local_wasm_hash: observatory_wasm::artifact_fingerprint(local_wasm),
            deployed_wasm_hash: Some("00".repeat(32)),
            detail: String::new(),
            artifact: None,
        }
    }

    #[test]
    fn injected_source_reports_matching_interfaces() {
        let wasm = module_with_spec(&[spec_function("hello", &[], Some(ScSpecTypeDef::Bool))]);
        let result = verify_interface_with_source(
            &wasm,
            artifact_for(&wasm),
            &MockSource(Some(wasm.clone())),
        )
        .unwrap();
        assert_eq!(result.interface_match, Some(true));
        assert!(result.diff.as_ref().unwrap().changes.is_empty());
        assert_eq!(
            result.compatibility.as_ref().unwrap().status,
            observatory_compat::CompatibilityStatus::Compatible
        );
        assert_eq!(result.source_verification, "not_performed");
    }

    #[test]
    fn injected_source_reports_interface_differences_and_compatibility() {
        let local = module_with_spec(&[spec_function("hello", &[], Some(ScSpecTypeDef::Bool))]);
        let deployed = module_with_spec(&[spec_function(
            "goodbye",
            &[("value", ScSpecTypeDef::U32)],
            Some(ScSpecTypeDef::Bool),
        )]);
        let result =
            verify_interface_with_source(&local, artifact_for(&local), &MockSource(Some(deployed)))
                .unwrap();
        assert_eq!(result.interface_match, Some(false));
        assert!(!result.diff.as_ref().unwrap().changes.is_empty());
        assert_eq!(
            result.compatibility.as_ref().unwrap().status,
            observatory_compat::CompatibilityStatus::Incompatible
        );
        assert_eq!(result.source_verification, "not_performed");
    }

    #[test]
    fn local_corrupt_spec_is_reported_invalid() {
        let corrupt = module_with_custom_section(CONTRACT_SPEC_SECTION, &[0, 0, 0]);
        let deployed = module_with_spec(&[spec_function("hello", &[], Some(ScSpecTypeDef::Bool))]);
        let result = verify_interface_with_source(
            &corrupt,
            artifact_for(&corrupt),
            &MockSource(Some(deployed)),
        )
        .unwrap();
        assert_eq!(result.interface_match, None);
        assert!(
            result.detail.contains("local artifact"),
            "{}",
            result.detail
        );
        assert!(result.detail.contains("invalid"), "{}", result.detail);
        assert!(
            result.detail.contains("truncated spec entry"),
            "{}",
            result.detail
        );
    }

    #[test]
    fn deployed_corrupt_spec_is_reported_invalid() {
        let local = module_with_spec(&[spec_function("hello", &[], Some(ScSpecTypeDef::Bool))]);
        let corrupt = module_with_custom_section(CONTRACT_SPEC_SECTION, &[0, 0, 0]);
        let result =
            verify_interface_with_source(&local, artifact_for(&local), &MockSource(Some(corrupt)))
                .unwrap();
        assert_eq!(result.interface_match, None);
        assert!(result.detail.contains("deployed"), "{}", result.detail);
        assert!(result.detail.contains("invalid"), "{}", result.detail);
        assert!(
            result.detail.contains("truncated spec entry"),
            "{}",
            result.detail
        );
    }

    #[test]
    fn absent_spec_keeps_no_contract_specification_detail() {
        let local = minimal_module();
        let deployed = module_with_spec(&[spec_function("hello", &[], Some(ScSpecTypeDef::Bool))]);
        let result =
            verify_interface_with_source(&local, artifact_for(&local), &MockSource(Some(deployed)))
                .unwrap();
        assert_eq!(result.interface_match, None);
        assert!(
            result.detail.contains("no contract specification"),
            "{}",
            result.detail
        );
        assert!(!result.detail.contains("invalid"), "{}", result.detail);
    }

    #[test]
    fn injected_source_reports_missing_deployed_code() {
        let local = module_with_spec(&[spec_function("hello", &[], Some(ScSpecTypeDef::Bool))]);
        let result =
            verify_interface_with_source(&local, artifact_for(&local), &MockSource(None)).unwrap();
        assert_eq!(result.interface_match, None);
        assert!(result.diff.is_none());
        assert!(result.compatibility.is_none());
        assert!(result.detail.contains("could not be fetched"));
    }

    #[test]
    fn parses_sdk_versions_conservatively_with_suffixes() {
        assert_eq!(
            parse_sdk_version("22.0.0"),
            Some(ParsedSdkVersion {
                major: 22,
                minor: 0,
                patch: 0,
                pre_release: None,
                build: None,
            })
        );
        assert_eq!(
            parse_sdk_version("22.1.3-rc.1+build.5"),
            Some(ParsedSdkVersion {
                major: 22,
                minor: 1,
                patch: 3,
                pre_release: Some("rc.1".to_string()),
                build: Some("build.5".to_string()),
            })
        );
        assert_eq!(
            parse_sdk_version("22.0.0#abc123"),
            Some(ParsedSdkVersion {
                major: 22,
                minor: 0,
                patch: 0,
                pre_release: None,
                build: Some("abc123".to_string()),
            })
        );
        for invalid in [
            "",
            "22.0",
            "22.0.0.1",
            "v22.0.0",
            "22.0.0-",
            "22.0.0+",
            "22.0.0-rc..1",
            "22.0.0 ",
            "022.0.0",
            "latest",
            "22.x.0",
            "22.0.0#abc#def",
        ] {
            assert_eq!(
                parse_sdk_version(invalid),
                None,
                "expected unparsable: {invalid:?}"
            );
        }
    }

    #[test]
    fn classifies_sdk_version_differences() {
        let cases = [
            ("22.0.0", "22.0.0", SdkVersionClassification::Equal),
            ("22.0.0", "22.0.0#abc123", SdkVersionClassification::Build),
            (
                "22.0.0-rc.1",
                "22.0.0-rc.2",
                SdkVersionClassification::PreRelease,
            ),
            ("22.0.0", "22.0.1", SdkVersionClassification::Patch),
            ("22.0.0", "22.1.0", SdkVersionClassification::Minor),
            ("22.0.0", "23.0.0", SdkVersionClassification::Major),
            ("22.0.0", "not-a-version", SdkVersionClassification::Unknown),
            (
                "not-a-version",
                "not-a-version",
                SdkVersionClassification::Unknown,
            ),
            ("22.0.0", "", SdkVersionClassification::Unknown),
        ];
        for (left, right, expected) in cases {
            let comparison =
                compare_sdk_versions(Some(left), Some(right), SdkCompatibilityPolicy::Exact);
            assert_eq!(comparison.classification, expected, "{left} vs {right}");
            assert_eq!(comparison.left.as_deref(), Some(left));
            assert_eq!(comparison.right.as_deref(), Some(right));
        }

        let patch = compare_sdk_versions(
            Some("22.0.0"),
            Some("22.0.1"),
            SdkCompatibilityPolicy::Exact,
        );
        assert_eq!(patch.left_parsed.as_ref().unwrap().patch, 0);
        assert_eq!(patch.right_parsed.as_ref().unwrap().patch, 1);
        assert_eq!(patch.same_major, Some(true));
        assert_eq!(patch.same_minor, Some(true));
        assert!(!patch.compatible);

        let minor = compare_sdk_versions(
            Some("22.0.0"),
            Some("22.1.0"),
            SdkCompatibilityPolicy::Patch,
        );
        assert_eq!(minor.same_major, Some(true));
        assert_eq!(minor.same_minor, Some(false));
        assert!(!minor.compatible);

        let major = compare_sdk_versions(
            Some("22.0.0"),
            Some("23.0.0"),
            SdkCompatibilityPolicy::Minor,
        );
        assert_eq!(major.same_major, Some(false));
        assert_eq!(major.same_minor, Some(false));
        assert!(!major.compatible);
    }

    #[test]
    fn sdk_policy_accepts_only_the_configured_level() {
        assert!(
            compare_sdk_versions(
                Some("22.0.0"),
                Some("22.0.1"),
                SdkCompatibilityPolicy::Patch
            )
            .compatible
        );
        assert!(
            compare_sdk_versions(
                Some("22.0.0"),
                Some("22.1.0"),
                SdkCompatibilityPolicy::Minor
            )
            .compatible
        );
        assert!(
            compare_sdk_versions(
                Some("22.0.0"),
                Some("23.0.0"),
                SdkCompatibilityPolicy::Major
            )
            .compatible
        );
        assert!(
            !compare_sdk_versions(
                Some("22.0.0"),
                Some("not-a-version"),
                SdkCompatibilityPolicy::Major
            )
            .compatible
        );
        assert!(
            !compare_sdk_versions(None, Some("22.0.0"), SdkCompatibilityPolicy::Major).compatible
        );
    }

    #[test]
    fn metadata_comparison_includes_sdk_classification_without_blocking_other_keys() {
        let left = BuildMetadata::from_json(&json!({
            "rssdkver": "22.0.0",
            "rsver": "1.85.0",
            "profile": "release"
        }))
        .unwrap();
        let right = BuildMetadata::from_json(&json!({
            "rssdkver": "22.0.1",
            "rsver": "1.86.0",
            "profile": "release"
        }))
        .unwrap();

        let exact = compare_build_metadata(&left, &right);
        assert!(!exact.equal);
        assert_eq!(exact.differences.len(), 2);
        let sdk = exact.sdk_version.as_ref().expect("sdk comparison");
        assert_eq!(sdk.classification, SdkVersionClassification::Patch);
        assert_eq!(sdk.policy, SdkCompatibilityPolicy::Exact);
        assert!(!sdk.compatible);

        let patch =
            compare_build_metadata_with_policy(&left, &right, SdkCompatibilityPolicy::Patch);
        assert!(!patch.equal);
        assert!(patch.sdk_version.as_ref().unwrap().compatible);

        let unparsable = BuildMetadata::from_json(&json!({ "rssdkver": "nightly" })).unwrap();
        let comparison = compare_build_metadata(&unparsable, &left);
        let sdk = comparison.sdk_version.as_ref().unwrap();
        assert_eq!(sdk.classification, SdkVersionClassification::Unknown);
        assert!(sdk.left_parsed.is_none());
        assert_eq!(sdk.right_parsed.as_ref().unwrap().major, 22);
        assert_eq!(comparison.differences.len(), 3);

        let neither = BuildMetadata::from_json(&json!({ "rsver": "1.85.0" })).unwrap();
        assert!(compare_build_metadata(&neither, &neither)
            .sdk_version
            .is_none());
    }
}
