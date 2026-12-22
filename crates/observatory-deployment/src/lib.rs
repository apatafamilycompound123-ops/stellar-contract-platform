//! Deployed contract inspection.
//!
//! Deployment lookup reads the contract instance ledger entry through
//! `getLedgerEntries` and decodes the returned `LedgerEntryData` XDR to recover
//! the deployed WASM hash. The ledger key and entry are real Stellar XDR types;
//! nothing about the RPC shape is invented.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;

use observatory_core::limits::MAX_WASM_BYTES;
use observatory_core::{ObservatoryError, Result};
use observatory_diff::{diff, InterfaceDiff};
use observatory_interface::ContractInterface;
use observatory_rpc::{LedgerEntryResult, RpcClient, Transport};
use serde::{Deserialize, Serialize};
use stellar_xdr::{
    ContractDataDurability, ContractExecutable, ContractId, Hash, LedgerEntryData, LedgerKey,
    LedgerKeyContractCode, LedgerKeyContractData, Limits, ReadXdr, ScAddress, ScContractInstance,
    ScMap, ScVal, WriteXdr,
};

/// Default number of ledger entries retained by a [`LedgerEntryCache`].
pub const DEFAULT_LEDGER_CACHE_CAPACITY: usize = 128;

/// Maximum instance-storage entries inspected for type counts.
///
/// The instance entry's storage map can be large. Only the first
/// `MAX_STORAGE_ENTRIES_INSPECTED` entries contribute to the reported type
/// counts; the total entry count is still reported and `truncated` is set when
/// the map is larger. Entry values are never serialized.
pub const MAX_STORAGE_ENTRIES_INSPECTED: usize = 256;

/// Bounded summary of a contract instance's storage map.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InstanceStorage {
    /// Total number of entries declared by the instance storage map.
    pub entry_count: usize,
    /// Number of entries inspected for type counts.
    pub inspected_entries: usize,
    /// Whether `entry_count` exceeded [`MAX_STORAGE_ENTRIES_INSPECTED`].
    pub truncated: bool,
    /// Counts of inspected keys by `ScVal` type name.
    pub key_types: BTreeMap<String, usize>,
    /// Counts of inspected values by `ScVal` type name.
    pub value_types: BTreeMap<String, usize>,
}

/// Status of the executable-hash consistency check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutableHashStatus {
    /// Fetched WASM hashes to the executable hash recorded in the instance.
    Verified,
    /// Fetched WASM hashes to a different value than the instance records.
    Mismatch,
    /// The executable hash is known but the deployed WASM code is unavailable.
    Unavailable,
    /// The contract is not WASM-backed, so there is no executable hash.
    NotApplicable,
    /// The check could not be completed (for example an RPC or decode error).
    Error,
}

/// Consistency check between an instance's executable hash and fetched code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExecutableHashCheck {
    /// Outcome of the check.
    pub status: ExecutableHashStatus,
    /// Executable hash recorded in the contract instance, when known.
    pub expected_hash: Option<String>,
    /// SHA-256 of the fetched deployed WASM, when it was available.
    pub actual_hash: Option<String>,
    /// Human-readable explanation.
    pub detail: String,
}

impl ExecutableHashCheck {
    fn verified(expected: String, actual: String) -> Self {
        ExecutableHashCheck {
            status: ExecutableHashStatus::Verified,
            expected_hash: Some(expected),
            actual_hash: Some(actual),
            detail: "deployed WASM hash matches the contract instance executable hash".to_string(),
        }
    }

    fn mismatch(expected: String, actual: String) -> Self {
        let detail = format!(
            "deployed WASM hashes to {actual}, but the contract instance records {expected}"
        );
        ExecutableHashCheck {
            status: ExecutableHashStatus::Mismatch,
            expected_hash: Some(expected),
            actual_hash: Some(actual),
            detail,
        }
    }

    fn unavailable(expected: Option<String>, detail: impl Into<String>) -> Self {
        ExecutableHashCheck {
            status: ExecutableHashStatus::Unavailable,
            expected_hash: expected,
            actual_hash: None,
            detail: detail.into(),
        }
    }

    fn not_applicable(detail: impl Into<String>) -> Self {
        ExecutableHashCheck {
            status: ExecutableHashStatus::NotApplicable,
            expected_hash: None,
            actual_hash: None,
            detail: detail.into(),
        }
    }

    fn error(expected: Option<String>, actual: Option<String>, detail: impl Into<String>) -> Self {
        ExecutableHashCheck {
            status: ExecutableHashStatus::Error,
            expected_hash: expected,
            actual_hash: actual,
            detail: detail.into(),
        }
    }
}

/// Compare an expected executable hash with the hash of fetched WASM bytes.
///
/// Uses the project's artifact hash (SHA-256 over the WASM bytes). A missing
/// expected hash is [`ExecutableHashStatus::NotApplicable`]; a known expected
/// hash with no fetched code is [`ExecutableHashStatus::Unavailable`], never a
/// mismatch.
#[must_use]
pub fn check_executable_hash(
    expected_hash: Option<&str>,
    wasm: Option<&[u8]>,
) -> ExecutableHashCheck {
    let Some(expected) = expected_hash else {
        return ExecutableHashCheck::not_applicable(
            "the deployed contract is not WASM-backed; there is no executable hash to verify",
        );
    };
    let Some(wasm) = wasm else {
        return ExecutableHashCheck::unavailable(
            Some(expected.to_string()),
            "deployed WASM code is not available for the recorded executable hash",
        );
    };
    let actual = observatory_wasm::artifact_fingerprint(wasm);
    if actual.eq_ignore_ascii_case(expected) {
        ExecutableHashCheck::verified(expected.to_string(), actual)
    } else {
        ExecutableHashCheck::mismatch(expected.to_string(), actual)
    }
}

/// Verify that deployed code fetched through `client` matches the executable
/// hash recorded in the contract instance.
///
/// Missing instance entries and missing code are reported as explicit statuses.
/// RPC and decode failures are reported as [`ExecutableHashStatus::Error`]
/// rather than being conflated with a hash mismatch.
pub fn verify_executable_hash<T: Transport>(
    client: &RpcClient<T>,
    contract_id: &str,
) -> Result<ExecutableHashCheck> {
    let key = contract_instance_key(contract_id)?;
    let entries = match client.get_ledger_entries(&[key]) {
        Ok(entries) => entries,
        Err(error) => {
            return Ok(ExecutableHashCheck::error(
                None,
                None,
                format!("RPC failure fetching contract instance: {error}"),
            ))
        }
    };
    let Some(entry) = entries.first() else {
        return Ok(ExecutableHashCheck::unavailable(
            None,
            "no contract instance entry was returned for the contract id",
        ));
    };
    let expected = match decode_wasm_hash(entry) {
        Ok(Some(hash)) => hash,
        Ok(None) => return Ok(check_executable_hash(None, None)),
        Err(error) => {
            return Ok(ExecutableHashCheck::error(
                None,
                None,
                format!("failed to decode contract instance: {error}"),
            ))
        }
    };
    Ok(check_fetched_code(client, Some(&expected)))
}

fn check_fetched_code<T: Transport>(
    client: &RpcClient<T>,
    expected: Option<&str>,
) -> ExecutableHashCheck {
    let Some(expected) = expected else {
        return check_executable_hash(None, None);
    };
    match deployed_wasm(client, expected) {
        Ok(wasm) => check_executable_hash(Some(expected), wasm.as_deref()),
        Err(error) => ExecutableHashCheck::error(
            Some(expected.to_string()),
            None,
            format!("RPC failure fetching deployed WASM code: {error}"),
        ),
    }
}

/// Information recovered about a deployed contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeploymentInfo {
    /// The contract id (C... strkey) that was queried.
    pub contract_id: String,
    /// The deployed executable WASM hash (hex), if the contract is WASM-backed.
    pub wasm_hash: Option<String>,
    /// Last modified ledger sequence of the instance entry.
    pub last_modified_ledger_seq: Option<u32>,
    /// Live-until ledger sequence of the instance entry.
    pub live_until_ledger_seq: Option<u32>,
    /// Whether a contract instance entry was found.
    pub found: bool,
    /// Bounded storage summary, when the instance carries a storage map.
    pub storage: Option<InstanceStorage>,
    /// Consistency check between the recorded hash and fetched code, when run.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub executable_hash_check: Option<ExecutableHashCheck>,
}

/// A contract observed on one network, ready for cross-network comparison.
///
/// The interface itself is retained for diffing but is not serialized; reports
/// carry its fingerprint and the resulting changes instead.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NetworkContract {
    /// Human-readable network label.
    pub network: String,
    /// The contract id, when the contract was looked up rather than supplied
    /// as a local artifact.
    pub contract_id: Option<String>,
    /// The deployed WASM hash (hex), when known.
    pub wasm_hash: Option<String>,
    /// Live-until ledger sequence of the contract instance, when supplied by RPC.
    pub live_until_ledger_seq: Option<u32>,
    /// Canonical fingerprint of the interface, when known.
    pub interface_sha256: Option<String>,
    /// Consistency check between the deployed hash and fetched code, when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub executable_hash_check: Option<ExecutableHashCheck>,
    /// The parsed interface, retained for diffing but not serialized.
    #[serde(skip)]
    pub interface: Option<ContractInterface>,
}

/// The verdict for one aspect (hash or interface) of a comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ComparisonVerdict {
    /// Both sides are known and equal.
    Match,
    /// Both sides are known and differ.
    Mismatch,
    /// At least one side is unknown, so no verdict is possible.
    Unknown,
}

/// The structured result of comparing one contract across two networks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NetworkComparison {
    /// The left side.
    pub left: NetworkContract,
    /// The right side.
    pub right: NetworkContract,
    /// Whether the deployed WASM hashes match.
    pub hash: ComparisonVerdict,
    /// Whether the canonical interface fingerprints match.
    pub interface: ComparisonVerdict,
    /// Per-change detail when both interfaces are known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface_diff: Option<InterfaceDiff>,
}

/// Build a network contract from local WASM bytes.
///
/// This is the offline path used by tests and by `--left-wasm`/`--right-wasm`.
pub fn network_contract_from_wasm(
    network: impl Into<String>,
    contract_id: Option<&str>,
    wasm: &[u8],
) -> Result<NetworkContract> {
    let interface = match observatory_wasm::extract_custom_section(
        wasm,
        observatory_wasm::CONTRACT_SPEC_SECTION,
    ) {
        Ok(None) => None,
        Ok(Some(section)) => Some(ContractInterface::from_spec_bytes(&section)?),
        Err(_) => None,
    };
    let interface_sha256 = interface
        .as_ref()
        .map(ContractInterface::fingerprint)
        .transpose()?;
    Ok(NetworkContract {
        network: network.into(),
        contract_id: contract_id.map(str::to_string),
        wasm_hash: Some(observatory_wasm::artifact_fingerprint(wasm)),
        live_until_ledger_seq: None,
        interface_sha256,
        executable_hash_check: None,
        interface,
    })
}

/// Build a network contract by inspecting a deployment through `client`.
///
/// This is the source abstraction for a live or fixture-backed RPC lookup.
pub fn network_contract_from_rpc<T: Transport>(
    client: &RpcClient<T>,
    contract_id: &str,
    network: impl Into<String>,
) -> Result<NetworkContract> {
    let network = network.into();
    let info = inspect(client, contract_id)?;
    let mut contract = NetworkContract {
        network: network.clone(),
        contract_id: Some(contract_id.to_string()),
        wasm_hash: info.wasm_hash.clone(),
        live_until_ledger_seq: info.live_until_ledger_seq,
        interface_sha256: None,
        executable_hash_check: None,
        interface: None,
    };
    contract.executable_hash_check = Some(match &info.wasm_hash {
        None => check_executable_hash(None, None),
        Some(hash) => match deployed_wasm(client, hash) {
            Ok(wasm) => {
                let check = check_executable_hash(Some(hash), wasm.as_deref());
                if let Some(wasm) = wasm {
                    let local = network_contract_from_wasm(network, Some(contract_id), &wasm)?;
                    contract.interface = local.interface;
                    contract.interface_sha256 = local.interface_sha256;
                }
                check
            }
            Err(error) => ExecutableHashCheck::error(
                Some(hash.clone()),
                None,
                format!("RPC failure fetching deployed WASM code: {error}"),
            ),
        },
    });
    Ok(contract)
}

/// Compare one contract across two networks.
///
/// Hashes and interfaces are reported independently so a hash mismatch and an
/// interface change are never conflated. Unknown sides yield
/// [`ComparisonVerdict::Unknown`] rather than a false match.
#[must_use]
pub fn compare_networks(left: NetworkContract, right: NetworkContract) -> NetworkComparison {
    let hash = verdict(left.wasm_hash.as_deref(), right.wasm_hash.as_deref());
    let interface = verdict(
        left.interface_sha256.as_deref(),
        right.interface_sha256.as_deref(),
    );
    let interface_diff = match (&left.interface, &right.interface) {
        (Some(left), Some(right)) => Some(diff(left, right)),
        _ => None,
    };
    NetworkComparison {
        left,
        right,
        hash,
        interface,
        interface_diff,
    }
}

/// Render a deterministic Markdown summary suitable for pull-request comments.
#[must_use]
pub fn render_markdown(comparison: &NetworkComparison) -> String {
    let value = |value: Option<&str>| value.unwrap_or("unknown");
    let verdict = |value: ComparisonVerdict| match value {
        ComparisonVerdict::Match => "match",
        ComparisonVerdict::Mismatch => "mismatch",
        ComparisonVerdict::Unknown => "unknown",
    };
    format!(
        "## Deployment comparison\n\n| Field | {} | {} | Verdict |\n| --- | --- | --- | --- |\n| WASM hash | `{}` | `{}` | **{}** |\n| Interface SHA-256 | `{}` | `{}` | **{}** |\n| Live-until ledger | `{}` | `{}` | — |\n",
        comparison.left.network,
        comparison.right.network,
        value(comparison.left.wasm_hash.as_deref()),
        value(comparison.right.wasm_hash.as_deref()),
        verdict(comparison.hash),
        value(comparison.left.interface_sha256.as_deref()),
        value(comparison.right.interface_sha256.as_deref()),
        verdict(comparison.interface),
        comparison.left.live_until_ledger_seq.map_or_else(|| "unknown".to_string(), |v| v.to_string()),
        comparison.right.live_until_ledger_seq.map_or_else(|| "unknown".to_string(), |v| v.to_string()),
    )
}

fn verdict(left: Option<&str>, right: Option<&str>) -> ComparisonVerdict {
    match (left, right) {
        (Some(left), Some(right)) if left == right => ComparisonVerdict::Match,
        (Some(_), Some(_)) => ComparisonVerdict::Mismatch,
        _ => ComparisonVerdict::Unknown,
    }
}

/// Schema version accepted by [`parse_manifest`] and [`validate_manifest`].
pub const MANIFEST_VERSION: u32 = 1;

/// Default left-side network label when a manifest side omits `network`.
pub const DEFAULT_LEFT_NETWORK: &str = "mainnet";

/// Default right-side network label when a manifest side omits `network`.
pub const DEFAULT_RIGHT_NETWORK: &str = "testnet";

/// One side of a manifest-driven comparison.
///
/// Exactly one of `wasm` or `fixture` must be set. Paths are resolved by the
/// caller (normally relative to the manifest file).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestSide {
    /// Local WASM artifact path.
    #[serde(default)]
    pub wasm: Option<PathBuf>,
    /// JSON RPC fixture path. Requires `contract` on the containing entry.
    #[serde(default)]
    pub fixture: Option<PathBuf>,
    /// Network label. Defaults to `mainnet` for the left side and `testnet`
    /// for the right side when omitted.
    #[serde(default)]
    pub network: Option<String>,
}

/// One named contract in a comparison manifest.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestContract {
    /// Stable, unique name used to identify this contract in the report.
    pub name: String,
    /// Contract id, required when either side loads from an RPC fixture.
    #[serde(default)]
    pub contract: Option<String>,
    /// Left side of the comparison.
    pub left: ManifestSide,
    /// Right side of the comparison.
    pub right: ManifestSide,
}

/// A versioned manifest describing several contracts to compare at once.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ComparisonManifest {
    /// Manifest schema version; must be [`MANIFEST_VERSION`].
    pub version: u32,
    /// Contracts to compare, in report order.
    pub contracts: Vec<ManifestContract>,
}

/// Parse and strictly validate a deployment comparison manifest.
///
/// Validation happens before any caller loads artifacts or contacts RPC, so a
/// malformed manifest cannot cause a partial comparison. Errors identify the
/// offending field path, for example `contracts[1].left`.
pub fn parse_manifest(text: &str) -> Result<ComparisonManifest> {
    let manifest: ComparisonManifest = serde_json::from_str(text).map_err(|error| {
        ObservatoryError::decode(format!("invalid deployment manifest: {error}"))
    })?;
    validate_manifest(&manifest)?;
    Ok(manifest)
}

/// Validate a manifest without parsing it.
pub fn validate_manifest(manifest: &ComparisonManifest) -> Result<()> {
    if manifest.version != MANIFEST_VERSION {
        return Err(ObservatoryError::invalid(format!(
            "unsupported manifest version {}; expected {}",
            manifest.version, MANIFEST_VERSION
        )));
    }
    if manifest.contracts.is_empty() {
        return Err(ObservatoryError::invalid(
            "manifest must contain at least one contract",
        ));
    }
    let mut names = BTreeSet::new();
    for (index, contract) in manifest.contracts.iter().enumerate() {
        let path = format!("contracts[{index}]");
        if contract.name.trim().is_empty() {
            return Err(ObservatoryError::invalid(format!(
                "{path}.name must not be empty"
            )));
        }
        if !names.insert(contract.name.as_str()) {
            return Err(ObservatoryError::invalid(format!(
                "{path}.name duplicates an earlier entry: {}",
                contract.name
            )));
        }
        validate_side(
            &contract.left,
            &format!("{path}.left"),
            contract.contract.as_deref(),
        )?;
        validate_side(
            &contract.right,
            &format!("{path}.right"),
            contract.contract.as_deref(),
        )?;
    }
    Ok(())
}

fn validate_side(side: &ManifestSide, path: &str, contract: Option<&str>) -> Result<()> {
    match (side.wasm.is_some(), side.fixture.is_some()) {
        (true, false) | (false, true) => {}
        _ => {
            return Err(ObservatoryError::invalid(format!(
                "{path} must specify exactly one of `wasm` or `fixture`"
            )))
        }
    }
    if side.fixture.is_some() && contract.is_none() {
        return Err(ObservatoryError::invalid(format!(
            "{path}.fixture requires `contract` on the entry"
        )));
    }
    if let Some(network) = &side.network {
        if network.trim().is_empty() {
            return Err(ObservatoryError::invalid(format!(
                "{path}.network must not be empty"
            )));
        }
    }
    Ok(())
}

/// One entry's outcome in a manifest comparison report.
pub struct ManifestEntryOutcome {
    /// Entry name from the manifest.
    pub name: String,
    /// Contract id from the manifest, when present.
    pub contract_id: Option<String>,
    /// Resolved left network label.
    pub left_network: String,
    /// Resolved right network label.
    pub right_network: String,
    /// The comparison, or the error that prevented it.
    pub result: Result<NetworkComparison>,
}

/// Aggregate verdicts across every entry of a manifest comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ManifestSummary {
    /// Number of manifest entries.
    pub total: usize,
    /// Entries where both hashes and interfaces matched.
    pub matched: usize,
    /// Entries with at least one mismatch.
    pub mismatched: usize,
    /// Entries whose verdicts were unknown and not mismatched.
    pub unknown: usize,
    /// Entries that could not be compared.
    pub errors: usize,
    /// Overall hash verdict across all comparable entries.
    pub hash: ComparisonVerdict,
    /// Overall interface verdict across all comparable entries.
    pub interface: ComparisonVerdict,
}

/// The result for one named contract in a manifest comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ManifestEntryResult {
    /// Stable name from the manifest.
    pub name: String,
    /// Contract id from the manifest, when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contract_id: Option<String>,
    /// Resolved left network label.
    pub left_network: String,
    /// Resolved right network label.
    pub right_network: String,
    /// The per-contract comparison, when it succeeded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comparison: Option<NetworkComparison>,
    /// Error detail when the entry could not be compared.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Combined, deterministic report for a manifest comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ManifestComparisonReport {
    /// Manifest schema version.
    pub version: u32,
    /// Aggregate outcome across all entries.
    pub summary: ManifestSummary,
    /// Per-contract results, in manifest order.
    pub contracts: Vec<ManifestEntryResult>,
}

/// Assemble a combined report from per-entry outcomes.
///
/// Comparison errors are recorded per entry rather than aborting the run, so
/// one unavailable contract cannot hide the verdicts of the others. The
/// summary aggregates only comparable entries.
#[must_use]
pub fn build_manifest_report(
    version: u32,
    outcomes: Vec<ManifestEntryOutcome>,
) -> ManifestComparisonReport {
    let mut contracts = Vec::with_capacity(outcomes.len());
    let mut matched = 0;
    let mut mismatched = 0;
    let mut unknown = 0;
    let mut errors = 0;
    let mut hashes = Vec::new();
    let mut interfaces = Vec::new();

    for outcome in outcomes {
        match outcome.result {
            Ok(comparison) => {
                match (comparison.hash, comparison.interface) {
                    (ComparisonVerdict::Match, ComparisonVerdict::Match) => matched += 1,
                    (ComparisonVerdict::Mismatch, _) | (_, ComparisonVerdict::Mismatch) => {
                        mismatched += 1
                    }
                    _ => unknown += 1,
                }
                hashes.push(comparison.hash);
                interfaces.push(comparison.interface);
                contracts.push(ManifestEntryResult {
                    name: outcome.name,
                    contract_id: outcome.contract_id,
                    left_network: outcome.left_network,
                    right_network: outcome.right_network,
                    comparison: Some(comparison),
                    error: None,
                });
            }
            Err(error) => {
                errors += 1;
                contracts.push(ManifestEntryResult {
                    name: outcome.name,
                    contract_id: outcome.contract_id,
                    left_network: outcome.left_network,
                    right_network: outcome.right_network,
                    comparison: None,
                    error: Some(error.to_string()),
                });
            }
        }
    }

    ManifestComparisonReport {
        version,
        summary: ManifestSummary {
            total: contracts.len(),
            matched,
            mismatched,
            unknown,
            errors,
            hash: aggregate_verdict(hashes),
            interface: aggregate_verdict(interfaces),
        },
        contracts,
    }
}

fn aggregate_verdict(verdicts: Vec<ComparisonVerdict>) -> ComparisonVerdict {
    if verdicts.contains(&ComparisonVerdict::Mismatch) {
        ComparisonVerdict::Mismatch
    } else if verdicts.contains(&ComparisonVerdict::Match) {
        ComparisonVerdict::Match
    } else {
        ComparisonVerdict::Unknown
    }
}

/// A small, bounded, in-memory cache for `getLedgerEntries` lookups.
///
/// The cache is scoped to one process run: it is never persisted and never
/// shared between runs or processes. It is opt-in — pass it to
/// [`inspect_with_cache`] or [`deployed_wasm_with_cache`]. Entries are evicted
/// in insertion order once [`capacity`](LedgerEntryCache::capacity) is reached,
/// and missing entries are cached too so repeated misses do not hit the RPC.
///
/// A capacity of `0` disables caching while keeping the same call shape.
#[derive(Debug)]
pub struct LedgerEntryCache {
    capacity: usize,
    entries: RefCell<VecDeque<(String, Option<LedgerEntryResult>)>>,
}

impl LedgerEntryCache {
    /// Creates a cache with the given capacity. `0` disables caching.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        LedgerEntryCache {
            capacity,
            entries: RefCell::new(VecDeque::new()),
        }
    }

    /// Creates a cache with [`DEFAULT_LEDGER_CACHE_CAPACITY`].
    #[must_use]
    pub fn with_default_capacity() -> Self {
        LedgerEntryCache::new(DEFAULT_LEDGER_CACHE_CAPACITY)
    }

    /// The maximum number of entries retained.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// The number of cached entries, including cached misses.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.borrow().len()
    }

    /// Whether the cache is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Removes every cached entry.
    pub fn clear(&self) {
        self.entries.borrow_mut().clear();
    }

    fn get(&self, key: &str) -> Option<Option<LedgerEntryResult>> {
        self.entries
            .borrow()
            .iter()
            .find(|(cached, _)| cached == key)
            .map(|(_, entry)| entry.clone())
    }

    fn insert(&self, key: String, entry: Option<LedgerEntryResult>) {
        if self.capacity == 0 {
            return;
        }
        let mut entries = self.entries.borrow_mut();
        if entries.len() >= self.capacity {
            entries.pop_front();
        }
        entries.push_back((key, entry));
    }

    /// Returns a cached entry, fetching it through `client` on a miss.
    ///
    /// Both hits and misses are cached; a miss is stored as `None`.
    pub fn get_or_fetch<T: Transport>(
        &self,
        client: &RpcClient<T>,
        ledger_key: &str,
    ) -> Result<Option<LedgerEntryResult>> {
        if let Some(cached) = self.get(ledger_key) {
            return Ok(cached);
        }
        let entries = client.get_ledger_entries(&[ledger_key.to_string()])?;
        let entry = entries.into_iter().next();
        self.insert(ledger_key.to_string(), entry.clone());
        Ok(entry)
    }
}

/// Decode a contract id strkey into its 32-byte hash.
pub fn contract_id_hash(input: &str) -> Result<[u8; 32]> {
    let parsed = stellar_strkey::Strkey::from_string(input.trim())
        .map_err(|error| ObservatoryError::invalid(format!("invalid contract id: {error}")))?;
    match parsed {
        stellar_strkey::Strkey::Contract(contract) => Ok(contract.0),
        _ => Err(ObservatoryError::invalid(
            "provided strkey is not a contract id (expected a C... strkey)",
        )),
    }
}

/// Build the base64-XDR ledger key for a contract instance entry.
pub fn contract_instance_key(contract_id: &str) -> Result<String> {
    let hash = contract_id_hash(contract_id)?;
    let key = LedgerKey::ContractData(LedgerKeyContractData {
        contract: ScAddress::Contract(ContractId(Hash(hash))),
        key: ScVal::LedgerKeyContractInstance,
        durability: ContractDataDurability::Persistent,
    });
    key.to_xdr_base64(Limits::none()).map_err(|error| {
        ObservatoryError::internal(format!("failed to encode ledger key: {error}"))
    })
}

/// Inspect a deployed contract, returning its deployed WASM hash when known.
pub fn inspect<T: Transport>(client: &RpcClient<T>, contract_id: &str) -> Result<DeploymentInfo> {
    let key = contract_instance_key(contract_id)?;
    let entries = client.get_ledger_entries(&[key])?;
    deployment_info(contract_id, entries.first())
}

/// Inspect a deployed contract and verify that fetched code matches the hash
/// recorded in the contract instance.
///
/// This performs the same instance lookup as [`inspect`] and then fetches the
/// deployed WASM code to populate [`DeploymentInfo::executable_hash_check`].
/// Missing code and RPC failures are reported as explicit check statuses rather
/// than failing inspection.
pub fn inspect_with_executable_check<T: Transport>(
    client: &RpcClient<T>,
    contract_id: &str,
) -> Result<DeploymentInfo> {
    let mut info = inspect(client, contract_id)?;
    if info.found {
        info.executable_hash_check = Some(check_fetched_code(client, info.wasm_hash.as_deref()));
    }
    Ok(info)
}

/// Inspect a deployed contract using a [`LedgerEntryCache`].
///
/// Repeating the same lookup with the same cache performs one RPC call.
pub fn inspect_with_cache<T: Transport>(
    client: &RpcClient<T>,
    contract_id: &str,
    cache: &LedgerEntryCache,
) -> Result<DeploymentInfo> {
    let key = contract_instance_key(contract_id)?;
    let entry = cache.get_or_fetch(client, &key)?;
    deployment_info(contract_id, entry.as_ref())
}

fn deployment_info(contract_id: &str, entry: Option<&LedgerEntryResult>) -> Result<DeploymentInfo> {
    let Some(entry) = entry else {
        return Ok(DeploymentInfo {
            contract_id: contract_id.to_string(),
            wasm_hash: None,
            last_modified_ledger_seq: None,
            live_until_ledger_seq: None,
            found: false,
            storage: None,
            executable_hash_check: None,
        });
    };
    let instance = decode_instance(entry)?;
    let wasm_hash = instance
        .as_ref()
        .and_then(|instance| match &instance.executable {
            ContractExecutable::Wasm(hash) => Some(hex::encode(hash.0)),
            _ => None,
        });
    let storage = instance
        .as_ref()
        .and_then(|instance| instance.storage.as_ref())
        .map(storage_summary);
    Ok(DeploymentInfo {
        contract_id: contract_id.to_string(),
        wasm_hash,
        last_modified_ledger_seq: entry.last_modified_ledger_seq,
        live_until_ledger_seq: entry.live_until_ledger_seq,
        found: true,
        storage,
        executable_hash_check: None,
    })
}

/// Decode the contract instance from a ledger entry, when the entry is one.
fn decode_instance(entry: &LedgerEntryResult) -> Result<Option<ScContractInstance>> {
    let data = LedgerEntryData::from_xdr_base64(&entry.xdr, Limits::none())
        .map_err(|error| ObservatoryError::decode(format!("invalid ledger entry XDR: {error}")))?;
    let LedgerEntryData::ContractData(contract) = data else {
        return Ok(None);
    };
    match contract.val {
        ScVal::ContractInstance(instance) => Ok(Some(instance)),
        _ => Ok(None),
    }
}

/// Decode the WASM hash from a ledger entry result, if it is a WASM-backed instance.
pub fn decode_wasm_hash(entry: &LedgerEntryResult) -> Result<Option<String>> {
    Ok(
        decode_instance(entry)?.and_then(|instance| match instance.executable {
            ContractExecutable::Wasm(hash) => Some(hex::encode(hash.0)),
            _ => None,
        }),
    )
}

/// Summarize a storage map without serializing keys or values.
fn storage_summary(map: &ScMap) -> InstanceStorage {
    let entry_count = map.len();
    let mut key_types = BTreeMap::new();
    let mut value_types = BTreeMap::new();
    let mut inspected_entries = 0;
    for entry in map.iter().take(MAX_STORAGE_ENTRIES_INSPECTED) {
        *key_types
            .entry(scval_type_name(&entry.key).to_string())
            .or_insert(0) += 1;
        *value_types
            .entry(scval_type_name(&entry.val).to_string())
            .or_insert(0) += 1;
        inspected_entries += 1;
    }
    InstanceStorage {
        entry_count,
        inspected_entries,
        truncated: entry_count > inspected_entries,
        key_types,
        value_types,
    }
}

/// Stable type name for an `ScVal`, used as a bounded counting bucket.
fn scval_type_name(value: &ScVal) -> &'static str {
    match value {
        ScVal::Bool(_) => "bool",
        ScVal::Void => "void",
        ScVal::Error(_) => "error",
        ScVal::U32(_) => "u32",
        ScVal::I32(_) => "i32",
        ScVal::U64(_) => "u64",
        ScVal::I64(_) => "i64",
        ScVal::Timepoint(_) => "timepoint",
        ScVal::Duration(_) => "duration",
        ScVal::U128(_) => "u128",
        ScVal::I128(_) => "i128",
        ScVal::U256(_) => "u256",
        ScVal::I256(_) => "i256",
        ScVal::Bytes(_) => "bytes",
        ScVal::String(_) => "string",
        ScVal::Symbol(_) => "symbol",
        ScVal::Vec(_) => "vec",
        ScVal::Map(_) => "map",
        ScVal::Address(_) => "address",
        ScVal::ContractInstance(_) => "contract_instance",
        ScVal::LedgerKeyContractInstance => "ledger_key_contract_instance",
        ScVal::LedgerKeyNonce(_) => "ledger_key_nonce",
        ScVal::ExecutableTag(_) => "executable_tag",
    }
}

/// Fetch and decode the deployed WASM code for a WASM hash (hex).
///
/// Returns `None` when no code entry exists for the hash.
pub fn deployed_wasm<T: Transport>(
    client: &RpcClient<T>,
    wasm_hash_hex: &str,
) -> Result<Option<Vec<u8>>> {
    let key = contract_code_key(wasm_hash_hex)?;
    let entries = client.get_ledger_entries(&[key])?;
    decode_deployed_wasm(entries.first())
}

/// Fetch deployed WASM using a [`LedgerEntryCache`].
///
/// Repeating the same lookup with the same cache performs one RPC call.
pub fn deployed_wasm_with_cache<T: Transport>(
    client: &RpcClient<T>,
    wasm_hash_hex: &str,
    cache: &LedgerEntryCache,
) -> Result<Option<Vec<u8>>> {
    let key = contract_code_key(wasm_hash_hex)?;
    let entry = cache.get_or_fetch(client, &key)?;
    decode_deployed_wasm(entry.as_ref())
}

fn contract_code_key(wasm_hash_hex: &str) -> Result<String> {
    let bytes = hex::decode(wasm_hash_hex.trim())
        .map_err(|error| ObservatoryError::invalid(format!("invalid wasm hash: {error}")))?;
    let hash: [u8; 32] = bytes
        .try_into()
        .map_err(|_| ObservatoryError::invalid("wasm hash must be 32 bytes"))?;
    let key = LedgerKey::ContractCode(LedgerKeyContractCode { hash: Hash(hash) });
    key.to_xdr_base64(Limits::none()).map_err(|error| {
        ObservatoryError::internal(format!("failed to encode ledger key: {error}"))
    })
}

fn decode_deployed_wasm(entry: Option<&LedgerEntryResult>) -> Result<Option<Vec<u8>>> {
    let Some(entry) = entry else {
        return Ok(None);
    };
    let data = LedgerEntryData::from_xdr_base64(&entry.xdr, Limits::none())
        .map_err(|error| ObservatoryError::decode(format!("invalid ledger entry XDR: {error}")))?;
    let LedgerEntryData::ContractCode(code) = data else {
        return Ok(None);
    };
    check_wasm_size(code.code.len())?;
    Ok(Some(code.code.to_vec()))
}

/// Reject deployed code larger than [`MAX_WASM_BYTES`].
fn check_wasm_size(len: usize) -> Result<()> {
    if len > MAX_WASM_BYTES {
        return Err(ObservatoryError::invalid(format!(
            "deployed WASM is {len} bytes, exceeding the {MAX_WASM_BYTES} byte limit"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use observatory_rpc::{Endpoint, MockTransport};
    use serde_json::json;
    use stellar_xdr::{
        ContractCodeCostInputs, ContractCodeEntry, ContractCodeEntryExt, ContractCodeEntryV1,
        ContractDataEntry, ExtensionPoint, LedgerEntryData, ScContractInstance, ScMap, ScMapEntry,
        WriteXdr,
    };

    fn contract_id() -> String {
        format!("{}", stellar_strkey::Contract([9u8; 32]))
    }

    fn instance_entry(hash_byte: u8) -> LedgerEntryResult {
        instance_entry_with_storage(hash_byte, None)
    }

    fn instance_entry_with_storage(hash_byte: u8, storage: Option<ScMap>) -> LedgerEntryResult {
        let data = LedgerEntryData::ContractData(ContractDataEntry {
            ext: ExtensionPoint::V0,
            contract: ScAddress::Contract(ContractId(Hash([9u8; 32]))),
            key: ScVal::LedgerKeyContractInstance,
            durability: ContractDataDurability::Persistent,
            val: ScVal::ContractInstance(ScContractInstance {
                executable: ContractExecutable::Wasm(Hash([hash_byte; 32])),
                storage,
            }),
        });
        LedgerEntryResult {
            key: String::new(),
            xdr: data.to_xdr_base64(Limits::none()).unwrap(),
            last_modified_ledger_seq: Some(123),
            live_until_ledger_seq: None,
        }
    }

    fn code_entry(code: &[u8]) -> LedgerEntryResult {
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
            hash: Hash([5u8; 32]),
            code: code.to_vec().try_into().unwrap(),
        });
        LedgerEntryResult {
            key: String::new(),
            xdr: data.to_xdr_base64(Limits::none()).unwrap(),
            last_modified_ledger_seq: Some(1),
            live_until_ledger_seq: None,
        }
    }

    #[test]
    fn parses_contract_id_and_builds_key() {
        let id = contract_id();
        assert_eq!(contract_id_hash(&id).unwrap(), [9u8; 32]);
        let key = contract_instance_key(&id).unwrap();
        assert!(!key.is_empty());
    }

    #[test]
    fn rejects_non_contract_strkey() {
        let account = stellar_strkey::ed25519::PublicKey([0u8; 32]).to_string();
        assert!(contract_id_hash(&account).is_err());
        assert!(contract_id_hash("not-a-strkey").is_err());
    }

    #[test]
    fn decodes_wasm_hash() {
        let entry = instance_entry(7);
        assert_eq!(
            decode_wasm_hash(&entry).unwrap(),
            Some(hex::encode([7u8; 32]))
        );
    }

    #[test]
    fn instance_storage_is_summarized_without_values() {
        let storage = ScMap::try_from(vec![
            ScMapEntry {
                key: ScVal::U32(1),
                val: ScVal::Bool(true),
            },
            ScMapEntry {
                key: ScVal::U32(2),
                val: ScVal::I32(-1),
            },
            ScMapEntry {
                key: ScVal::Bool(false),
                val: ScVal::Void,
            },
        ])
        .unwrap();
        let entry = instance_entry_with_storage(3, Some(storage));
        let transport = instance_transport(&entry);
        let client = RpcClient::new(Endpoint::parse("https://example.org").unwrap(), transport);

        let info = inspect(&client, &contract_id()).unwrap();
        let summary = info.storage.expect("storage is present");
        assert_eq!(summary.entry_count, 3);
        assert_eq!(summary.inspected_entries, 3);
        assert!(!summary.truncated);
        assert_eq!(
            summary.key_types,
            BTreeMap::from([("bool".to_string(), 1), ("u32".to_string(), 2)])
        );
        assert_eq!(
            summary.value_types,
            BTreeMap::from([
                ("bool".to_string(), 1),
                ("i32".to_string(), 1),
                ("void".to_string(), 1)
            ])
        );
        assert_eq!(info.wasm_hash, Some(hex::encode([3u8; 32])));
    }

    #[test]
    fn oversized_instance_storage_is_bounded() {
        let entries: Vec<ScMapEntry> = (0..MAX_STORAGE_ENTRIES_INSPECTED + 5)
            .map(|index| ScMapEntry {
                key: ScVal::U32(index as u32),
                val: ScVal::U32(index as u32),
            })
            .collect();
        let entry = instance_entry_with_storage(4, Some(ScMap::try_from(entries).unwrap()));
        let transport = instance_transport(&entry);
        let client = RpcClient::new(Endpoint::parse("https://example.org").unwrap(), transport);

        let summary = inspect(&client, &contract_id())
            .unwrap()
            .storage
            .expect("storage is present");
        assert_eq!(summary.entry_count, MAX_STORAGE_ENTRIES_INSPECTED + 5);
        assert_eq!(summary.inspected_entries, MAX_STORAGE_ENTRIES_INSPECTED);
        assert!(summary.truncated);
        assert_eq!(
            summary.key_types.values().sum::<usize>(),
            MAX_STORAGE_ENTRIES_INSPECTED
        );
        assert_eq!(summary.key_types, summary.value_types);
    }

    #[test]
    fn instance_without_storage_reports_none() {
        let entry = instance_entry(3);
        let transport = instance_transport(&entry);
        let client = RpcClient::new(Endpoint::parse("https://example.org").unwrap(), transport);
        assert_eq!(inspect(&client, &contract_id()).unwrap().storage, None);
    }

    #[test]
    fn mock_deployment_inspection() {
        let entry = instance_entry(3);
        let transport = MockTransport::new().with_result(
            "getLedgerEntries",
            json!({ "entries": [ {
                "key": entry.key,
                "xdr": entry.xdr,
                "lastModifiedLedgerSeq": 123
            } ] }),
        );
        let client = RpcClient::new(Endpoint::parse("https://example.org").unwrap(), transport);
        let info = inspect(&client, &contract_id()).unwrap();
        assert!(info.found);
        assert_eq!(info.wasm_hash, Some(hex::encode([3u8; 32])));
        assert_eq!(info.last_modified_ledger_seq, Some(123));
    }

    #[test]
    fn missing_deployment_is_reported() {
        let transport =
            MockTransport::new().with_result("getLedgerEntries", json!({ "entries": [] }));
        let client = RpcClient::new(Endpoint::parse("https://example.org").unwrap(), transport);
        let info = inspect(&client, &contract_id()).unwrap();
        assert!(!info.found);
        assert_eq!(info.wasm_hash, None);
    }

    #[test]
    fn fetches_deployed_wasm_bytes() {
        let wasm = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        let entry = code_entry(&wasm);
        let transport = MockTransport::new().with_result(
            "getLedgerEntries",
            json!({ "entries": [ { "key": "", "xdr": entry.xdr } ] }),
        );
        let client = RpcClient::new(Endpoint::parse("https://example.org").unwrap(), transport);
        let fetched = deployed_wasm(&client, &hex::encode([5u8; 32])).unwrap();
        assert_eq!(fetched, Some(wasm.to_vec()));
    }

    #[test]
    fn rejects_deployed_wasm_over_the_documented_limit() {
        assert!(check_wasm_size(MAX_WASM_BYTES).is_ok());
        let error = check_wasm_size(MAX_WASM_BYTES + 1).unwrap_err();
        assert_eq!(error.code(), observatory_core::ErrorCode::InvalidInput);
        assert!(
            error
                .to_string()
                .contains("exceeding the 67108864 byte limit"),
            "{error}"
        );
    }

    #[test]
    fn deployed_wasm_missing_entry_is_none() {
        let transport =
            MockTransport::new().with_result("getLedgerEntries", json!({ "entries": [] }));
        let client = RpcClient::new(Endpoint::parse("https://example.org").unwrap(), transport);
        assert_eq!(
            deployed_wasm(&client, &hex::encode([5u8; 32])).unwrap(),
            None
        );
    }

    #[test]
    fn deployed_wasm_rejects_bad_hash() {
        let transport = MockTransport::new();
        let client = RpcClient::new(Endpoint::parse("https://example.org").unwrap(), transport);
        assert!(deployed_wasm(&client, "not-hex").is_err());
        assert!(deployed_wasm(&client, &hex::encode([1u8; 8])).is_err());
    }

    fn instance_transport(entry: &LedgerEntryResult) -> MockTransport {
        MockTransport::new().with_result(
            "getLedgerEntries",
            json!({ "entries": [ {
                "key": entry.key,
                "xdr": entry.xdr,
                "lastModifiedLedgerSeq": 123
            } ] }),
        )
    }

    #[test]
    fn repeated_cached_lookup_calls_the_transport_once() {
        let entry = instance_entry(3);
        let transport = instance_transport(&entry);
        let client = RpcClient::new(Endpoint::parse("https://example.org").unwrap(), &transport);
        let cache = LedgerEntryCache::with_default_capacity();

        let first = inspect_with_cache(&client, &contract_id(), &cache).unwrap();
        let second = inspect_with_cache(&client, &contract_id(), &cache).unwrap();

        assert_eq!(first, second);
        assert_eq!(transport.calls(), vec!["getLedgerEntries".to_string()]);
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn cached_misses_are_reused_too() {
        let transport =
            MockTransport::new().with_result("getLedgerEntries", json!({ "entries": [] }));
        let client = RpcClient::new(Endpoint::parse("https://example.org").unwrap(), &transport);
        let cache = LedgerEntryCache::new(4);

        assert!(
            !inspect_with_cache(&client, &contract_id(), &cache)
                .unwrap()
                .found
        );
        assert!(
            !inspect_with_cache(&client, &contract_id(), &cache)
                .unwrap()
                .found
        );

        assert_eq!(transport.calls().len(), 1);
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn cache_capacity_is_bounded_and_zero_disables_it() {
        let entry = instance_entry(3);
        let transport = instance_transport(&entry);
        let client = RpcClient::new(Endpoint::parse("https://example.org").unwrap(), &transport);

        let bounded = LedgerEntryCache::new(1);
        let other = format!("{}", stellar_strkey::Contract([8u8; 32]));
        let _ = inspect_with_cache(&client, &contract_id(), &bounded).unwrap();
        let _ = inspect_with_cache(&client, &other, &bounded).unwrap();
        assert_eq!(bounded.len(), 1);

        let disabled = LedgerEntryCache::new(0);
        let _ = inspect_with_cache(&client, &contract_id(), &disabled).unwrap();
        let _ = inspect_with_cache(&client, &contract_id(), &disabled).unwrap();
        assert!(disabled.is_empty());
        assert_eq!(transport.calls().len(), 4);
    }

    #[test]
    fn deployed_wasm_cache_calls_the_transport_once() {
        let wasm = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        let entry = code_entry(&wasm);
        let transport = MockTransport::new().with_result(
            "getLedgerEntries",
            json!({ "entries": [ { "key": "", "xdr": entry.xdr } ] }),
        );
        let client = RpcClient::new(Endpoint::parse("https://example.org").unwrap(), &transport);
        let cache = LedgerEntryCache::with_default_capacity();
        let hash = hex::encode([5u8; 32]);

        assert_eq!(
            deployed_wasm_with_cache(&client, &hash, &cache).unwrap(),
            Some(wasm.to_vec())
        );
        assert_eq!(
            deployed_wasm_with_cache(&client, &hash, &cache).unwrap(),
            Some(wasm.to_vec())
        );

        assert_eq!(transport.calls().len(), 1);
        cache.clear();
        assert!(cache.is_empty());
    }

    fn spec_module(functions: &[&str]) -> Vec<u8> {
        let entries = functions
            .iter()
            .map(|name| observatory_testutil::spec::spec_function(name, &[], None))
            .collect::<Vec<_>>();
        observatory_testutil::module_with_spec(&entries)
    }

    #[test]
    fn network_contract_reports_corrupt_spec_as_error_and_absent_spec_as_none() {
        let corrupt = observatory_testutil::module_with_custom_section(
            observatory_testutil::CONTRACT_SPEC_SECTION,
            &[0, 0, 0],
        );
        let error = network_contract_from_wasm("mainnet", None, &corrupt).unwrap_err();
        assert!(
            error.to_string().contains("truncated spec entry"),
            "{error}"
        );

        let absent =
            network_contract_from_wasm("mainnet", None, &observatory_testutil::minimal_module())
                .unwrap();
        assert!(absent.interface.is_none());
        assert!(absent.interface_sha256.is_none());
    }

    #[test]
    fn identical_contracts_match_on_hash_and_interface() {
        let wasm = spec_module(&["hello"]);
        let left = network_contract_from_wasm("mainnet", Some(&contract_id()), &wasm).unwrap();
        let right = network_contract_from_wasm("testnet", Some(&contract_id()), &wasm).unwrap();

        let comparison = compare_networks(left, right);

        assert_eq!(comparison.hash, ComparisonVerdict::Match);
        assert_eq!(comparison.interface, ComparisonVerdict::Match);
        assert!(comparison
            .interface_diff
            .as_ref()
            .is_some_and(|diff| diff.changes.is_empty()));
    }

    #[test]
    fn differing_artifacts_report_a_hash_mismatch_only() {
        let left = network_contract_from_wasm("mainnet", None, &spec_module(&["hello"])).unwrap();
        let mut other = spec_module(&["hello"]);
        other.extend(observatory_testutil::custom_section("build", b"different"));
        let right = network_contract_from_wasm("testnet", None, &other).unwrap();

        let comparison = compare_networks(left, right);

        assert_eq!(comparison.hash, ComparisonVerdict::Mismatch);
        assert_eq!(comparison.interface, ComparisonVerdict::Match);
        assert!(comparison
            .interface_diff
            .as_ref()
            .is_some_and(|diff| diff.changes.is_empty()));
    }

    #[test]
    fn differing_interfaces_report_per_change_detail() {
        let left =
            network_contract_from_wasm("mainnet", None, &spec_module(&["hello", "extra"])).unwrap();
        let right = network_contract_from_wasm("testnet", None, &spec_module(&["hello"])).unwrap();

        let comparison = compare_networks(left, right);

        assert_eq!(comparison.hash, ComparisonVerdict::Mismatch);
        assert_eq!(comparison.interface, ComparisonVerdict::Mismatch);
        let diff = comparison
            .interface_diff
            .expect("both interfaces are known");
        assert!(diff.changes.iter().any(|change| {
            change.path == "function::extra"
                && change.severity == observatory_diff::Severity::Breaking
        }));
        assert!(!diff.changes.is_empty());
    }

    #[test]
    fn rpc_source_loads_the_deployed_hash_and_interface() {
        let wasm = spec_module(&["hello"]);
        let instance = instance_entry(5);
        let code = code_entry(&wasm);
        let transport = MockTransport::from_json(&json!({ "getLedgerEntries": { "__sequence": [
            { "entries": [ { "key": instance.key, "xdr": instance.xdr } ] },
            { "entries": [ { "key": code.key, "xdr": code.xdr } ] }
        ] } }))
        .unwrap();
        let client = RpcClient::new(Endpoint::parse("https://example.org").unwrap(), transport);

        let contract = network_contract_from_rpc(&client, &contract_id(), "mainnet").unwrap();

        assert_eq!(contract.network, "mainnet");
        assert_eq!(contract.wasm_hash, Some(hex::encode([5u8; 32])));
        assert!(contract.interface.is_some());
        assert!(contract.interface_sha256.is_some());
    }

    fn instance_entry_hash(hash: [u8; 32]) -> LedgerEntryResult {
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
        LedgerEntryResult {
            key: String::new(),
            xdr: data.to_xdr_base64(Limits::none()).unwrap(),
            last_modified_ledger_seq: Some(123),
            live_until_ledger_seq: None,
        }
    }

    fn instance_entry_non_wasm() -> LedgerEntryResult {
        let data = LedgerEntryData::ContractData(ContractDataEntry {
            ext: ExtensionPoint::V0,
            contract: ScAddress::Contract(ContractId(Hash([9u8; 32]))),
            key: ScVal::LedgerKeyContractInstance,
            durability: ContractDataDurability::Persistent,
            val: ScVal::ContractInstance(ScContractInstance {
                executable: ContractExecutable::StellarAsset,
                storage: None,
            }),
        });
        LedgerEntryResult {
            key: String::new(),
            xdr: data.to_xdr_base64(Limits::none()).unwrap(),
            last_modified_ledger_seq: Some(123),
            live_until_ledger_seq: None,
        }
    }

    fn sequence_transport(
        instance: &LedgerEntryResult,
        code: Option<&LedgerEntryResult>,
    ) -> MockTransport {
        let mut results =
            vec![json!({ "entries": [ { "key": instance.key, "xdr": instance.xdr } ] })];
        if let Some(code) = code {
            results.push(json!({ "entries": [ { "key": code.key, "xdr": code.xdr } ] }));
        } else {
            results.push(json!({ "entries": [] }));
        }
        MockTransport::new().with_sequence("getLedgerEntries", results)
    }

    fn client_for(transport: MockTransport) -> RpcClient<MockTransport> {
        RpcClient::new(Endpoint::parse("https://example.org").unwrap(), transport)
    }

    fn wasm_hash_bytes(wasm: &[u8]) -> ([u8; 32], String) {
        let hex_hash = observatory_wasm::artifact_fingerprint(wasm);
        let bytes: [u8; 32] = hex::decode(&hex_hash).unwrap().try_into().unwrap();
        (bytes, hex_hash)
    }

    #[test]
    fn verify_executable_hash_reports_verified_for_matching_code() {
        let wasm = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        let (hash_bytes, hash_hex) = wasm_hash_bytes(&wasm);
        let instance = instance_entry_hash(hash_bytes);
        let code = code_entry(&wasm);
        let client = client_for(sequence_transport(&instance, Some(&code)));

        let check = verify_executable_hash(&client, &contract_id()).unwrap();
        assert_eq!(check.status, ExecutableHashStatus::Verified);
        assert_eq!(check.expected_hash.as_deref(), Some(hash_hex.as_str()));
        assert_eq!(check.actual_hash.as_deref(), Some(hash_hex.as_str()));
    }

    #[test]
    fn verify_executable_hash_reports_mismatch_with_both_hashes() {
        let wasm = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        let (hash_bytes, expected_hex) = wasm_hash_bytes(&wasm);
        let altered = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x01];
        let (_, actual_hex) = wasm_hash_bytes(&altered);
        let instance = instance_entry_hash(hash_bytes);
        let code = code_entry(&altered);
        let client = client_for(sequence_transport(&instance, Some(&code)));

        let check = verify_executable_hash(&client, &contract_id()).unwrap();
        assert_eq!(check.status, ExecutableHashStatus::Mismatch);
        assert_eq!(check.expected_hash.as_deref(), Some(expected_hex.as_str()));
        assert_eq!(check.actual_hash.as_deref(), Some(actual_hex.as_str()));
        assert_ne!(check.expected_hash, check.actual_hash);
        assert!(check.detail.contains(&expected_hex));
        assert!(check.detail.contains(&actual_hex));
    }

    #[test]
    fn verify_executable_hash_reports_unavailable_when_code_missing() {
        let wasm = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        let (hash_bytes, hash_hex) = wasm_hash_bytes(&wasm);
        let instance = instance_entry_hash(hash_bytes);
        let client = client_for(sequence_transport(&instance, None));

        let check = verify_executable_hash(&client, &contract_id()).unwrap();
        assert_eq!(check.status, ExecutableHashStatus::Unavailable);
        assert_eq!(check.expected_hash.as_deref(), Some(hash_hex.as_str()));
        assert_eq!(check.actual_hash, None);
        assert_ne!(check.status, ExecutableHashStatus::Mismatch);
    }

    #[test]
    fn verify_executable_hash_skips_non_wasm_instances() {
        let instance = instance_entry_non_wasm();
        let transport = MockTransport::new().with_result(
            "getLedgerEntries",
            json!({ "entries": [ { "key": instance.key, "xdr": instance.xdr } ] }),
        );
        let client = client_for(transport);

        let check = verify_executable_hash(&client, &contract_id()).unwrap();
        assert_eq!(check.status, ExecutableHashStatus::NotApplicable);
        assert_eq!(check.expected_hash, None);
        assert_eq!(check.actual_hash, None);
    }

    #[test]
    fn verify_executable_hash_reports_rpc_failures_separately() {
        let transport = MockTransport::new().with_error("getLedgerEntries", -32000, "boom");
        let client = client_for(transport);

        let check = verify_executable_hash(&client, &contract_id()).unwrap();
        assert_eq!(check.status, ExecutableHashStatus::Error);
        assert!(check.detail.contains("RPC failure"));
        assert_ne!(check.status, ExecutableHashStatus::Mismatch);
    }

    #[test]
    fn inspect_with_executable_check_populates_the_check() {
        let wasm = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        let (hash_bytes, _) = wasm_hash_bytes(&wasm);
        let instance = instance_entry_hash(hash_bytes);
        let code = code_entry(&wasm);
        let client = client_for(sequence_transport(&instance, Some(&code)));

        let info = inspect_with_executable_check(&client, &contract_id()).unwrap();
        let check = info.executable_hash_check.expect("check populated");
        assert_eq!(check.status, ExecutableHashStatus::Verified);
    }

    #[test]
    fn check_executable_hash_handles_missing_inputs() {
        let wasm = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        assert_eq!(
            check_executable_hash(None, Some(&wasm)).status,
            ExecutableHashStatus::NotApplicable
        );
        let hash = observatory_wasm::artifact_fingerprint(&wasm);
        assert_eq!(
            check_executable_hash(Some(&hash), None).status,
            ExecutableHashStatus::Unavailable
        );
    }

    fn manifest_side(path: &str) -> ManifestSide {
        ManifestSide {
            wasm: Some(PathBuf::from(path)),
            fixture: None,
            network: None,
        }
    }

    fn manifest_entry(name: &str) -> ManifestContract {
        ManifestContract {
            name: name.to_string(),
            contract: None,
            left: manifest_side("left.wasm"),
            right: manifest_side("right.wasm"),
        }
    }

    #[test]
    fn manifest_accepts_valid_entries() {
        let manifest = ComparisonManifest {
            version: MANIFEST_VERSION,
            contracts: vec![manifest_entry("token"), manifest_entry("vault")],
        };
        validate_manifest(&manifest).unwrap();
    }

    #[test]
    fn manifest_rejects_unsupported_version() {
        let text = r#"{"version":2,"contracts":[{"name":"token","left":{"wasm":"a.wasm"},"right":{"wasm":"b.wasm"}}]}"#;
        let error = parse_manifest(text).unwrap_err();
        assert!(error.to_string().contains("unsupported manifest version 2"));
    }

    #[test]
    fn manifest_rejects_empty_contract_list() {
        let text = r#"{"version":1,"contracts":[]}"#;
        let error = parse_manifest(text).unwrap_err();
        assert!(error.to_string().contains("at least one contract"));
    }

    #[test]
    fn manifest_rejects_unknown_fields() {
        let text = r#"{"version":1,"contracts":[],"extra":true}"#;
        let error = parse_manifest(text).unwrap_err();
        assert!(error.to_string().contains("invalid deployment manifest"));
    }

    #[test]
    fn manifest_rejects_duplicate_names_with_path() {
        let mut manifest = ComparisonManifest {
            version: MANIFEST_VERSION,
            contracts: vec![manifest_entry("token"), manifest_entry("token")],
        };
        manifest.contracts[1].name = "token".to_string();
        let error = validate_manifest(&manifest).unwrap_err();
        assert!(error.to_string().contains("contracts[1].name"));
    }

    #[test]
    fn manifest_rejects_empty_name_with_path() {
        let manifest = ComparisonManifest {
            version: MANIFEST_VERSION,
            contracts: vec![manifest_entry("  ")],
        };
        let error = validate_manifest(&manifest).unwrap_err();
        assert!(error.to_string().contains("contracts[0].name"));
    }

    #[test]
    fn manifest_requires_exactly_one_source_per_side() {
        let mut manifest = ComparisonManifest {
            version: MANIFEST_VERSION,
            contracts: vec![manifest_entry("token")],
        };
        manifest.contracts[0].left.fixture = Some(PathBuf::from("fixture.json"));
        let error = validate_manifest(&manifest).unwrap_err();
        assert!(error.to_string().contains("contracts[0].left"));

        manifest.contracts[0].left.fixture = None;
        manifest.contracts[0].left.wasm = None;
        let error = validate_manifest(&manifest).unwrap_err();
        assert!(error.to_string().contains("contracts[0].left"));
    }

    #[test]
    fn manifest_requires_contract_for_fixture_side() {
        let mut manifest = ComparisonManifest {
            version: MANIFEST_VERSION,
            contracts: vec![manifest_entry("token")],
        };
        let mut side = manifest_side("fixture.json");
        side.wasm = None;
        side.fixture = Some(PathBuf::from("fixture.json"));
        manifest.contracts[0].right = side;
        let error = validate_manifest(&manifest).unwrap_err();
        assert!(error
            .to_string()
            .contains("contracts[0].right.fixture requires `contract`"));
    }

    #[test]
    fn manifest_report_summarizes_match_mismatch_and_error() {
        let wasm = spec_module(&["hello"]);
        let other = spec_module(&["hello", "extra"]);
        let matched = compare_networks(
            network_contract_from_wasm("mainnet", None, &wasm).unwrap(),
            network_contract_from_wasm("testnet", None, &wasm).unwrap(),
        );
        let mismatched = compare_networks(
            network_contract_from_wasm("mainnet", None, &wasm).unwrap(),
            network_contract_from_wasm("testnet", None, &other).unwrap(),
        );
        let report = build_manifest_report(
            MANIFEST_VERSION,
            vec![
                ManifestEntryOutcome {
                    name: "same".to_string(),
                    contract_id: None,
                    left_network: "mainnet".to_string(),
                    right_network: "testnet".to_string(),
                    result: Ok(matched),
                },
                ManifestEntryOutcome {
                    name: "different".to_string(),
                    contract_id: None,
                    left_network: "mainnet".to_string(),
                    right_network: "testnet".to_string(),
                    result: Ok(mismatched),
                },
                ManifestEntryOutcome {
                    name: "failed".to_string(),
                    contract_id: Some(contract_id()),
                    left_network: "mainnet".to_string(),
                    right_network: "testnet".to_string(),
                    result: Err(ObservatoryError::invalid("fixture unavailable")),
                },
            ],
        );

        assert_eq!(report.version, MANIFEST_VERSION);
        assert_eq!(report.summary.total, 3);
        assert_eq!(report.summary.matched, 1);
        assert_eq!(report.summary.mismatched, 1);
        assert_eq!(report.summary.unknown, 0);
        assert_eq!(report.summary.errors, 1);
        assert_eq!(report.summary.hash, ComparisonVerdict::Mismatch);
        assert_eq!(report.summary.interface, ComparisonVerdict::Mismatch);
        assert!(report.contracts[0].comparison.is_some());
        assert!(report.contracts[2].comparison.is_none());
        assert!(report.contracts[2]
            .error
            .as_deref()
            .is_some_and(|error| error.contains("fixture unavailable")));
        assert_eq!(
            report.contracts[2].contract_id.as_deref(),
            Some(contract_id().as_str())
        );
    }

    #[test]
    fn manifest_report_aggregates_unknown_verdicts() {
        let unknown_contract = || NetworkContract {
            network: "mainnet".to_string(),
            contract_id: None,
            wasm_hash: None,
            live_until_ledger_seq: None,
            interface_sha256: None,
            executable_hash_check: None,
            interface: None,
        };
        let report = build_manifest_report(
            MANIFEST_VERSION,
            vec![ManifestEntryOutcome {
                name: "unknown".to_string(),
                contract_id: None,
                left_network: "mainnet".to_string(),
                right_network: "testnet".to_string(),
                result: Ok(compare_networks(unknown_contract(), unknown_contract())),
            }],
        );
        assert_eq!(report.summary.unknown, 1);
        assert_eq!(report.summary.hash, ComparisonVerdict::Unknown);
        assert_eq!(report.summary.interface, ComparisonVerdict::Unknown);
    }
}
