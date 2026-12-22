//! Bounded, deterministic contract interface and artifact heuristics.
//!
//! These checks are intentionally narrow and fully deterministic. They are
//! **not** a security audit and must not be presented as one. Heuristics marked
//! `experimental` may change or be removed.
//!
//! Each check emits a finding with a stable id so CI can suppress or track
//! individual rules.

use std::collections::{BTreeMap, BTreeSet};

use observatory_core::{ObservatoryError, Result};
use observatory_interface::ContractInterface;
use observatory_spec::{SpecSeverity, SpecType};
use observatory_wasm::{WasmReport, CONTRACT_ENV_META_SECTION, CONTRACT_META_SECTION};
use serde::{Deserialize, Serialize};

/// Overall audit status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum AuditStatus {
    /// No findings.
    Pass,
    /// Only warnings.
    Warn,
    /// At least one error.
    Error,
}

/// Severity of a single finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum FindingSeverity {
    /// A non-fatal issue.
    Warn,
    /// A definite inconsistency.
    Error,
}

/// A single audit finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// Stable rule id, for example `interface.empty-name`.
    pub id: String,
    /// Severity.
    pub severity: FindingSeverity,
    /// Human-readable explanation.
    pub message: String,
    /// Optional stable path.
    pub path: Option<String>,
    /// Whether the rule is experimental.
    pub experimental: bool,
}

/// The result of running heuristics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditReport {
    /// Overall status.
    pub status: AuditStatus,
    /// Findings, deterministically ordered by id then path.
    pub findings: Vec<Finding>,
    /// Findings hidden by a baseline suppression, counted separately.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub suppressed: usize,
    /// Findings that matched a comparison baseline and are therefore not new.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub baselined_findings: Vec<Finding>,
    /// Baseline entries that matched no current finding.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removed_findings: Vec<BaselineEntry>,
    /// Effective CLI rule filter, when rule filters were requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_filter: Option<RuleFilterMetadata>,
}

fn is_zero(value: &usize) -> bool {
    *value == 0
}

/// A baseline suppression file.
///
/// Suppressions are keyed by rule id and, optionally, a finding path. A
/// suppression without a path matches every finding with that rule id. Every
/// suppression states a reason so CI history explains why it exists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct SuppressionFile {
    /// The suppressions, in file order.
    #[serde(default)]
    pub suppressions: Vec<Suppression>,
}

/// One baseline suppression.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Suppression {
    /// The rule id to hide, for example `artifact.no-code`.
    pub rule: String,
    /// Exact finding path to hide; absent hides the rule at every path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Why the finding is accepted. Required and non-empty.
    pub reason: String,
    /// Last day the suppression applies (`YYYY-MM-DD`, inclusive).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<String>,
}

impl SuppressionFile {
    /// Validate every suppression against the rule registry and its fields.
    ///
    /// `today` is an ISO `YYYY-MM-DD` date used only to check expiry syntax;
    /// expired suppressions are inactive, not errors.
    pub fn validate(&self, today: &str) -> Result<()> {
        validate_date(today)?;
        for suppression in &self.suppressions {
            validate_rule_id(&suppression.rule)?;
            if suppression.reason.trim().is_empty() {
                return Err(ObservatoryError::invalid(format!(
                    "suppression for rule `{}` must state a reason",
                    suppression.rule
                )));
            }
            if suppression
                .path
                .as_deref()
                .is_some_and(|path| path.trim().is_empty())
            {
                return Err(ObservatoryError::invalid(format!(
                    "suppression for rule `{}` has an empty path",
                    suppression.rule
                )));
            }
            if let Some(expires) = &suppression.expires {
                validate_date(expires).map_err(|_| {
                    ObservatoryError::invalid(format!(
                        "suppression for rule `{}` has invalid expiry `{expires}`; expected YYYY-MM-DD",
                        suppression.rule
                    ))
                })?;
            }
        }
        Ok(())
    }
}

impl Suppression {
    fn matches(&self, finding: &Finding, today: &str) -> bool {
        self.rule == finding.id
            && self
                .path
                .as_ref()
                .is_none_or(|path| finding.path.as_ref() == Some(path))
            && !self
                .expires
                .as_deref()
                .is_some_and(|expires| expires < today)
    }
}

/// Days before an active suppression expires when it is reported as expiring soon.
pub const SUPPRESSION_EXPIRY_WARNING_DAYS: u32 = 30;

/// Stable identifier for a suppression entry, without its reason text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuppressionIdentifier {
    /// The suppressed rule id.
    pub rule: String,
    /// The exact finding path, when the suppression is path-specific.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

/// How many findings one suppression entry matched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuppressionMatchCount {
    /// The suppressed rule id.
    pub rule: String,
    /// The exact finding path, when the suppression is path-specific.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Number of findings matched during this application.
    pub matched_findings: usize,
}

/// An active suppression that expires within the warning window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpiringSuppression {
    /// The suppressed rule id.
    pub rule: String,
    /// The exact finding path, when the suppression is path-specific.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Expiry date (`YYYY-MM-DD`), inclusive.
    pub expires: String,
    /// Days from `today` until the suppression stops applying.
    pub days_remaining: u32,
}

/// Additive diagnostic summary for applying a suppression file.
///
/// The summary never includes suppression reasons, so diagnostics expose only
/// rule and path identifiers and the expiry date.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuppressionSummary {
    /// Total suppression entries in the file.
    pub total_entries: usize,
    /// Entries that matched at least one finding.
    pub matched_entries: usize,
    /// Findings hidden during this application.
    pub suppressed_findings: usize,
    /// Per-entry match counts, in file order.
    pub entries: Vec<SuppressionMatchCount>,
    /// Entries that matched no finding, in file order.
    pub unmatched_entries: Vec<SuppressionIdentifier>,
    /// Active entries expiring soon, in file order.
    pub expiring_soon: Vec<ExpiringSuppression>,
    /// Warning window used for [`SuppressionSummary::expiring_soon`], in days.
    pub expiry_warning_days: u32,
}

impl SuppressionSummary {
    /// Whether there is nothing to report: no unmatched and no near-expiry entries.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.unmatched_entries.is_empty() && self.expiring_soon.is_empty()
    }
}

/// One finding identity in a comparison baseline.
///
/// Identity is the rule id, the finding path (location), and an optional
/// artifact context. Message text and severity are deliberately excluded, so
/// rewording a message never hides a finding while a new rule or changed path
/// is always reported as new.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineEntry {
    /// Stable rule id, for example `artifact.no-code`.
    #[serde(alias = "id")]
    pub rule: String,
    /// Exact finding path, when the finding has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Optional artifact context (for example an artifact SHA-256).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact: Option<String>,
}

impl BaselineEntry {
    fn validate(&self) -> Result<()> {
        validate_rule_id(&self.rule)?;
        if self
            .path
            .as_deref()
            .is_some_and(|path| path.trim().is_empty())
        {
            return Err(ObservatoryError::invalid(format!(
                "baseline entry for rule `{}` has an empty path",
                self.rule
            )));
        }
        if self
            .artifact
            .as_deref()
            .is_some_and(|artifact| artifact.trim().is_empty())
        {
            return Err(ObservatoryError::invalid(format!(
                "baseline entry for rule `{}` has an empty artifact context",
                self.rule
            )));
        }
        Ok(())
    }

    fn matches(
        &self,
        finding: &Finding,
        baseline_artifact: Option<&str>,
        current_artifact: Option<&str>,
    ) -> bool {
        let expected_artifact = self.artifact.as_deref().or(baseline_artifact);
        self.rule == finding.id
            && self.path == finding.path
            && expected_artifact.is_none_or(|expected| current_artifact == Some(expected))
    }
}

/// A comparison baseline derived from previous audit reports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditBaseline {
    /// Optional artifact context applied to entries without their own context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact: Option<String>,
    /// Known baselined finding identities.
    #[serde(default)]
    pub findings: Vec<BaselineEntry>,
}

/// Result of comparing a current audit report against a baseline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineComparison {
    /// Report containing only new findings; baselined and removed entries are
    /// attached as additive fields.
    pub report: AuditReport,
    /// Findings that were not present in the baseline.
    pub new_findings: Vec<Finding>,
    /// Current findings that matched the baseline.
    pub baselined_findings: Vec<Finding>,
    /// Baseline entries that matched no current finding.
    pub removed_findings: Vec<BaselineEntry>,
}

impl BaselineComparison {
    /// Number of new findings.
    #[must_use]
    pub fn new_count(&self) -> usize {
        self.new_findings.len()
    }

    /// Number of current findings that matched the baseline.
    #[must_use]
    pub fn baselined_count(&self) -> usize {
        self.baselined_findings.len()
    }

    /// Number of baseline entries no longer present.
    #[must_use]
    pub fn removed_count(&self) -> usize {
        self.removed_findings.len()
    }
}

impl AuditBaseline {
    /// Build a baseline from an audit report, without artifact context.
    #[must_use]
    pub fn from_report(report: &AuditReport) -> Self {
        Self::from_report_with_artifact(report, None)
    }

    /// Build a baseline from an audit report with optional artifact context.
    #[must_use]
    pub fn from_report_with_artifact(report: &AuditReport, artifact: Option<&str>) -> Self {
        AuditBaseline {
            artifact: artifact.map(str::to_string),
            findings: report
                .findings
                .iter()
                .map(|finding| BaselineEntry {
                    rule: finding.id.clone(),
                    path: finding.path.clone(),
                    artifact: None,
                })
                .collect(),
        }
    }

    /// Validate every rule id and field.
    pub fn validate(&self) -> Result<()> {
        if self
            .artifact
            .as_deref()
            .is_some_and(|artifact| artifact.trim().is_empty())
        {
            return Err(ObservatoryError::invalid(
                "baseline artifact context must not be empty",
            ));
        }
        for entry in &self.findings {
            entry.validate()?;
        }
        Ok(())
    }

    /// Parse a JSON baseline derived from an existing audit report.
    ///
    /// Accepts an `inspect` or `security` report envelope, a bare audit report,
    /// a CLI `data.audit` payload, or an `audit.baseline` document. Other report
    /// kinds and malformed documents are rejected with a descriptive error.
    pub fn parse_json(text: &str) -> Result<Self> {
        let value: serde_json::Value = serde_json::from_str(text).map_err(|error| {
            ObservatoryError::invalid(format!("invalid baseline JSON: {error}"))
        })?;
        Self::from_value(&value)
    }

    /// Parse a baseline from an already-decoded JSON value.
    pub fn from_value(value: &serde_json::Value) -> Result<Self> {
        let object = value
            .as_object()
            .ok_or_else(|| ObservatoryError::invalid("baseline must be a JSON object"))?;
        let mut artifact = object
            .get("artifact")
            .and_then(serde_json::Value::as_str)
            .map(str::to_string);
        let audit_value = match object.get("kind").and_then(serde_json::Value::as_str) {
            Some("inspect") => {
                let data = object
                    .get("data")
                    .and_then(serde_json::Value::as_object)
                    .ok_or_else(|| {
                        ObservatoryError::invalid("inspect baseline is missing `data`")
                    })?;
                if let Some(wasm_artifact) = data
                    .get("wasm")
                    .and_then(|wasm| wasm.get("artifact_sha256"))
                    .and_then(serde_json::Value::as_str)
                {
                    artifact = Some(wasm_artifact.to_string());
                }
                match data.get("audit") {
                    Some(audit) if audit.is_object() => audit,
                    _ => {
                        return Err(ObservatoryError::invalid(
                            "inspect baseline has no `audit` findings; use an `inspect --security` report",
                        ))
                    }
                }
            }
            Some("security") => match object.get("data") {
                Some(data) if data.is_object() => data,
                _ => {
                    return Err(ObservatoryError::invalid(
                        "security baseline is missing `data`",
                    ))
                }
            },
            Some("audit.baseline") => value,
            Some(other) => {
                return Err(ObservatoryError::invalid(format!(
                    "baseline report kind `{other}` is not an audit report; expected `inspect`, `security`, or `audit.baseline`"
                )))
            }
            None => match object.get("audit") {
                Some(audit) if audit.is_object() => audit,
                _ => value,
            },
        };
        let findings = audit_value
            .get("findings")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| {
                ObservatoryError::invalid(
                    "baseline has no `findings` array; expected an audit report or baseline JSON",
                )
            })?;
        let mut entries = Vec::with_capacity(findings.len());
        for (index, item) in findings.iter().enumerate() {
            let entry = item.as_object().ok_or_else(|| {
                ObservatoryError::invalid(format!("baseline finding #{index} must be an object"))
            })?;
            let rule = entry
                .get("rule")
                .or_else(|| entry.get("id"))
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| {
                    ObservatoryError::invalid(format!(
                        "baseline finding #{index} is missing its rule id (`rule` or `id`)"
                    ))
                })?;
            let path = match entry.get("path") {
                None | Some(serde_json::Value::Null) => None,
                Some(serde_json::Value::String(path)) => Some(path.clone()),
                Some(_) => {
                    return Err(ObservatoryError::invalid(format!(
                        "baseline finding #{index} `path` must be a string or null"
                    )))
                }
            };
            let entry_artifact = match entry.get("artifact") {
                None | Some(serde_json::Value::Null) => None,
                Some(serde_json::Value::String(artifact)) => Some(artifact.clone()),
                Some(_) => {
                    return Err(ObservatoryError::invalid(format!(
                        "baseline finding #{index} `artifact` must be a string or null"
                    )))
                }
            };
            entries.push(BaselineEntry {
                rule: rule.to_string(),
                path,
                artifact: entry_artifact,
            });
        }
        let baseline = AuditBaseline {
            artifact,
            findings: entries,
        };
        baseline.validate()?;
        Ok(baseline)
    }

    /// Compare a current report against this baseline.
    ///
    /// `artifact` is the current artifact context, when known. A baseline entry
    /// with artifact context only matches when the current context is identical;
    /// entries without context match on rule and path alone.
    pub fn compare(
        &self,
        report: &AuditReport,
        artifact: Option<&str>,
    ) -> Result<BaselineComparison> {
        self.validate()?;
        let mut matched_baseline = vec![false; self.findings.len()];
        let mut new_findings = Vec::new();
        let mut baselined_findings = Vec::new();
        for finding in &report.findings {
            let mut baselined = false;
            for (index, entry) in self.findings.iter().enumerate() {
                if entry.matches(finding, self.artifact.as_deref(), artifact) {
                    matched_baseline[index] = true;
                    baselined = true;
                }
            }
            if baselined {
                baselined_findings.push(finding.clone());
            } else {
                new_findings.push(finding.clone());
            }
        }
        let removed_findings: Vec<BaselineEntry> = self
            .findings
            .iter()
            .enumerate()
            .filter(|(index, _)| !matched_baseline[*index])
            .map(|(_, entry)| entry.clone())
            .collect();
        let mut next = AuditReport::from_findings(new_findings.clone());
        next.suppressed = report.suppressed;
        next.baselined_findings = baselined_findings.clone();
        next.removed_findings = removed_findings.clone();
        Ok(BaselineComparison {
            report: next,
            new_findings,
            baselined_findings,
            removed_findings,
        })
    }
}

/// Today's UTC date as `YYYY-MM-DD`, without a calendar dependency.
#[must_use]
pub fn current_utc_date() -> String {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    iso_date_from_days((seconds / 86_400) as i64)
}

fn iso_date_from_days(days: i64) -> String {
    // Civil-from-days (Howard Hinnant), proleptic Gregorian calendar.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    let year = yoe + era * 400 + if month <= 2 { 1 } else { 0 };
    format!("{year:04}-{month:02}-{day:02}")
}

fn validate_date(value: &str) -> Result<()> {
    let invalid =
        || ObservatoryError::invalid(format!("invalid date `{value}`; expected YYYY-MM-DD"));
    let bytes = value.as_bytes();
    if bytes.len() != 10
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !bytes
            .iter()
            .enumerate()
            .all(|(index, byte)| index == 4 || index == 7 || byte.is_ascii_digit())
    {
        return Err(invalid());
    }
    let year: i64 = value[0..4].parse().map_err(|_| invalid())?;
    let month: u32 = value[5..7].parse().map_err(|_| invalid())?;
    let day: u32 = value[8..10].parse().map_err(|_| invalid())?;
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let maximum_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return Err(invalid()),
    };
    if !(1..=maximum_day).contains(&day) {
        return Err(invalid());
    }
    Ok(())
}

fn days_from_iso_date(value: &str) -> Result<i64> {
    validate_date(value)?;
    let year: i64 = value[0..4].parse().map_err(|_| {
        ObservatoryError::invalid(format!("invalid date `{value}`; expected YYYY-MM-DD"))
    })?;
    let month: i64 = value[5..7].parse().map_err(|_| {
        ObservatoryError::invalid(format!("invalid date `{value}`; expected YYYY-MM-DD"))
    })?;
    let day: i64 = value[8..10].parse().map_err(|_| {
        ObservatoryError::invalid(format!("invalid date `{value}`; expected YYYY-MM-DD"))
    })?;
    let year = year - if month <= 2 { 1 } else { 0 };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let month_prime = month + if month > 2 { -3 } else { 9 };
    let day_of_year = (153 * month_prime + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    Ok(era * 146_097 + day_of_era - 719_468)
}

/// Every rule id this crate can emit.
///
/// `docs/security.md` documents each one; a test asserts the two stay in sync.
pub const RULE_IDS: &[&str] = &[
    "artifact.duplicate-metadata-section",
    "artifact.memory64",
    "artifact.metadata-without-code",
    "artifact.metadata-without-contract-spec",
    "artifact.no-code",
    "artifact.no-contract-spec",
    "artifact.no-memory",
    "artifact.oversized-spec",
    "artifact.truncated-report",
    "artifact.unbounded-memory",
    "event.too-many-prefix-topics",
    "function.duplicate-param",
    "function.empty-name",
    "function.unknown-type",
    "interface.duplicate-event",
    "interface.duplicate-function",
    "interface.duplicate-type",
    "interface.empty",
    "interface.no-functions",
    "naming.mixed-script",
    "naming.zero-width",
    "spec.error",
    "spec.info",
    "spec.warning",
    "type.duplicate-case",
    "type.duplicate-field",
    "type.unknown-type",
];

/// Metadata for one audit rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct RuleMetadata {
    /// Stable rule id.
    pub id: &'static str,
    /// Severity emitted when the rule is not overridden.
    pub default_severity: FindingSeverity,
    /// Whether the rule is excluded from the default rule set.
    pub experimental: bool,
    /// Short description also used in SARIF.
    pub description: &'static str,
}

/// Every audit rule with its default severity, experimental status, and short
/// description, sorted by rule id like [`RULE_IDS`].
///
/// A test keeps the registry, [`RULE_IDS`], [`EXPERIMENTAL_RULE_IDS`], and the
/// rule table in `docs/security.md` in sync. None of these bounded heuristics is
/// a security certification.
pub const RULE_REGISTRY: &[RuleMetadata] = &[
    RuleMetadata {
        id: "artifact.duplicate-metadata-section",
        default_severity: FindingSeverity::Warn,
        experimental: true,
        description: "More than one Soroban metadata section is present",
    },
    RuleMetadata {
        id: "artifact.memory64",
        default_severity: FindingSeverity::Warn,
        experimental: true,
        description: "Module declares a 64-bit linear memory, which Soroban does not use",
    },
    RuleMetadata {
        id: "artifact.metadata-without-code",
        default_severity: FindingSeverity::Warn,
        experimental: true,
        description: "Soroban metadata is present but the module has no code section",
    },
    RuleMetadata {
        id: "artifact.metadata-without-contract-spec",
        default_severity: FindingSeverity::Warn,
        experimental: true,
        description: "Soroban metadata is present but there is no `contractspecv0` section",
    },
    RuleMetadata {
        id: "artifact.no-code",
        default_severity: FindingSeverity::Warn,
        experimental: false,
        description: "Module contains no code section",
    },
    RuleMetadata {
        id: "artifact.no-contract-spec",
        default_severity: FindingSeverity::Warn,
        experimental: true,
        description: "Module has no `contractspecv0` section and may not be a Soroban contract",
    },
    RuleMetadata {
        id: "artifact.no-memory",
        default_severity: FindingSeverity::Warn,
        experimental: true,
        description: "Module declares no linear memory",
    },
    RuleMetadata {
        id: "artifact.oversized-spec",
        default_severity: FindingSeverity::Warn,
        experimental: true,
        description: "Contract specification section is unusually large",
    },
    RuleMetadata {
        id: "artifact.truncated-report",
        default_severity: FindingSeverity::Warn,
        experimental: false,
        description: "Import, export, or custom-section listing was truncated",
    },
    RuleMetadata {
        id: "artifact.unbounded-memory",
        default_severity: FindingSeverity::Warn,
        experimental: true,
        description: "Defined linear memory declares no maximum page limit",
    },
    RuleMetadata {
        id: "event.too-many-prefix-topics",
        default_severity: FindingSeverity::Error,
        experimental: false,
        description: "Event declares more than two prefix topics",
    },
    RuleMetadata {
        id: "function.duplicate-param",
        default_severity: FindingSeverity::Warn,
        experimental: true,
        description: "Function has duplicate parameter names",
    },
    RuleMetadata {
        id: "function.empty-name",
        default_severity: FindingSeverity::Error,
        experimental: false,
        description: "Function has an empty name",
    },
    RuleMetadata {
        id: "function.unknown-type",
        default_severity: FindingSeverity::Error,
        experimental: false,
        description: "Function parameter or return type references an unknown type",
    },
    RuleMetadata {
        id: "interface.duplicate-event",
        default_severity: FindingSeverity::Error,
        experimental: false,
        description: "Event name is declared more than once",
    },
    RuleMetadata {
        id: "interface.duplicate-function",
        default_severity: FindingSeverity::Error,
        experimental: false,
        description: "Function name is declared more than once",
    },
    RuleMetadata {
        id: "interface.duplicate-type",
        default_severity: FindingSeverity::Error,
        experimental: false,
        description: "Type name is declared more than once",
    },
    RuleMetadata {
        id: "interface.empty",
        default_severity: FindingSeverity::Warn,
        experimental: true,
        description: "Interface declares no public entities",
    },
    RuleMetadata {
        id: "interface.no-functions",
        default_severity: FindingSeverity::Warn,
        experimental: true,
        description: "Interface declares types or events but no functions",
    },
    RuleMetadata {
        id: "naming.mixed-script",
        default_severity: FindingSeverity::Warn,
        experimental: true,
        description: "Name mixes ASCII and non-ASCII letters (possible homoglyph)",
    },
    RuleMetadata {
        id: "naming.zero-width",
        default_severity: FindingSeverity::Warn,
        experimental: true,
        description: "Name contains zero-width or control characters",
    },
    RuleMetadata {
        id: "spec.error",
        default_severity: FindingSeverity::Error,
        experimental: false,
        description: "Specification validation found an inconsistency",
    },
    RuleMetadata {
        id: "spec.info",
        default_severity: FindingSeverity::Warn,
        experimental: false,
        description: "Specification validation found an informational issue",
    },
    RuleMetadata {
        id: "spec.warning",
        default_severity: FindingSeverity::Warn,
        experimental: false,
        description: "Specification validation found a warning",
    },
    RuleMetadata {
        id: "type.duplicate-case",
        default_severity: FindingSeverity::Warn,
        experimental: true,
        description: "Union or enum declares a case more than once",
    },
    RuleMetadata {
        id: "type.duplicate-field",
        default_severity: FindingSeverity::Warn,
        experimental: true,
        description: "Struct declares a field more than once",
    },
    RuleMetadata {
        id: "type.unknown-type",
        default_severity: FindingSeverity::Error,
        experimental: false,
        description: "Type or event declaration references an unknown type",
    },
];

/// Canonical repository URL used in SARIF `informationUri` and rule `helpUri`.
const REPOSITORY_URL: &str = "https://github.com/AyinkxLab/stellar-contract-platform";

fn rule_description(id: &str) -> &'static str {
    RULE_REGISTRY
        .iter()
        .find(|rule| rule.id == id)
        .map_or("Audit rule", |rule| rule.description)
}

/// Documentation anchor for a rule in `docs/security.md`: the lowercased id.
fn rule_anchor(id: &str) -> String {
    id.to_ascii_lowercase()
}

/// Stable `helpUri` for a rule: repository docs page plus its anchor.
fn rule_help_uri(id: &str) -> String {
    format!(
        "{REPOSITORY_URL}/blob/main/docs/security.md#{}",
        rule_anchor(id)
    )
}

/// Map an audit severity to a SARIF result level.
fn sarif_level(severity: FindingSeverity) -> &'static str {
    match severity {
        FindingSeverity::Error => "error",
        FindingSeverity::Warn => "warning",
    }
}

/// Render an audit report as a deterministic SARIF 2.1.0 document.
///
/// Rules are emitted once per finding id and both rules and results are sorted,
/// so identical reports produce byte-identical documents. Findings carry a
/// `locations` entry only when the rule records a stable path. The document
/// describes bounded heuristics; it is **not** a security certification and
/// must not be presented as one.
#[must_use]
pub fn to_sarif(report: &AuditReport) -> serde_json::Value {
    let mut findings: Vec<&Finding> = report.findings.iter().collect();
    findings.sort_by(|a, b| {
        a.id.cmp(&b.id)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.message.cmp(&b.message))
    });

    let mut rules = Vec::new();
    let mut seen = BTreeSet::new();
    for finding in &findings {
        if seen.insert(finding.id.as_str()) {
            let description = rule_description(&finding.id);
            rules.push(serde_json::json!({
                "id": finding.id,
                "shortDescription": { "text": description },
                "help": { "text": description },
                "helpUri": rule_help_uri(&finding.id),
                "defaultConfiguration": { "level": sarif_level(finding.severity) },
            }));
        }
    }

    let results: Vec<serde_json::Value> = findings
        .iter()
        .map(|finding| {
            let mut result = serde_json::json!({
                "ruleId": finding.id,
                "level": sarif_level(finding.severity),
                "message": { "text": finding.message },
            });
            if let Some(path) = &finding.path {
                result["locations"] = serde_json::json!([
                    { "physicalLocation": { "artifactLocation": { "uri": path } } }
                ]);
            }
            result
        })
        .collect();

    let mut properties = serde_json::json!({
        "note": "Bounded deterministic heuristics; this is not a security certification."
    });
    if let Some(filter) = &report.rule_filter {
        properties["rule_filter"] = serde_json::json!(filter);
    }

    serde_json::json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "stellar-contract-platform",
                    "informationUri": REPOSITORY_URL,
                    "rules": rules,
                }
            },
            "results": results,
            "properties": properties,
        }],
    })
}

/// Rule ids that are experimental.
///
/// Experimental rules are excluded by default; enable them explicitly through
/// [`AuditConfig::enabled`].
pub const EXPERIMENTAL_RULE_IDS: &[&str] = &[
    "artifact.duplicate-metadata-section",
    "artifact.memory64",
    "artifact.metadata-without-code",
    "artifact.metadata-without-contract-spec",
    "artifact.no-contract-spec",
    "artifact.no-memory",
    "artifact.oversized-spec",
    "artifact.unbounded-memory",
    "function.duplicate-param",
    "interface.empty",
    "interface.no-functions",
    "naming.mixed-script",
    "naming.zero-width",
    "type.duplicate-case",
    "type.duplicate-field",
];

/// Rule selection and severity overrides for the audit heuristics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct AuditConfig {
    /// Rule ids to run.
    ///
    /// When absent, every non-experimental rule runs. Any rule not listed is
    /// skipped, including experimental rules listed by default nowhere.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<Vec<String>>,
    /// Replacements for a rule's default severity, keyed by rule id.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub severity: BTreeMap<String, FindingSeverity>,
}

impl AuditConfig {
    /// Validate every configured rule id against [`RULE_IDS`].
    pub fn validate(&self) -> Result<()> {
        if let Some(enabled) = &self.enabled {
            for id in enabled {
                validate_rule_id(id)?;
            }
        }
        for id in self.severity.keys() {
            validate_rule_id(id)?;
        }
        Ok(())
    }

    /// Resolve CLI rule filters against this configuration.
    ///
    /// Precedence, highest first:
    /// 1. A non-empty `--rule` include list overrides [`AuditConfig::enabled`]
    ///    and is the allow-list. Experimental rules may be included explicitly.
    /// 2. Otherwise [`AuditConfig::enabled`] applies, or every non-experimental
    ///    rule when it is absent.
    /// 3. `--ignore-rule` ids are removed from the resulting set.
    ///
    /// Unknown ids, an id in both lists, and a non-empty filter that resolves
    /// to no rules are rejected. Returns the configuration to execute (with
    /// `enabled` set to the effective rule set) and metadata describing the
    /// effective filter.
    pub fn resolve_rule_filter(
        &self,
        filter: &RuleFilter,
    ) -> Result<(AuditConfig, RuleFilterMetadata)> {
        self.validate()?;
        let mut include = BTreeSet::new();
        for id in &filter.include {
            validate_rule_id(id)?;
            include.insert(id.as_str());
        }
        let mut ignore = BTreeSet::new();
        for id in &filter.ignore {
            validate_rule_id(id)?;
            ignore.insert(id.as_str());
        }
        for id in &include {
            if ignore.contains(id) {
                return Err(ObservatoryError::invalid(format!(
                    "audit rule `{id}` cannot be both included (--rule) and ignored (--ignore-rule)"
                )));
            }
        }
        let baseline: BTreeSet<&str> = if include.is_empty() {
            match &self.enabled {
                Some(ids) => ids.iter().map(String::as_str).collect(),
                None => RULE_IDS
                    .iter()
                    .copied()
                    .filter(|id| !EXPERIMENTAL_RULE_IDS.contains(id))
                    .collect(),
            }
        } else {
            include.clone()
        };
        let effective: Vec<String> = baseline
            .into_iter()
            .filter(|id| !ignore.contains(id))
            .map(str::to_string)
            .collect();
        if !filter.is_empty() && effective.is_empty() {
            return Err(ObservatoryError::invalid(
                "audit rule filters select no rules; adjust --rule or --ignore-rule",
            ));
        }
        let metadata = RuleFilterMetadata {
            include: include.into_iter().map(str::to_string).collect(),
            ignore: ignore.into_iter().map(str::to_string).collect(),
            effective: effective.clone(),
        };
        let mut resolved = self.clone();
        resolved.enabled = Some(effective);
        Ok((resolved, metadata))
    }

    fn apply(&self, report: AuditReport) -> AuditReport {
        let enabled: BTreeSet<&str> = match &self.enabled {
            Some(ids) => ids.iter().map(String::as_str).collect(),
            None => RULE_IDS
                .iter()
                .copied()
                .filter(|id| !EXPERIMENTAL_RULE_IDS.contains(id))
                .collect(),
        };
        let mut findings: Vec<Finding> = report
            .findings
            .into_iter()
            .filter(|finding| enabled.contains(finding.id.as_str()))
            .collect();
        for finding in &mut findings {
            if let Some(severity) = self.severity.get(&finding.id) {
                finding.severity = *severity;
            }
        }
        AuditReport::from_findings(findings)
    }
}

/// Repeatable CLI include/ignore filters over the audit rule registry.
///
/// Resolution against [`AuditConfig`] is documented on
/// [`AuditConfig::resolve_rule_filter`]. An empty filter leaves the
/// configuration unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct RuleFilter {
    /// Rule ids to include (`--rule`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<String>,
    /// Rule ids to exclude (`--ignore-rule`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ignore: Vec<String>,
}

impl RuleFilter {
    /// Whether neither include nor ignore ids were requested.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.include.is_empty() && self.ignore.is_empty()
    }
}

/// Effective audit rule filter recorded in JSON and SARIF metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleFilterMetadata {
    /// Requested `--rule` ids, sorted and deduplicated.
    pub include: Vec<String>,
    /// Requested `--ignore-rule` ids, sorted and deduplicated.
    pub ignore: Vec<String>,
    /// Effective rule ids that ran, sorted and deduplicated.
    pub effective: Vec<String>,
}

fn validate_rule_id(id: &str) -> Result<()> {
    if RULE_IDS.contains(&id) {
        Ok(())
    } else {
        Err(ObservatoryError::invalid(format!(
            "unknown audit rule id `{id}`; expected one of: {} (run `stellar-contract-platform audit rules` to list valid ids)",
            RULE_IDS.join(", ")
        )))
    }
}

impl AuditReport {
    fn from_findings(mut findings: Vec<Finding>) -> Self {
        findings.sort_by(|a, b| a.id.cmp(&b.id).then_with(|| a.path.cmp(&b.path)));
        let status = if findings
            .iter()
            .any(|finding| finding.severity == FindingSeverity::Error)
        {
            AuditStatus::Error
        } else if findings.is_empty() {
            AuditStatus::Pass
        } else {
            AuditStatus::Warn
        };
        AuditReport {
            status,
            findings,
            suppressed: 0,
            baselined_findings: Vec::new(),
            removed_findings: Vec::new(),
            rule_filter: None,
        }
    }

    /// Merge two reports into one.
    #[must_use]
    pub fn merge(self, other: AuditReport) -> AuditReport {
        let AuditReport {
            mut findings,
            suppressed,
            rule_filter,
            ..
        } = self;
        let AuditReport {
            findings: other_findings,
            suppressed: other_suppressed,
            rule_filter: other_filter,
            ..
        } = other;
        findings.extend(other_findings);
        let mut report = AuditReport::from_findings(findings);
        report.suppressed = suppressed + other_suppressed;
        report.baselined_findings = self.baselined_findings;
        report.baselined_findings.extend(other.baselined_findings);
        report.removed_findings = self.removed_findings;
        report.removed_findings.extend(other.removed_findings);
        report.rule_filter = rule_filter.or(other_filter);
        report
    }

    /// Record the effective rule filter metadata on this report.
    #[must_use]
    pub fn with_rule_filter(mut self, filter: RuleFilterMetadata) -> AuditReport {
        self.rule_filter = Some(filter);
        self
    }

    /// Count findings of a severity.
    #[must_use]
    pub fn count(&self, severity: FindingSeverity) -> usize {
        self.findings
            .iter()
            .filter(|finding| finding.severity == severity)
            .count()
    }

    /// Hide findings matched by `baseline`, counting them in
    /// [`AuditReport::suppressed`].
    ///
    /// The status is recomputed from the remaining findings, so hiding the only
    /// error can turn the report into a pass. The baseline is validated first;
    /// an unknown rule id, a missing reason, or a malformed expiry is an error.
    pub fn apply_suppressions(
        self,
        baseline: &SuppressionFile,
        today: &str,
    ) -> Result<AuditReport> {
        let (report, _) = self.apply_suppressions_with_summary(baseline, today)?;
        Ok(report)
    }

    /// Apply suppressions and return an additive diagnostic summary.
    ///
    /// The report itself is unchanged (suppressed findings are hidden and
    /// counted in [`AuditReport::suppressed`]); the summary reports per-entry
    /// match counts, unmatched entries, and active entries expiring within
    /// [`SUPPRESSION_EXPIRY_WARNING_DAYS`]. It never includes suppression
    /// reasons.
    pub fn apply_suppressions_with_summary(
        self,
        baseline: &SuppressionFile,
        today: &str,
    ) -> Result<(AuditReport, SuppressionSummary)> {
        baseline.validate(today)?;
        let today_days = days_from_iso_date(today)?;
        let mut match_counts = vec![0usize; baseline.suppressions.len()];
        let rule_filter = self.rule_filter;
        let mut findings = Vec::with_capacity(self.findings.len());
        let mut suppressed = self.suppressed;
        let mut suppressed_findings = 0usize;
        for finding in self.findings {
            let mut matched = false;
            for (index, suppression) in baseline.suppressions.iter().enumerate() {
                if suppression.matches(&finding, today) {
                    match_counts[index] += 1;
                    matched = true;
                }
            }
            if matched {
                suppressed += 1;
                suppressed_findings += 1;
            } else {
                findings.push(finding);
            }
        }
        let mut report = AuditReport::from_findings(findings);
        report.suppressed = suppressed;
        report.baselined_findings = self.baselined_findings;
        report.removed_findings = self.removed_findings;
        report.rule_filter = rule_filter;

        let entries: Vec<SuppressionMatchCount> = baseline
            .suppressions
            .iter()
            .enumerate()
            .map(|(index, suppression)| SuppressionMatchCount {
                rule: suppression.rule.clone(),
                path: suppression.path.clone(),
                matched_findings: match_counts[index],
            })
            .collect();
        let unmatched_entries: Vec<SuppressionIdentifier> = baseline
            .suppressions
            .iter()
            .enumerate()
            .filter(|(index, _)| match_counts[*index] == 0)
            .map(|(_, suppression)| SuppressionIdentifier {
                rule: suppression.rule.clone(),
                path: suppression.path.clone(),
            })
            .collect();
        let expiring_soon: Vec<ExpiringSuppression> = baseline
            .suppressions
            .iter()
            .filter_map(|suppression| {
                let expires = suppression.expires.as_deref()?;
                let expires_days = days_from_iso_date(expires).ok()?;
                let remaining = expires_days - today_days;
                if !(0..=i64::from(SUPPRESSION_EXPIRY_WARNING_DAYS)).contains(&remaining) {
                    return None;
                }
                Some(ExpiringSuppression {
                    rule: suppression.rule.clone(),
                    path: suppression.path.clone(),
                    expires: expires.to_string(),
                    days_remaining: remaining as u32,
                })
            })
            .collect();
        let summary = SuppressionSummary {
            total_entries: baseline.suppressions.len(),
            matched_entries: match_counts.iter().filter(|count| **count > 0).count(),
            suppressed_findings,
            entries,
            unmatched_entries,
            expiring_soon,
            expiry_warning_days: SUPPRESSION_EXPIRY_WARNING_DAYS,
        };
        Ok((report, summary))
    }

    /// Apply a comparison baseline, keeping only new findings in `findings`.
    ///
    /// Current findings present in the baseline are exposed in the additive
    /// [`AuditReport::baselined_findings`] field; baseline entries with no
    /// current match are exposed in [`AuditReport::removed_findings`].
    pub fn compare_baseline(
        self,
        baseline: &AuditBaseline,
        artifact: Option<&str>,
    ) -> Result<BaselineComparison> {
        baseline.compare(&self, artifact)
    }
}

/// Run interface heuristics.
#[must_use]
pub fn audit_interface(interface: &ContractInterface) -> AuditReport {
    let mut findings = Vec::new();

    for issue in observatory_spec::validate(&interface.to_spec()) {
        findings.push(Finding {
            id: format!(
                "spec.{}",
                match issue.severity {
                    SpecSeverity::Error => "error",
                    SpecSeverity::Warning => "warning",
                    SpecSeverity::Info => "info",
                }
            ),
            severity: match issue.severity {
                SpecSeverity::Error => FindingSeverity::Error,
                SpecSeverity::Warning => FindingSeverity::Warn,
                SpecSeverity::Info => FindingSeverity::Warn,
            },
            message: issue.message,
            path: None,
            experimental: false,
        });
    }

    if interface.functions.is_empty() && !interface.is_empty() {
        findings.push(Finding {
            id: "interface.no-functions".to_string(),
            severity: FindingSeverity::Warn,
            message: "interface declares types or events but no functions".to_string(),
            path: None,
            experimental: true,
        });
    }

    if interface.functions.is_empty() && interface.is_empty() {
        findings.push(Finding {
            id: "interface.empty".to_string(),
            severity: FindingSeverity::Warn,
            message: "interface declares no public entities".to_string(),
            path: None,
            experimental: true,
        });
    }

    for function in &interface.functions {
        if function.name.trim().is_empty() {
            findings.push(Finding {
                id: "function.empty-name".to_string(),
                severity: FindingSeverity::Error,
                message: "a function has an empty name".to_string(),
                path: Some("function::".to_string()),
                experimental: false,
            });
        }
        let mut names: Vec<&str> = function
            .inputs
            .iter()
            .map(|input| input.name.as_str())
            .collect();
        names.sort_unstable();
        for pair in names.windows(2) {
            if !pair[0].is_empty() && pair[0] == pair[1] {
                findings.push(Finding {
                    id: "function.duplicate-param".to_string(),
                    severity: FindingSeverity::Warn,
                    message: format!(
                        "function `{}` has duplicate parameter name `{}`",
                        function.name, pair[0]
                    ),
                    path: Some(format!("function::{}", function.name)),
                    experimental: true,
                });
            }
        }
        for input in &function.inputs {
            if references_unknown(interface, &input.ty) {
                findings.push(Finding {
                    id: "function.unknown-type".to_string(),
                    severity: FindingSeverity::Error,
                    message: format!(
                        "function `{}` parameter `{}` references an unknown type",
                        function.name, input.name
                    ),
                    path: Some(format!("function::{}", function.name)),
                    experimental: false,
                });
            }
        }
        for output in &function.outputs {
            if references_unknown(interface, output) {
                findings.push(Finding {
                    id: "function.unknown-type".to_string(),
                    severity: FindingSeverity::Error,
                    message: format!(
                        "function `{}` return type references an unknown type",
                        function.name
                    ),
                    path: Some(format!("function::{}", function.name)),
                    experimental: false,
                });
            }
        }
    }

    for event in &interface.events {
        if event.prefix_topics.len() > 2 {
            findings.push(Finding {
                id: "event.too-many-prefix-topics".to_string(),
                severity: FindingSeverity::Error,
                message: format!(
                    "event `{}` declares {} prefix topics; the specification allows at most 2",
                    event.name,
                    event.prefix_topics.len()
                ),
                path: Some(format!("event::{}", event.name)),
                experimental: false,
            });
        }
        for param in &event.params {
            if references_unknown(interface, &param.ty) {
                findings.push(Finding {
                    id: "type.unknown-type".to_string(),
                    severity: FindingSeverity::Error,
                    message: format!(
                        "event `{}` parameter `{}` references an unknown type",
                        event.name, param.name
                    ),
                    path: Some(format!("event::{}", event.name)),
                    experimental: false,
                });
            }
        }
    }

    for name in duplicate_names(interface.functions.iter().map(|item| item.name.as_str())) {
        findings.push(Finding {
            id: "interface.duplicate-function".to_string(),
            severity: FindingSeverity::Error,
            message: format!("function `{name}` is declared more than once"),
            path: Some(format!("function::{name}")),
            experimental: false,
        });
    }
    for name in duplicate_names(
        interface
            .structs
            .iter()
            .map(|item| item.name.as_str())
            .chain(interface.unions.iter().map(|item| item.name.as_str()))
            .chain(interface.enums.iter().map(|item| item.name.as_str()))
            .chain(interface.error_enums.iter().map(|item| item.name.as_str())),
    ) {
        findings.push(Finding {
            id: "interface.duplicate-type".to_string(),
            severity: FindingSeverity::Error,
            message: format!("type `{name}` is declared more than once"),
            path: Some(format!("type::{name}")),
            experimental: false,
        });
    }
    for name in duplicate_names(interface.events.iter().map(|item| item.name.as_str())) {
        findings.push(Finding {
            id: "interface.duplicate-event".to_string(),
            severity: FindingSeverity::Error,
            message: format!("event `{name}` is declared more than once"),
            path: Some(format!("event::{name}")),
            experimental: false,
        });
    }

    for item in &interface.structs {
        for name in duplicate_names(item.fields.iter().map(|field| field.name.as_str())) {
            findings.push(Finding {
                id: "type.duplicate-field".to_string(),
                severity: FindingSeverity::Warn,
                message: format!(
                    "struct `{}` declares field `{name}` more than once",
                    item.name
                ),
                path: Some(format!("type::{}", item.name)),
                experimental: true,
            });
        }
        for field in &item.fields {
            if references_unknown(interface, &field.ty) {
                findings.push(Finding {
                    id: "type.unknown-type".to_string(),
                    severity: FindingSeverity::Error,
                    message: format!(
                        "struct `{}` field `{}` references an unknown type",
                        item.name, field.name
                    ),
                    path: Some(format!("type::{}", item.name)),
                    experimental: false,
                });
            }
        }
    }
    for item in &interface.unions {
        for name in duplicate_names(item.cases.iter().map(|case| case.name.as_str())) {
            findings.push(Finding {
                id: "type.duplicate-case".to_string(),
                severity: FindingSeverity::Warn,
                message: format!(
                    "union `{}` declares case `{name}` more than once",
                    item.name
                ),
                path: Some(format!("type::{}", item.name)),
                experimental: true,
            });
        }
        for case in &item.cases {
            if case
                .types
                .iter()
                .any(|ty| references_unknown(interface, ty))
            {
                findings.push(Finding {
                    id: "type.unknown-type".to_string(),
                    severity: FindingSeverity::Error,
                    message: format!(
                        "union `{}` case `{}` references an unknown type",
                        item.name, case.name
                    ),
                    path: Some(format!("type::{}", item.name)),
                    experimental: false,
                });
            }
        }
    }
    for item in interface
        .enums
        .iter()
        .map(|item| (&item.name, &item.cases))
        .chain(
            interface
                .error_enums
                .iter()
                .map(|item| (&item.name, &item.cases)),
        )
    {
        for name in duplicate_names(item.1.iter().map(|case| case.name.as_str())) {
            findings.push(Finding {
                id: "type.duplicate-case".to_string(),
                severity: FindingSeverity::Warn,
                message: format!("enum `{}` declares case `{name}` more than once", item.0),
                path: Some(format!("type::{}", item.0)),
                experimental: true,
            });
        }
    }

    findings.extend(naming_findings(interface));

    AuditReport::from_findings(findings)
}

fn naming_findings(interface: &ContractInterface) -> Vec<Finding> {
    let mut names: Vec<(&str, &str)> = Vec::new();
    for function in &interface.functions {
        names.push(("function", function.name.as_str()));
        for input in &function.inputs {
            names.push(("function", input.name.as_str()));
        }
    }
    for item in &interface.structs {
        names.push(("type", item.name.as_str()));
        for field in &item.fields {
            names.push(("type", field.name.as_str()));
        }
    }
    for item in &interface.unions {
        names.push(("type", item.name.as_str()));
        for case in &item.cases {
            names.push(("type", case.name.as_str()));
        }
    }
    for item in interface
        .enums
        .iter()
        .map(|item| (&item.name, &item.cases))
        .chain(
            interface
                .error_enums
                .iter()
                .map(|item| (&item.name, &item.cases)),
        )
    {
        names.push(("type", item.0.as_str()));
        for case in item.1 {
            names.push(("type", case.name.as_str()));
        }
    }
    for event in &interface.events {
        names.push(("event", event.name.as_str()));
    }

    let mut seen = BTreeSet::new();
    let mut findings = Vec::new();
    for (kind, name) in names {
        if name.is_empty() || !seen.insert((kind, name)) {
            continue;
        }
        let path = format!("{kind}::{name}");
        if has_zero_width(name) {
            findings.push(Finding {
                id: "naming.zero-width".to_string(),
                severity: FindingSeverity::Warn,
                message: format!("name `{name}` contains zero-width or control characters"),
                path: Some(path),
                experimental: true,
            });
        }
        if has_mixed_script(name) {
            findings.push(Finding {
                id: "naming.mixed-script".to_string(),
                severity: FindingSeverity::Warn,
                message: format!(
                    "name `{name}` mixes ASCII and non-ASCII letters (possible homoglyph)"
                ),
                path: Some(format!("{kind}::{name}")),
                experimental: true,
            });
        }
    }
    findings
}

fn has_zero_width(name: &str) -> bool {
    name.chars().any(|character| {
        character.is_control()
            || matches!(
                character,
                '\u{00AD}'
                    | '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2060}'..='\u{206F}'
                    | '\u{FEFF}'
            )
    })
}

fn has_mixed_script(name: &str) -> bool {
    let mut ascii_letter = false;
    let mut non_ascii_letter = false;
    for character in name.chars() {
        if character.is_alphabetic() {
            if character.is_ascii() {
                ascii_letter = true;
            } else {
                non_ascii_letter = true;
            }
        }
    }
    ascii_letter && non_ascii_letter
}

/// Run interface heuristics under a rule configuration.
///
/// Disabled rules are skipped and severity overrides are applied. Unknown rule
/// ids are rejected.
pub fn audit_interface_with_config(
    interface: &ContractInterface,
    config: &AuditConfig,
) -> Result<AuditReport> {
    config.validate()?;
    Ok(config.apply(audit_interface(interface)))
}

/// Run artifact heuristics.
#[must_use]
pub fn audit_artifact(report: &WasmReport) -> AuditReport {
    let mut findings = Vec::new();

    if report.code_section_bytes == 0 {
        findings.push(Finding {
            id: "artifact.no-code".to_string(),
            severity: FindingSeverity::Warn,
            message: "module contains no code section".to_string(),
            path: None,
            experimental: false,
        });
    }
    if !report.has_contract_spec {
        findings.push(Finding {
            id: "artifact.no-contract-spec".to_string(),
            severity: FindingSeverity::Warn,
            message: "module has no `contractspecv0` section; it may not be a Soroban contract"
                .to_string(),
            path: None,
            experimental: true,
        });
    }
    if report.truncated {
        findings.push(Finding {
            id: "artifact.truncated-report".to_string(),
            severity: FindingSeverity::Warn,
            message: "import, export, or custom-section listing was truncated by limits"
                .to_string(),
            path: None,
            experimental: false,
        });
    }
    if report.memories.is_empty() {
        findings.push(Finding {
            id: "artifact.no-memory".to_string(),
            severity: FindingSeverity::Warn,
            message: "module declares no linear memory".to_string(),
            path: None,
            experimental: true,
        });
    }
    if report.memories.iter().any(|memory| memory.memory64) {
        findings.push(Finding {
            id: "artifact.memory64".to_string(),
            severity: FindingSeverity::Warn,
            message: "module declares a 64-bit memory (memory64 proposal); Soroban \
                      contracts use 32-bit linear memory"
                .to_string(),
            path: None,
            experimental: true,
        });
    }
    for (index, memory) in report.memories.iter().enumerate() {
        if memory.maximum_pages.is_none() && !memory.memory64 {
            findings.push(Finding {
                id: "artifact.unbounded-memory".to_string(),
                severity: FindingSeverity::Warn,
                message: format!("defined memory {index} declares no maximum page limit"),
                path: Some(format!("memory::{index}")),
                experimental: true,
            });
        }
    }
    if let Some(spec_bytes) = report.contract_spec_bytes {
        if spec_bytes > 4 * 1024 * 1024 {
            findings.push(Finding {
                id: "artifact.oversized-spec".to_string(),
                severity: FindingSeverity::Warn,
                message: format!(
                    "contract specification section is unusually large ({spec_bytes} bytes)"
                ),
                path: None,
                experimental: true,
            });
        }
    }

    let metadata_sections: Vec<&str> = report
        .custom_sections
        .iter()
        .filter(|section| {
            section.name == CONTRACT_META_SECTION || section.name == CONTRACT_ENV_META_SECTION
        })
        .map(|section| section.name.as_str())
        .collect();
    if !metadata_sections.is_empty() && !report.has_contract_spec {
        findings.push(Finding {
            id: "artifact.metadata-without-contract-spec".to_string(),
            severity: FindingSeverity::Warn,
            message: "module carries Soroban metadata but no `contractspecv0` section".to_string(),
            path: None,
            experimental: true,
        });
    }
    if !metadata_sections.is_empty() && report.code_section_bytes == 0 {
        findings.push(Finding {
            id: "artifact.metadata-without-code".to_string(),
            severity: FindingSeverity::Warn,
            message: "module carries Soroban metadata but no code section".to_string(),
            path: None,
            experimental: true,
        });
    }
    let mut reported_sections = BTreeSet::new();
    let mut seen_sections = BTreeSet::new();
    for name in metadata_sections {
        if !seen_sections.insert(name) && reported_sections.insert(name) {
            findings.push(Finding {
                id: "artifact.duplicate-metadata-section".to_string(),
                severity: FindingSeverity::Warn,
                message: format!("custom section `{name}` is declared more than once"),
                path: Some(name.to_string()),
                experimental: true,
            });
        }
    }

    AuditReport::from_findings(findings)
}

/// Run artifact heuristics under a rule configuration.
///
/// Disabled rules are skipped and severity overrides are applied. Unknown rule
/// ids are rejected.
pub fn audit_artifact_with_config(
    report: &WasmReport,
    config: &AuditConfig,
) -> Result<AuditReport> {
    config.validate()?;
    Ok(config.apply(audit_artifact(report)))
}

fn duplicate_names<'a>(names: impl IntoIterator<Item = &'a str>) -> Vec<&'a str> {
    let mut seen = BTreeSet::new();
    let mut duplicates = BTreeSet::new();
    for name in names {
        if !name.is_empty() && !seen.insert(name) {
            duplicates.insert(name);
        }
    }
    duplicates.into_iter().collect()
}

fn references_unknown(interface: &ContractInterface, ty: &SpecType) -> bool {
    match ty {
        SpecType::Udt { name } => !interface.has_type(name),
        SpecType::Option(inner) | SpecType::Vec(inner) => references_unknown(interface, inner),
        SpecType::Result { ok, error } => {
            references_unknown(interface, ok) || references_unknown(interface, error)
        }
        SpecType::Map { key, value } => {
            references_unknown(interface, key) || references_unknown(interface, value)
        }
        SpecType::Tuple(types) => types.iter().any(|ty| references_unknown(interface, ty)),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use observatory_spec::normalize;
    use observatory_testutil::spec::{
        spec_enum, spec_error_enum, spec_event, spec_function, spec_struct, spec_union, ty_udt,
    };
    use observatory_testutil::{
        custom_section, encode_spec_entries, minimal_module, module_with_spec,
        CONTRACT_SPEC_SECTION,
    };
    use stellar_xdr::{ScSpecEntry, ScSpecEventParamLocationV0, ScSpecTypeDef};

    fn interface(entries: Vec<ScSpecEntry>) -> ContractInterface {
        ContractInterface::from_spec(normalize(entries)).expect("valid spec")
    }

    /// Well-formed interfaces that must stay free of audit findings.
    fn interface_corpus() -> Vec<(&'static str, Vec<ScSpecEntry>)> {
        vec![
            (
                "token",
                vec![
                    spec_function(
                        "transfer",
                        &[("to", ty_udt("Recipient")), ("amount", ScSpecTypeDef::I128)],
                        Some(ScSpecTypeDef::Bool),
                    ),
                    spec_function(
                        "balance",
                        &[("owner", ScSpecTypeDef::Address)],
                        Some(ScSpecTypeDef::I128),
                    ),
                    spec_struct("Recipient", &[("address", ScSpecTypeDef::Address)]),
                    spec_enum("Status", &[("Active", 0), ("Frozen", 1)]),
                    spec_union(
                        "Change",
                        &[("None", None), ("Amount", Some(vec![ScSpecTypeDef::I128]))],
                    ),
                    spec_error_enum("Error", &[("NotAuthorized", 1)]),
                    spec_event(
                        "Transfer",
                        &["transfer"],
                        &[(
                            "amount",
                            ScSpecTypeDef::I128,
                            ScSpecEventParamLocationV0::Data,
                        )],
                    ),
                ],
            ),
            (
                "greeting",
                vec![
                    spec_function(
                        "hello",
                        &[("name", ScSpecTypeDef::String)],
                        Some(ScSpecTypeDef::Symbol),
                    ),
                    spec_struct("Greeting", &[("name", ScSpecTypeDef::String)]),
                ],
            ),
            (
                "counter",
                vec![
                    spec_function("increment", &[], None),
                    spec_function("get", &[], Some(ScSpecTypeDef::U32)),
                ],
            ),
        ]
    }

    /// A valid module with a code section, linear memory, and a contract spec.
    fn module_with_code_and_spec(entries: &[ScSpecEntry]) -> Vec<u8> {
        let mut module =
            wat::parse_str(r#"(module (memory 1 1) (func (export "hello")))"#).expect("valid wat");
        module.extend(custom_section(
            CONTRACT_SPEC_SECTION,
            &encode_spec_entries(entries),
        ));
        module
    }

    #[test]
    fn clean_interface_passes() {
        let report = audit_interface(&interface(vec![
            spec_function("hello", &[("to", ty_udt("Greeting"))], None),
            spec_struct("Greeting", &[("name", ScSpecTypeDef::String)]),
        ]));
        assert_eq!(report.status, AuditStatus::Pass);
        assert!(report.findings.is_empty());
    }

    #[test]
    fn duplicate_functions_are_errors() {
        let report = audit_interface(&interface(vec![
            spec_function("a", &[], None),
            spec_function("a", &[], None),
        ]));
        assert_eq!(report.status, AuditStatus::Error);
        assert!(report.count(FindingSeverity::Error) >= 1);
    }

    #[test]
    fn unknown_type_reference_is_error() {
        let report = audit_interface(&interface(vec![spec_function(
            "f",
            &[("x", ty_udt("Missing"))],
            None,
        )]));
        assert_eq!(report.status, AuditStatus::Error);
        assert!(report
            .findings
            .iter()
            .any(|f| f.id == "function.unknown-type"));
    }

    #[test]
    fn duplicate_enum_discriminant_surfaces_as_spec_error() {
        let report = audit_interface(&interface(vec![spec_enum(
            "Status",
            &[("Active", 0), ("Enabled", 0)],
        )]));
        assert!(report.findings.iter().any(|f| {
            f.id == "spec.error" && f.message.contains("Status") && f.message.contains('0')
        }));
    }

    #[test]
    fn unknown_return_type_is_located_function_finding() {
        let report = audit_interface(&interface(vec![spec_function(
            "f",
            &[],
            Some(ty_udt("Missing")),
        )]));
        let finding = report
            .findings
            .iter()
            .find(|f| f.id == "function.unknown-type" && f.path.as_deref() == Some("function::f"))
            .expect("localized unknown return type finding");
        assert_eq!(finding.severity, FindingSeverity::Error);
        assert!(finding.message.contains("return"), "{}", finding.message);
    }

    #[test]
    fn unknown_udt_in_fields_cases_and_event_params_is_located() {
        let cases = [
            (
                vec![spec_struct("S", &[("field", ty_udt("Missing"))])],
                "type::S",
            ),
            (
                vec![spec_union("U", &[("Case", Some(vec![ty_udt("Missing")]))])],
                "type::U",
            ),
            (
                vec![spec_event(
                    "E",
                    &[],
                    &[("param", ty_udt("Missing"), ScSpecEventParamLocationV0::Data)],
                )],
                "event::E",
            ),
        ];
        for (entries, expected_path) in cases {
            let report = audit_interface(&interface(entries));
            let finding = report
                .findings
                .iter()
                .find(|f| f.path.as_deref() == Some(expected_path))
                .unwrap_or_else(|| {
                    panic!(
                        "no finding with path {expected_path}: {:?}",
                        report.findings
                    )
                });
            assert_eq!(finding.id, "type.unknown-type");
            assert_eq!(finding.severity, FindingSeverity::Error);
        }
    }

    fn module_with_metadata(entries: &[ScSpecEntry], sections: &[&str]) -> Vec<u8> {
        let mut module = module_with_code_and_spec(entries);
        for name in sections {
            module.extend(custom_section(name, &[]));
        }
        module
    }

    #[test]
    fn duplicate_interface_entries_are_errors() {
        let report = audit_interface(&interface(vec![
            spec_function("a", &[], None),
            spec_function("a", &[], None),
            spec_struct("S", &[]),
            spec_enum("S", &[("A", 0)]),
            spec_event("evt", &[], &[]),
            spec_event("evt", &[], &[]),
        ]));
        for id in [
            "interface.duplicate-function",
            "interface.duplicate-type",
            "interface.duplicate-event",
        ] {
            assert!(
                report.findings.iter().any(|finding| finding.id == id),
                "missing {id}: {:?}",
                report.findings
            );
        }
        assert_eq!(report.status, AuditStatus::Error);
    }

    #[test]
    fn duplicate_interface_entries_are_not_invented() {
        let report = audit_interface(&interface(vec![
            spec_function("a", &[], None),
            spec_struct("S", &[]),
            spec_enum("E", &[("A", 0)]),
            spec_event("evt", &[], &[]),
        ]));
        assert!(!report
            .findings
            .iter()
            .any(|finding| finding.id.starts_with("interface.duplicate")));
    }

    #[test]
    fn duplicate_members_are_warnings() {
        let report = audit_interface(&interface(vec![
            spec_struct("S", &[("a", ScSpecTypeDef::U32), ("a", ScSpecTypeDef::U32)]),
            spec_union("U", &[("A", None), ("A", Some(vec![ScSpecTypeDef::U32]))]),
            spec_enum("E", &[("A", 0), ("A", 1)]),
        ]));
        assert!(report
            .findings
            .iter()
            .any(|finding| finding.id == "type.duplicate-field"));
        assert!(
            report
                .findings
                .iter()
                .filter(|finding| finding.id == "type.duplicate-case")
                .count()
                >= 2
        );
    }

    #[test]
    fn duplicate_members_are_not_invented() {
        let report = audit_interface(&interface(vec![
            spec_struct("S", &[("a", ScSpecTypeDef::U32), ("b", ScSpecTypeDef::U32)]),
            spec_union("U", &[("A", None), ("B", None)]),
            spec_enum("E", &[("A", 0), ("B", 1)]),
        ]));
        assert!(!report
            .findings
            .iter()
            .any(|finding| finding.id == "type.duplicate-field"
                || finding.id == "type.duplicate-case"));
    }

    #[test]
    fn artifact_metadata_without_spec_is_reported() {
        let mut module =
            wat::parse_str(r#"(module (memory 1) (func (export "hello")))"#).expect("valid wat");
        module.extend(custom_section(observatory_wasm::CONTRACT_META_SECTION, &[]));
        let report = audit_artifact(&observatory_wasm::inspect(&module).unwrap());
        assert!(report
            .findings
            .iter()
            .any(|finding| finding.id == "artifact.metadata-without-contract-spec"));

        let clean = module_with_metadata(
            &[spec_function("hello", &[], None)],
            &[CONTRACT_META_SECTION],
        );
        let report = audit_artifact(&observatory_wasm::inspect(&clean).unwrap());
        assert!(!report
            .findings
            .iter()
            .any(|finding| finding.id == "artifact.metadata-without-contract-spec"));
    }

    #[test]
    fn artifact_metadata_without_code_is_reported() {
        let mut module = module_with_spec(&[spec_function("hello", &[], None)]);
        module.extend(custom_section(CONTRACT_META_SECTION, &[]));
        let report = audit_artifact(&observatory_wasm::inspect(&module).unwrap());
        assert!(report
            .findings
            .iter()
            .any(|finding| finding.id == "artifact.metadata-without-code"));

        let clean = module_with_metadata(
            &[spec_function("hello", &[], None)],
            &[CONTRACT_META_SECTION],
        );
        let report = audit_artifact(&observatory_wasm::inspect(&clean).unwrap());
        assert!(!report
            .findings
            .iter()
            .any(|finding| finding.id == "artifact.metadata-without-code"));
    }

    #[test]
    fn duplicate_metadata_sections_are_reported_once() {
        let module = module_with_metadata(
            &[spec_function("hello", &[], None)],
            &[CONTRACT_META_SECTION, CONTRACT_META_SECTION],
        );
        let report = audit_artifact(&observatory_wasm::inspect(&module).unwrap());
        assert_eq!(
            report
                .findings
                .iter()
                .filter(|finding| finding.id == "artifact.duplicate-metadata-section")
                .count(),
            1
        );

        let clean = module_with_metadata(
            &[spec_function("hello", &[], None)],
            &[CONTRACT_META_SECTION],
        );
        let report = audit_artifact(&observatory_wasm::inspect(&clean).unwrap());
        assert!(!report
            .findings
            .iter()
            .any(|finding| finding.id == "artifact.duplicate-metadata-section"));
    }

    fn inspect_wat(source: &str) -> AuditReport {
        let wasm = wat::parse_str(source).expect("valid wat");
        audit_artifact(&observatory_wasm::inspect(&wasm).unwrap())
    }

    #[test]
    fn unbounded_memory_is_reported_with_its_index() {
        let report = inspect_wat("(module (memory 1) (func (export \"hello\")))");
        let unbounded: Vec<&Finding> = report
            .findings
            .iter()
            .filter(|finding| finding.id == "artifact.unbounded-memory")
            .collect();
        assert_eq!(unbounded.len(), 1);
        assert_eq!(unbounded[0].severity, FindingSeverity::Warn);
        assert!(unbounded[0].message.contains("memory 0"));
        assert_eq!(unbounded[0].path.as_deref(), Some("memory::0"));
        assert!(unbounded[0].experimental);
    }

    #[test]
    fn bounded_memory_is_not_reported_as_unbounded() {
        let report = inspect_wat("(module (memory 1 2) (func (export \"hello\")))");
        assert!(!report
            .findings
            .iter()
            .any(|finding| finding.id == "artifact.unbounded-memory"));
    }

    #[test]
    fn multiple_unbounded_memories_follow_memory_index_order() {
        let report = inspect_wat("(module (memory 1) (memory 1) (memory 2 4) (memory 0))");
        let paths: Vec<&str> = report
            .findings
            .iter()
            .filter(|finding| finding.id == "artifact.unbounded-memory")
            .filter_map(|finding| finding.path.as_deref())
            .collect();
        assert_eq!(paths, vec!["memory::0", "memory::1", "memory::3"]);
    }

    #[test]
    fn absent_and_imported_memories_do_not_trigger_unbounded_rule() {
        let absent = inspect_wat("(module)");
        assert!(!absent
            .findings
            .iter()
            .any(|finding| finding.id == "artifact.unbounded-memory"));
        assert!(absent
            .findings
            .iter()
            .any(|finding| finding.id == "artifact.no-memory"));

        let imported = inspect_wat(r#"(module (import "env" "memory" (memory 1)))"#);
        assert!(!imported
            .findings
            .iter()
            .any(|finding| finding.id == "artifact.unbounded-memory"));
    }

    #[test]
    fn memory64_without_maximum_is_not_double_reported() {
        let report = inspect_wat("(module (memory i64 1))");
        assert!(report
            .findings
            .iter()
            .any(|finding| finding.id == "artifact.memory64"));
        assert!(!report
            .findings
            .iter()
            .any(|finding| finding.id == "artifact.unbounded-memory"));
    }

    #[test]
    fn unbounded_memory_rule_is_in_sarif_output() {
        let report = inspect_wat("(module (memory 1))");
        let document = to_sarif(&report);
        let rules = document["runs"][0]["tool"]["driver"]["rules"]
            .as_array()
            .expect("rules array");
        assert!(rules
            .iter()
            .any(|rule| rule["id"] == "artifact.unbounded-memory"));
        let results = document["runs"][0]["results"]
            .as_array()
            .expect("results array");
        assert!(results
            .iter()
            .any(|result| result["ruleId"] == "artifact.unbounded-memory"
                && result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                    == "memory::0"));
    }

    #[test]
    fn artifact_without_spec_warns() {
        let wasm = module_with_spec(&[spec_function("f", &[], None)]);
        let inspected = observatory_wasm::inspect(&wasm).unwrap();
        let report = audit_artifact(&inspected);
        assert_eq!(report.status, AuditStatus::Warn);
        assert!(!report
            .findings
            .iter()
            .any(|f| f.id == "artifact.no-contract-spec"));
        let empty = observatory_wasm::inspect(&minimal_module()).unwrap();
        let report = audit_artifact(&empty);
        assert!(report
            .findings
            .iter()
            .any(|f| f.id == "artifact.no-contract-spec"));
    }

    #[test]
    fn false_positive_corpus_is_clean() {
        for (name, entries) in interface_corpus() {
            let report = audit_interface(&interface(entries));
            assert!(
                report.status == AuditStatus::Pass && report.findings.is_empty(),
                "false positive in interface fixture `{name}`: {:?}",
                report.findings
            );
        }
        for (name, entries) in interface_corpus() {
            let wasm = module_with_code_and_spec(&entries);
            let inspected = observatory_wasm::inspect(&wasm).unwrap();
            let report = audit_artifact(&inspected);
            assert!(
                report.status == AuditStatus::Pass && report.findings.is_empty(),
                "false positive in artifact fixture `{name}`: {:?}",
                report.findings
            );
        }
    }

    #[test]
    fn merge_is_deterministic() {
        let a = audit_interface(&interface(vec![spec_function("a", &[], None)]));
        let b = audit_artifact(&observatory_wasm::inspect(&minimal_module()).unwrap());
        let first = a.clone().merge(b.clone());
        let second = a.merge(b);
        assert_eq!(first, second);
    }

    fn finding(id: &str, path: Option<&str>, severity: FindingSeverity) -> Finding {
        Finding {
            id: id.to_string(),
            severity,
            message: "test finding".to_string(),
            path: path.map(str::to_string),
            experimental: false,
        }
    }

    fn suppression(
        rule: &str,
        path: Option<&str>,
        reason: &str,
        expires: Option<&str>,
    ) -> Suppression {
        Suppression {
            rule: rule.to_string(),
            path: path.map(str::to_string),
            reason: reason.to_string(),
            expires: expires.map(str::to_string),
        }
    }

    #[test]
    fn suppressions_hide_findings_and_count_them_separately() {
        let report = AuditReport::from_findings(vec![
            finding("spec.error", None, FindingSeverity::Error),
            finding("artifact.no-code", None, FindingSeverity::Warn),
        ]);
        let baseline = SuppressionFile {
            suppressions: vec![suppression("spec.error", None, "accepted upstream", None)],
        };

        let suppressed = report.apply_suppressions(&baseline, "2026-01-01").unwrap();

        assert_eq!(suppressed.findings.len(), 1);
        assert_eq!(suppressed.findings[0].id, "artifact.no-code");
        assert_eq!(suppressed.suppressed, 1);
        assert_eq!(suppressed.status, AuditStatus::Warn);
    }

    #[test]
    fn suppressing_the_only_error_recomputes_the_status() {
        let report =
            AuditReport::from_findings(vec![finding("spec.error", None, FindingSeverity::Error)]);
        let baseline = SuppressionFile {
            suppressions: vec![suppression(
                "spec.error",
                None,
                "known false positive",
                None,
            )],
        };
        let suppressed = report.apply_suppressions(&baseline, "2026-01-01").unwrap();
        assert!(suppressed.findings.is_empty());
        assert_eq!(suppressed.status, AuditStatus::Pass);
        assert_eq!(suppressed.suppressed, 1);
    }

    #[test]
    fn a_path_suppression_only_matches_that_path() {
        let report = AuditReport::from_findings(vec![
            finding(
                "function.empty-name",
                Some("function::a"),
                FindingSeverity::Error,
            ),
            finding(
                "function.empty-name",
                Some("function::b"),
                FindingSeverity::Error,
            ),
        ]);
        let baseline = SuppressionFile {
            suppressions: vec![suppression(
                "function.empty-name",
                Some("function::a"),
                "generated stub",
                None,
            )],
        };
        let suppressed = report.apply_suppressions(&baseline, "2026-01-01").unwrap();
        assert_eq!(suppressed.findings.len(), 1);
        assert_eq!(suppressed.findings[0].path.as_deref(), Some("function::b"));
        assert_eq!(suppressed.suppressed, 1);
    }

    #[test]
    fn expired_suppressions_are_inactive() {
        let report = AuditReport::from_findings(vec![finding(
            "artifact.no-code",
            None,
            FindingSeverity::Warn,
        )]);
        let baseline = SuppressionFile {
            suppressions: vec![suppression(
                "artifact.no-code",
                None,
                "temporary waiver",
                Some("2025-12-31"),
            )],
        };

        let expired = report
            .clone()
            .apply_suppressions(&baseline, "2026-01-01")
            .unwrap();
        assert_eq!(expired.findings.len(), 1);
        assert_eq!(expired.suppressed, 0);

        let last_day = report.apply_suppressions(&baseline, "2025-12-31").unwrap();
        assert!(last_day.findings.is_empty());
        assert_eq!(last_day.suppressed, 1);
    }

    #[test]
    fn invalid_suppression_files_are_rejected() {
        let report = AuditReport::from_findings(vec![finding(
            "artifact.no-code",
            None,
            FindingSeverity::Warn,
        )]);

        for (baseline, needle) in [
            (
                SuppressionFile {
                    suppressions: vec![suppression("artifact.nope", None, "reason", None)],
                },
                "unknown audit rule id `artifact.nope`",
            ),
            (
                SuppressionFile {
                    suppressions: vec![suppression("artifact.no-code", None, "  ", None)],
                },
                "must state a reason",
            ),
            (
                SuppressionFile {
                    suppressions: vec![suppression(
                        "artifact.no-code",
                        None,
                        "reason",
                        Some("2026-13-01"),
                    )],
                },
                "invalid expiry",
            ),
            (
                SuppressionFile {
                    suppressions: vec![suppression("artifact.no-code", Some(" "), "reason", None)],
                },
                "empty path",
            ),
        ] {
            let error = report
                .clone()
                .apply_suppressions(&baseline, "2026-01-01")
                .unwrap_err();
            assert!(error.to_string().contains(needle), "{error}");
        }
    }

    #[test]
    fn merge_sums_suppressed_counts() {
        let baseline = SuppressionFile {
            suppressions: vec![suppression("artifact.no-code", None, "reason", None)],
        };
        let report = AuditReport::from_findings(vec![finding(
            "artifact.no-code",
            None,
            FindingSeverity::Warn,
        )]);
        let a = report
            .clone()
            .apply_suppressions(&baseline, "2026-01-01")
            .unwrap();
        let merged = a.merge(report);
        assert_eq!(merged.suppressed, 1);
        assert_eq!(merged.findings.len(), 1);
    }

    #[test]
    fn suppression_summary_reports_matches_unmatched_and_expiring() {
        let report = AuditReport::from_findings(vec![
            finding("spec.error", Some("a"), FindingSeverity::Error),
            finding("spec.error", Some("b"), FindingSeverity::Error),
            finding("function.empty-name", Some("p"), FindingSeverity::Error),
            finding("spec.warning", Some("q"), FindingSeverity::Warn),
        ]);
        let baseline = SuppressionFile {
            suppressions: vec![
                suppression("spec.error", None, "broad waiver", None),
                suppression("artifact.no-code", Some("x"), "unused", None),
                suppression(
                    "function.empty-name",
                    Some("p"),
                    "near expiry",
                    Some("2026-01-31"),
                ),
                suppression(
                    "spec.warning",
                    Some("q"),
                    "beyond window",
                    Some("2026-02-01"),
                ),
                suppression("spec.info", None, "expired", Some("2025-12-31")),
            ],
        };
        let (filtered, summary) = report
            .apply_suppressions_with_summary(&baseline, "2026-01-01")
            .unwrap();
        assert!(filtered.findings.is_empty());
        assert_eq!(filtered.suppressed, 4);
        assert_eq!(summary.total_entries, 5);
        assert_eq!(summary.matched_entries, 3);
        assert_eq!(summary.suppressed_findings, 4);
        assert_eq!(summary.expiry_warning_days, SUPPRESSION_EXPIRY_WARNING_DAYS);
        assert_eq!(summary.entries[0].matched_findings, 2);
        assert_eq!(summary.entries[1].matched_findings, 0);
        assert_eq!(summary.entries[2].matched_findings, 1);
        assert_eq!(
            summary.unmatched_entries,
            vec![
                SuppressionIdentifier {
                    rule: "artifact.no-code".to_string(),
                    path: Some("x".to_string()),
                },
                SuppressionIdentifier {
                    rule: "spec.info".to_string(),
                    path: None,
                },
            ]
        );
        assert_eq!(
            summary.expiring_soon,
            vec![ExpiringSuppression {
                rule: "function.empty-name".to_string(),
                path: Some("p".to_string()),
                expires: "2026-01-31".to_string(),
                days_remaining: 30,
            }]
        );
        assert!(!summary.is_clean());
    }

    #[test]
    fn suppression_expiry_window_boundaries_are_inclusive() {
        let report = AuditReport::from_findings(vec![
            finding("spec.error", None, FindingSeverity::Error),
            finding("spec.warning", None, FindingSeverity::Warn),
            finding("spec.info", None, FindingSeverity::Warn),
        ]);
        let baseline = SuppressionFile {
            suppressions: vec![
                suppression("spec.error", None, "today", Some("2026-01-01")),
                suppression("spec.warning", None, "edge", Some("2026-01-31")),
                suppression("spec.info", None, "past edge", Some("2026-02-01")),
            ],
        };
        let (_, summary) = report
            .apply_suppressions_with_summary(&baseline, "2026-01-01")
            .unwrap();
        assert_eq!(
            summary
                .expiring_soon
                .iter()
                .map(|entry| (entry.rule.as_str(), entry.days_remaining))
                .collect::<Vec<_>>(),
            vec![("spec.error", 0), ("spec.warning", 30)]
        );
    }

    #[test]
    fn suppression_summary_is_clean_for_empty_and_fully_matched_files() {
        let report = AuditReport::from_findings(vec![finding(
            "artifact.no-code",
            None,
            FindingSeverity::Warn,
        )]);
        let empty = SuppressionFile::default();
        let (same, empty_summary) = report
            .clone()
            .apply_suppressions_with_summary(&empty, "2026-01-01")
            .unwrap();
        assert_eq!(same.findings.len(), 1);
        assert_eq!(empty_summary.total_entries, 0);
        assert_eq!(empty_summary.suppressed_findings, 0);
        assert!(empty_summary.is_clean());

        let matched = SuppressionFile {
            suppressions: vec![suppression("artifact.no-code", None, "accepted", None)],
        };
        let (_, matched_summary) = report
            .apply_suppressions_with_summary(&matched, "2026-01-01")
            .unwrap();
        assert_eq!(matched_summary.matched_entries, 1);
        assert_eq!(matched_summary.entries[0].matched_findings, 1);
        assert!(matched_summary.unmatched_entries.is_empty());
        assert!(matched_summary.expiring_soon.is_empty());
        assert!(matched_summary.is_clean());
    }

    #[test]
    fn baseline_comparison_of_identical_report_has_no_new_findings() {
        let report = AuditReport::from_findings(vec![
            finding("spec.error", Some("function::a"), FindingSeverity::Error),
            finding("artifact.no-code", None, FindingSeverity::Warn),
        ]);
        let baseline = AuditBaseline::from_report(&report);
        let comparison = baseline.compare(&report, None).unwrap();
        assert_eq!(comparison.new_count(), 0);
        assert_eq!(comparison.baselined_count(), 2);
        assert_eq!(comparison.removed_count(), 0);
        assert!(comparison.report.findings.is_empty());
        assert_eq!(comparison.report.status, AuditStatus::Pass);
        assert_eq!(comparison.report.baselined_findings.len(), 2);
    }

    #[test]
    fn baseline_comparison_reports_only_new_and_keeps_baselined_visible() {
        let baseline_report = AuditReport::from_findings(vec![
            finding("spec.error", Some("function::a"), FindingSeverity::Error),
            finding("artifact.no-code", None, FindingSeverity::Warn),
        ]);
        let baseline = AuditBaseline::from_report(&baseline_report);
        let current = baseline_report.merge(AuditReport::from_findings(vec![finding(
            "interface.empty",
            None,
            FindingSeverity::Warn,
        )]));
        let comparison = baseline.compare(&current, None).unwrap();
        assert_eq!(comparison.new_count(), 1);
        assert_eq!(comparison.report.findings.len(), 1);
        assert_eq!(comparison.report.findings[0].id, "interface.empty");
        assert_eq!(comparison.baselined_count(), 2);
        assert_eq!(comparison.report.baselined_findings.len(), 2);
        assert!(comparison.removed_findings.is_empty());
    }

    #[test]
    fn baseline_entry_never_hides_new_rules_or_changed_locations() {
        let baseline = AuditBaseline::from_report(&AuditReport::from_findings(vec![finding(
            "function.empty-name",
            Some("function::a"),
            FindingSeverity::Error,
        )]));
        let current = AuditReport::from_findings(vec![
            finding(
                "function.empty-name",
                Some("function::b"),
                FindingSeverity::Error,
            ),
            finding("artifact.no-code", None, FindingSeverity::Warn),
        ]);
        let comparison = baseline.compare(&current, None).unwrap();
        assert_eq!(
            comparison
                .new_findings
                .iter()
                .map(|finding| (finding.id.as_str(), finding.path.as_deref()))
                .collect::<Vec<_>>(),
            vec![
                ("artifact.no-code", None),
                ("function.empty-name", Some("function::b")),
            ]
        );
        assert_eq!(comparison.removed_count(), 1);
        assert_eq!(
            comparison.removed_findings[0].path.as_deref(),
            Some("function::a")
        );
    }

    #[test]
    fn baseline_comparison_reports_removed_findings() {
        let baseline = AuditBaseline::from_report(&AuditReport::from_findings(vec![
            finding("spec.error", None, FindingSeverity::Error),
            finding("artifact.no-code", None, FindingSeverity::Warn),
        ]));
        let current =
            AuditReport::from_findings(vec![finding("spec.error", None, FindingSeverity::Error)]);
        let comparison = baseline.compare(&current, None).unwrap();
        assert_eq!(comparison.new_count(), 0);
        assert_eq!(comparison.baselined_count(), 1);
        assert_eq!(comparison.removed_count(), 1);
        assert_eq!(comparison.removed_findings[0].rule, "artifact.no-code");
        assert_eq!(comparison.report.removed_findings.len(), 1);
    }

    #[test]
    fn baseline_parses_report_envelopes_and_respects_artifact_context() {
        let value = serde_json::json!({
            "schema_version": "1.0",
            "kind": "inspect",
            "data": {
                "wasm": { "artifact_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" },
                "audit": {
                    "status": "WARN",
                    "findings": [{
                        "id": "artifact.no-code",
                        "severity": "WARN",
                        "message": "no code",
                        "path": null,
                        "experimental": false
                    }]
                }
            }
        });
        let baseline = AuditBaseline::from_value(&value).unwrap();
        assert_eq!(
            baseline.artifact.as_deref(),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );
        let report = AuditReport::from_findings(vec![finding(
            "artifact.no-code",
            None,
            FindingSeverity::Warn,
        )]);
        let same = baseline
            .compare(
                &report,
                Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            )
            .unwrap();
        assert_eq!(same.new_count(), 0);
        let changed = baseline
            .compare(
                &report,
                Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
            )
            .unwrap();
        assert_eq!(changed.new_count(), 1);

        let bare = AuditBaseline::parse_json(
            r#"{"status":"WARN","findings":[{"rule":"artifact.no-code"}]}"#,
        )
        .unwrap();
        assert_eq!(bare.findings.len(), 1);
        assert_eq!(bare.findings[0].rule, "artifact.no-code");
    }

    #[test]
    fn invalid_or_wrong_kind_baselines_are_rejected() {
        let cases = [
            ("{", "invalid baseline JSON"),
            (
                r#"{"kind":"events","data":{"events":[]}}"#,
                "not an audit report",
            ),
            (
                r#"{"kind":"inspect","data":{"wasm":{},"audit":null}}"#,
                "has no `audit` findings",
            ),
            (r#"{"foo":1}"#, "no `findings` array"),
            (
                r#"{"findings":[{"rule":"artifact.nope"}]}"#,
                "unknown audit rule id",
            ),
            (
                r#"{"findings":[{"rule":"artifact.no-code","path":7}]}"#,
                "`path` must be a string or null",
            ),
        ];
        for (input, needle) in cases {
            let error = AuditBaseline::parse_json(input).unwrap_err().to_string();
            assert!(error.contains(needle), "{input}: {error}");
        }
    }

    #[test]
    fn iso_dates_are_computed_without_a_calendar_dependency() {
        assert_eq!(iso_date_from_days(0), "1970-01-01");
        assert_eq!(iso_date_from_days(19_782), "2024-02-29");
        let today = current_utc_date();
        assert!(validate_date(&today).is_ok(), "{today}");
        assert!(validate_date("2023-02-29").is_err());
        assert!(validate_date("2024-02-29").is_ok());
        assert!(validate_date("2026-1-01").is_err());
    }

    #[test]
    fn registered_rule_ids_are_sorted_and_unique() {
        let mut sorted = RULE_IDS.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted, RULE_IDS);
    }

    #[test]
    fn experimental_ids_are_registered_and_sorted() {
        let mut sorted = EXPERIMENTAL_RULE_IDS.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted, EXPERIMENTAL_RULE_IDS);
        for id in EXPERIMENTAL_RULE_IDS {
            assert!(
                RULE_IDS.contains(id),
                "unregistered experimental rule `{id}`"
            );
        }
    }

    #[test]
    fn default_config_skips_experimental_rules() {
        let wasm = observatory_wasm::inspect(&minimal_module()).unwrap();
        let report = audit_artifact_with_config(&wasm, &AuditConfig::default()).unwrap();
        assert!(report.findings.iter().all(|finding| !finding.experimental));
        assert!(report
            .findings
            .iter()
            .any(|finding| finding.id == "artifact.no-code"));
        assert!(!report
            .findings
            .iter()
            .any(|finding| finding.id == "artifact.no-contract-spec"));
    }

    #[test]
    fn unlisted_rules_are_skipped() {
        let wasm = observatory_wasm::inspect(&minimal_module()).unwrap();
        let config = AuditConfig {
            enabled: Some(vec!["artifact.no-contract-spec".to_string()]),
            severity: BTreeMap::new(),
        };
        let report = audit_artifact_with_config(&wasm, &config).unwrap();
        assert_eq!(
            report
                .findings
                .iter()
                .map(|finding| finding.id.as_str())
                .collect::<Vec<_>>(),
            vec!["artifact.no-contract-spec"]
        );
    }

    #[test]
    fn severity_override_changes_the_status() {
        let wasm = observatory_wasm::inspect(&minimal_module()).unwrap();
        let config = AuditConfig {
            enabled: Some(vec!["artifact.no-code".to_string()]),
            severity: BTreeMap::from([("artifact.no-code".to_string(), FindingSeverity::Error)]),
        };
        let report = audit_artifact_with_config(&wasm, &config).unwrap();
        assert_eq!(report.status, AuditStatus::Error);
        assert_eq!(report.findings[0].severity, FindingSeverity::Error);
    }

    #[test]
    fn unknown_rule_ids_are_rejected() {
        let wasm = observatory_wasm::inspect(&minimal_module()).unwrap();
        let enabled = AuditConfig {
            enabled: Some(vec!["artifact.nope".to_string()]),
            severity: BTreeMap::new(),
        };
        let error = audit_artifact_with_config(&wasm, &enabled).unwrap_err();
        assert!(error
            .to_string()
            .contains("unknown audit rule id `artifact.nope`"));

        let severity = AuditConfig {
            enabled: None,
            severity: BTreeMap::from([("artifact.nope".to_string(), FindingSeverity::Warn)]),
        };
        let error = audit_artifact_with_config(&wasm, &severity).unwrap_err();
        assert!(error
            .to_string()
            .contains("unknown audit rule id `artifact.nope`"));
    }

    fn rule_filter(include: &[&str], ignore: &[&str]) -> RuleFilter {
        RuleFilter {
            include: include.iter().map(|id| (*id).to_string()).collect(),
            ignore: ignore.iter().map(|id| (*id).to_string()).collect(),
        }
    }

    #[test]
    fn rule_filter_include_overrides_config_enabled_and_ignore_subtracts() {
        let config = AuditConfig {
            enabled: Some(vec!["spec.error".to_string()]),
            severity: BTreeMap::from([("artifact.no-code".to_string(), FindingSeverity::Error)]),
        };
        let (resolved, metadata) = config
            .resolve_rule_filter(&rule_filter(
                &["artifact.no-code", "function.unknown-type"],
                &["function.empty-name"],
            ))
            .unwrap();
        assert_eq!(
            resolved.enabled,
            Some(vec![
                "artifact.no-code".to_string(),
                "function.unknown-type".to_string()
            ])
        );
        assert_eq!(resolved.severity, config.severity);
        assert_eq!(
            metadata,
            RuleFilterMetadata {
                include: vec![
                    "artifact.no-code".to_string(),
                    "function.unknown-type".to_string()
                ],
                ignore: vec!["function.empty-name".to_string()],
                effective: vec![
                    "artifact.no-code".to_string(),
                    "function.unknown-type".to_string()
                ],
            }
        );

        let configured = AuditConfig {
            enabled: Some(vec![
                "artifact.no-code".to_string(),
                "spec.error".to_string(),
            ]),
            severity: BTreeMap::new(),
        };
        let (subtracted, metadata) = configured
            .resolve_rule_filter(&rule_filter(&[], &["spec.error"]))
            .unwrap();
        assert_eq!(
            subtracted.enabled,
            Some(vec!["artifact.no-code".to_string()])
        );
        assert_eq!(metadata.effective, vec!["artifact.no-code".to_string()]);

        let default_config = AuditConfig::default();
        let (ignored, metadata) = default_config
            .resolve_rule_filter(&rule_filter(&[], &["spec.error"]))
            .unwrap();
        assert_eq!(
            metadata.effective,
            RULE_IDS
                .iter()
                .copied()
                .filter(|id| !EXPERIMENTAL_RULE_IDS.contains(id) && *id != "spec.error")
                .map(str::to_string)
                .collect::<Vec<_>>()
        );
        assert_eq!(ignored.enabled, Some(metadata.effective));
    }

    #[test]
    fn rule_filter_rejects_conflicts_and_empty_effective_sets() {
        let config = AuditConfig::default();
        let conflict = config
            .resolve_rule_filter(&rule_filter(&["artifact.no-code"], &["artifact.no-code"]))
            .unwrap_err();
        assert!(conflict.to_string().contains("both included"));

        let config = AuditConfig {
            enabled: Some(vec!["artifact.no-code".to_string()]),
            severity: BTreeMap::new(),
        };
        let empty = config
            .resolve_rule_filter(&rule_filter(&[], &["artifact.no-code"]))
            .unwrap_err();
        assert!(empty.to_string().contains("select no rules"));

        let unknown = config
            .resolve_rule_filter(&rule_filter(&["artifact.nope"], &[]))
            .unwrap_err();
        assert!(unknown.to_string().contains("unknown audit rule id"));

        let default_config = AuditConfig::default();
        let (resolved, metadata) = default_config
            .resolve_rule_filter(&rule_filter(&[], &["artifact.no-code"]))
            .unwrap();
        assert_eq!(resolved.enabled, Some(metadata.effective));
    }

    #[test]
    fn every_registered_rule_is_documented() {
        let doc = include_str!("../../../docs/security.md");
        for id in RULE_IDS {
            assert!(
                doc.contains(&format!("`{id}`")),
                "rule `{id}` is missing from docs/security.md"
            );
        }
    }

    #[test]
    fn emitted_rule_ids_are_registered() {
        let report = audit_interface(&interface(vec![
            spec_function(
                "",
                &[("x", ty_udt("Missing")), ("x", ScSpecTypeDef::U32)],
                None,
            ),
            spec_function("a", &[], None),
            spec_function("a", &[], None),
            spec_struct("S", &[("f", ScSpecTypeDef::U32), ("f", ScSpecTypeDef::U32)]),
            spec_enum("E", &[("A", 0), ("A", 1)]),
        ]));
        let artifact = audit_artifact(&observatory_wasm::inspect(&minimal_module()).unwrap());
        for finding in report.findings.iter().chain(&artifact.findings) {
            assert!(
                RULE_IDS.contains(&finding.id.as_str()),
                "unregistered rule id `{}`",
                finding.id
            );
        }
    }

    #[test]
    fn naming_heuristics_are_experimental_and_implemented() {
        assert!(has_mixed_script("\u{0430}mount"));
        assert!(!has_mixed_script("amount"));
        assert!(has_zero_width("Pay\u{200B}load"));
        assert!(!has_zero_width("Payload"));

        for id in ["naming.mixed-script", "naming.zero-width"] {
            assert!(RULE_IDS.contains(&id), "{id} must be registered");
            assert!(
                EXPERIMENTAL_RULE_IDS.contains(&id),
                "{id} must be experimental"
            );
        }

        let default = AuditConfig::default();
        let report = default.apply(AuditReport::from_findings(vec![Finding {
            id: "naming.mixed-script".to_string(),
            severity: FindingSeverity::Warn,
            message: "test".to_string(),
            path: None,
            experimental: true,
        }]));
        assert!(
            report
                .findings
                .iter()
                .all(|finding| !finding.id.starts_with("naming.")),
            "experimental naming rules must be off by default"
        );
    }

    #[test]
    fn rule_descriptions_cover_the_registry() {
        let ids: Vec<&str> = RULE_REGISTRY.iter().map(|rule| rule.id).collect();
        assert_eq!(ids, RULE_IDS);
        for rule in RULE_REGISTRY {
            assert!(
                !rule.description.trim().is_empty(),
                "empty description for {}",
                rule.id
            );
        }
    }

    #[test]
    fn rule_registry_matches_documented_rules() {
        let doc = include_str!("../../../docs/security.md");
        let mut documented = BTreeMap::new();
        for line in doc.lines() {
            let Some(rest) = line.strip_prefix("| <a id=\"") else {
                continue;
            };
            let Some((_, rest)) = rest.split_once("></a>`") else {
                continue;
            };
            let Some((id, rest)) = rest.split_once('`') else {
                continue;
            };
            let columns: Vec<&str> = rest.split('|').map(str::trim).collect();
            let severity = match columns.get(1).copied() {
                Some("ERROR") => FindingSeverity::Error,
                Some("WARN") => FindingSeverity::Warn,
                other => panic!("unexpected documented severity for `{id}`: {other:?}"),
            };
            let experimental = match columns.get(2).copied() {
                Some("yes") => true,
                Some("no") => false,
                other => panic!("unexpected documented experimental flag for `{id}`: {other:?}"),
            };
            assert!(
                documented.insert(id, (severity, experimental)).is_none(),
                "duplicate documented rule `{id}`"
            );
        }
        let registry: BTreeMap<&str, (FindingSeverity, bool)> = RULE_REGISTRY
            .iter()
            .map(|rule| (rule.id, (rule.default_severity, rule.experimental)))
            .collect();
        assert_eq!(documented, registry);
    }

    #[test]
    fn rule_registry_matches_rule_id_lists() {
        for rule in RULE_REGISTRY {
            assert!(RULE_IDS.contains(&rule.id));
            assert_eq!(
                rule.experimental,
                EXPERIMENTAL_RULE_IDS.contains(&rule.id),
                "experimental flag mismatch for {}",
                rule.id
            );
        }
        assert_eq!(RULE_REGISTRY.len(), RULE_IDS.len());
    }

    #[test]
    fn sarif_document_has_a_valid_structure() {
        let report = AuditReport::from_findings(vec![
            finding(
                "function.empty-name",
                Some("function::"),
                FindingSeverity::Error,
            ),
            finding("artifact.no-code", None, FindingSeverity::Warn),
            finding(
                "function.empty-name",
                Some("function::second"),
                FindingSeverity::Error,
            ),
        ]);
        let document = to_sarif(&report);

        assert_eq!(document["version"], "2.1.0");
        assert_eq!(
            document["$schema"],
            "https://json.schemastore.org/sarif-2.1.0.json"
        );
        let runs = document["runs"].as_array().expect("runs array");
        assert_eq!(runs.len(), 1);
        let run = &runs[0];
        assert!(run["tool"]["driver"]["name"]
            .as_str()
            .is_some_and(|name| !name.is_empty()));
        assert!(run["properties"]["note"]
            .as_str()
            .is_some_and(|note| note.contains("not a security certification")));

        let rules = run["tool"]["driver"]["rules"]
            .as_array()
            .expect("rules array");
        assert!(!rules.is_empty());
        let mut rule_ids = Vec::new();
        for rule in rules {
            let id = rule["id"].as_str().expect("rule id");
            assert!(RULE_IDS.contains(&id), "unregistered rule id `{id}`");
            assert!(rule["shortDescription"]["text"]
                .as_str()
                .is_some_and(|text| !text.is_empty()));
            assert!(matches!(
                rule["defaultConfiguration"]["level"].as_str(),
                Some("error" | "warning" | "note" | "none")
            ));
            rule_ids.push(id.to_string());
        }
        let mut sorted_rules = rule_ids.clone();
        sorted_rules.sort();
        sorted_rules.dedup();
        assert_eq!(rule_ids, sorted_rules, "rules must be sorted and unique");

        let results = run["results"].as_array().expect("results array");
        assert_eq!(results.len(), report.findings.len());
        let mut result_keys = Vec::new();
        for result in results {
            let rule_id = result["ruleId"].as_str().expect("result rule id");
            assert!(
                rule_ids.iter().any(|id| id == rule_id),
                "result references an undeclared rule `{rule_id}`"
            );
            assert!(matches!(
                result["level"].as_str(),
                Some("error" | "warning" | "note" | "none")
            ));
            assert!(!result["message"]["text"]
                .as_str()
                .expect("result message")
                .is_empty());
            match result["locations"].as_array() {
                Some(locations) => {
                    assert_eq!(locations.len(), 1);
                    result_keys.push(format!(
                        "{rule_id}|{}",
                        locations[0]["physicalLocation"]["artifactLocation"]["uri"]
                            .as_str()
                            .expect("location uri")
                    ));
                }
                None => result_keys.push(format!("{rule_id}|")),
            }
        }
        let mut sorted_results = result_keys.clone();
        sorted_results.sort();
        assert_eq!(result_keys, sorted_results, "results must be sorted");
        assert_eq!(
            result_keys,
            vec![
                "artifact.no-code|",
                "function.empty-name|function::",
                "function.empty-name|function::second",
            ]
        );
    }

    #[test]
    fn sarif_rules_link_to_documented_anchors() {
        let report = AuditReport::from_findings(
            RULE_IDS
                .iter()
                .map(|id| finding(id, None, FindingSeverity::Warn))
                .collect(),
        );
        let document = to_sarif(&report);
        let rules = document["runs"][0]["tool"]["driver"]["rules"]
            .as_array()
            .expect("rules array");
        assert_eq!(rules.len(), RULE_IDS.len());
        let doc = include_str!("../../../docs/security.md");
        let base = format!(
            "{}/blob/main/docs/security.md#",
            "https://github.com/AyinkxLab/stellar-contract-platform"
        );
        for rule in rules {
            let id = rule["id"].as_str().expect("rule id");
            let expected_help_uri = format!("{base}{}", id.to_ascii_lowercase());
            assert_eq!(
                rule["helpUri"].as_str(),
                Some(expected_help_uri.as_str()),
                "unexpected helpUri for {id}"
            );
            assert!(rule["help"]["text"]
                .as_str()
                .is_some_and(|text| !text.trim().is_empty()));
            assert!(
                doc.contains(&format!("<a id=\"{}\"></a>", id.to_ascii_lowercase())),
                "rule `{id}` anchor is missing from docs/security.md"
            );
        }

        for (id, anchor) in [
            (
                "spec.error",
                "https://github.com/AyinkxLab/stellar-contract-platform/blob/main/docs/security.md#spec.error",
            ),
            (
                "artifact.no-code",
                "https://github.com/AyinkxLab/stellar-contract-platform/blob/main/docs/security.md#artifact.no-code",
            ),
            (
                "naming.mixed-script",
                "https://github.com/AyinkxLab/stellar-contract-platform/blob/main/docs/security.md#naming.mixed-script",
            ),
        ] {
            let rule = rules
                .iter()
                .find(|rule| rule["id"] == id)
                .expect("sample rule");
            assert_eq!(rule["helpUri"], anchor);
        }
    }

    #[test]
    fn sarif_output_is_deterministic() {
        let findings = vec![
            finding("artifact.no-code", None, FindingSeverity::Warn),
            finding(
                "function.empty-name",
                Some("function::b"),
                FindingSeverity::Error,
            ),
            finding(
                "function.empty-name",
                Some("function::a"),
                FindingSeverity::Error,
            ),
        ];
        let first = to_sarif(&AuditReport::from_findings(findings.clone()));
        let second = to_sarif(&AuditReport::from_findings(findings));
        assert_eq!(first, second);
        assert_eq!(
            serde_json::to_string(&first).unwrap(),
            serde_json::to_string(&second).unwrap()
        );
    }
}
