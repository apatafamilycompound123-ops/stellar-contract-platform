//! Documented interface compatibility rules engine.
//!
//! Compatibility is a policy decision layered on top of the raw diff. The
//! engine never returns a bare boolean: it returns a status, the explicit rules
//! that fired, and the underlying changes.
//!
//! # Default (strict) rules
//!
//! A change is **incompatible** when it is a removal or a modification of an
//! existing public contract surface:
//!
//! | Rule | Default |
//! | ---- | ------- |
//! | Removing a function | incompatible |
//! | Changing a function signature (parameters or return type) | incompatible |
//! | Removing a type | incompatible |
//! | Renaming a type (identical shape) | incompatible |
//! | Changing a type definition | incompatible |
//! | Adding a case to an enum (or error enum) | incompatible |
//! | Removing an event | incompatible |
//! | Renaming an event (identical shape) | incompatible |
//! | Changing an event | incompatible |
//! | Adding a function, type, or event | compatible |
//! | Documentation-only changes | compatible (informational) |
//!
//! Any of the removal/modification rules can be relaxed through
//! [`CompatibilityPolicy`]. Relaxing a rule does not make the change disappear;
//! it is reported as a non-breaking note.
//!
//! Adding an enum case is breaking by default: consumers that match enums
//! exhaustively (or decode a closed set of cases) can break when a new case
//! appears. It has its own `enum_case_added` rule so projects whose consumers
//! tolerate new cases can relax it without relaxing other type changes.
//!
//! If the baseline interface is empty there is nothing to compare against, so
//! the status is [`CompatibilityStatus::Unknown`] rather than a false verdict.

use std::collections::BTreeMap;
use std::fmt;

use observatory_core::{ObservatoryError, Result};
pub use observatory_diff::ChangeKind;
use observatory_diff::{diff, InterfaceDiff, Severity};
use observatory_interface::ContractInterface;
use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

/// The overall compatibility verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompatibilityStatus {
    /// No breaking change under the active policy.
    Compatible,
    /// At least one breaking change under the active policy.
    Incompatible,
    /// There is insufficient information to decide.
    Unknown,
}

/// The action a policy assigns to a change kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeAction {
    /// The change makes the interface incompatible.
    Breaking,
    /// The change is reported as a non-breaking note.
    Note,
}

impl ChangeAction {
    /// The stable wire name (`breaking` or `note`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            ChangeAction::Breaking => "breaking",
            ChangeAction::Note => "note",
        }
    }
}

const LEGACY_FIELDS: [&str; 6] = [
    "function_removal_is_breaking",
    "signature_change_is_breaking",
    "type_removal_is_breaking",
    "type_change_is_breaking",
    "event_removal_is_breaking",
    "event_change_is_breaking",
];

const OPTIONAL_LEGACY_FIELDS: [&str; 1] = ["enum_case_addition_is_breaking"];

const POLICY_FIELDS: [&str; 8] = [
    "rules",
    "function_removal_is_breaking",
    "signature_change_is_breaking",
    "type_removal_is_breaking",
    "type_change_is_breaking",
    "event_removal_is_breaking",
    "event_change_is_breaking",
    "enum_case_addition_is_breaking",
];

/// Configuration of the compatibility rules.
///
/// The policy maps every [`ChangeKind`] to a [`ChangeAction`]. The canonical
/// JSON representation is an object with a single `rules` object whose keys are
/// the snake_case change kinds in [`ChangeKind::ALL`] declaration order and
/// whose values are `breaking` or `note`:
///
/// ```json
/// {
///   "rules": {
///     "function_added": "note",
///     "function_removed": "breaking"
///   }
/// }
/// ```
///
/// Deserialization still accepts the legacy six-boolean policy documents; see
/// [`CompatibilityPolicy::from_legacy`]. Serialization always emits the
/// canonical map form.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CompatibilityPolicy {
    rules: BTreeMap<ChangeKind, ChangeAction>,
}

impl Default for CompatibilityPolicy {
    fn default() -> Self {
        CompatibilityPolicy::strict()
    }
}

impl CompatibilityPolicy {
    /// The default strict policy: removals, renames, and changes are breaking;
    /// additions are notes, except enum case additions, which are breaking by
    /// default.
    #[must_use]
    pub fn strict() -> Self {
        let mut rules: BTreeMap<ChangeKind, ChangeAction> = ChangeKind::ALL
            .into_iter()
            .map(|kind| (kind, ChangeAction::Note))
            .collect();
        for kind in [
            ChangeKind::FunctionRemoved,
            ChangeKind::FunctionChanged,
            ChangeKind::FunctionRenamed,
            ChangeKind::TypeRemoved,
            ChangeKind::TypeRenamed,
            ChangeKind::TypeChanged,
            ChangeKind::EnumCaseAdded,
            ChangeKind::EventRemoved,
            ChangeKind::EventRenamed,
            ChangeKind::EventChanged,
        ] {
            rules.insert(kind, ChangeAction::Breaking);
        }
        Self { rules }
    }

    /// An additive-only policy.
    ///
    /// Additions (new functions, types, events, and enum cases) are compatible,
    /// while every removal or modification of an existing public surface is
    /// breaking. This is the evolution contract for consumers that can tolerate
    /// new surface but not changed or removed surface.
    #[must_use]
    pub fn additive() -> Self {
        let mut rules: BTreeMap<ChangeKind, ChangeAction> = ChangeKind::ALL
            .into_iter()
            .map(|kind| (kind, ChangeAction::Note))
            .collect();
        for kind in [
            ChangeKind::FunctionRemoved,
            ChangeKind::FunctionChanged,
            ChangeKind::FunctionRenamed,
            ChangeKind::TypeRemoved,
            ChangeKind::TypeRenamed,
            ChangeKind::TypeChanged,
            ChangeKind::EventRemoved,
            ChangeKind::EventRenamed,
            ChangeKind::EventChanged,
        ] {
            rules.insert(kind, ChangeAction::Breaking);
        }
        Self { rules }
    }

    /// A lenient policy that treats all changes as non-breaking notes.
    ///
    /// This is useful only when downstream consumers are known to tolerate any
    /// interface change; use it deliberately.
    #[must_use]
    pub fn lenient() -> Self {
        let rules = ChangeKind::ALL
            .into_iter()
            .map(|kind| (kind, ChangeAction::Note))
            .collect();
        Self { rules }
    }

    /// Build a policy from an explicit change-kind map.
    ///
    /// Every [`ChangeKind`] must be present; a missing kind is rejected so a
    /// typo or omitted kind cannot silently fall back to a default.
    pub fn from_rules(rules: BTreeMap<ChangeKind, ChangeAction>) -> Result<Self> {
        for kind in ChangeKind::ALL {
            if !rules.contains_key(&kind) {
                return Err(ObservatoryError::invalid(format!(
                    "compatibility policy is missing a rule for `{}`",
                    kind.as_str()
                )));
            }
        }
        Ok(Self { rules })
    }

    /// Build a policy from the legacy six-boolean document.
    fn from_legacy(legacy: &BTreeMap<String, bool>) -> std::result::Result<Self, String> {
        for field in LEGACY_FIELDS {
            if !legacy.contains_key(field) {
                return Err(format!("missing field `{field}`"));
            }
        }
        let breaking = |field: &str| legacy[field];
        let mut rules = BTreeMap::new();
        for kind in ChangeKind::ALL {
            let is_breaking = match kind {
                ChangeKind::FunctionAdded | ChangeKind::TypeAdded | ChangeKind::EventAdded => false,
                ChangeKind::FunctionRemoved => breaking("function_removal_is_breaking"),
                ChangeKind::FunctionChanged | ChangeKind::FunctionRenamed => {
                    breaking("signature_change_is_breaking")
                }
                ChangeKind::TypeRemoved | ChangeKind::TypeRenamed => {
                    breaking("type_removal_is_breaking")
                }
                ChangeKind::TypeChanged => breaking("type_change_is_breaking"),
                ChangeKind::EnumCaseAdded => legacy
                    .get("enum_case_addition_is_breaking")
                    .copied()
                    .unwrap_or_else(|| breaking("type_change_is_breaking")),
                ChangeKind::EventRemoved | ChangeKind::EventRenamed => {
                    breaking("event_removal_is_breaking")
                }
                ChangeKind::EventChanged => breaking("event_change_is_breaking"),
            };
            rules.insert(
                kind,
                if is_breaking {
                    ChangeAction::Breaking
                } else {
                    ChangeAction::Note
                },
            );
        }
        Ok(Self { rules })
    }

    /// The per-change-kind rule map, in stable change-kind order.
    #[must_use]
    pub fn rules(&self) -> &BTreeMap<ChangeKind, ChangeAction> {
        &self.rules
    }

    /// Replace the action for one change kind.
    pub fn set_action(&mut self, kind: ChangeKind, action: ChangeAction) {
        self.rules.insert(kind, action);
    }

    /// Return a copy with the action for one change kind replaced.
    #[must_use]
    pub fn with_action(mut self, kind: ChangeKind, action: ChangeAction) -> Self {
        self.set_action(kind, action);
        self
    }

    /// The action assigned to a change kind.
    #[must_use]
    pub fn action(&self, kind: ChangeKind) -> ChangeAction {
        self.rules.get(&kind).copied().unwrap_or(ChangeAction::Note)
    }

    /// Whether a change kind is breaking under this policy.
    #[must_use]
    pub fn is_breaking(&self, kind: ChangeKind) -> bool {
        self.action(kind) == ChangeAction::Breaking
    }
}

impl<'de> Deserialize<'de> for CompatibilityPolicy {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct PolicyVisitor;

        impl<'de> Visitor<'de> for PolicyVisitor {
            type Value = CompatibilityPolicy;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(
                    "a compatibility policy with a `rules` map or the legacy boolean fields",
                )
            }

            fn visit_map<A>(self, mut map: A) -> std::result::Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut rules: Option<BTreeMap<ChangeKind, ChangeAction>> = None;
                let mut legacy: BTreeMap<String, bool> = BTreeMap::new();
                while let Some(key) = map.next_key::<String>()? {
                    if key == "rules" {
                        if rules.is_some() {
                            return Err(de::Error::duplicate_field("rules"));
                        }
                        rules = Some(map.next_value()?);
                        continue;
                    }
                    if !LEGACY_FIELDS.contains(&key.as_str())
                        && !OPTIONAL_LEGACY_FIELDS.contains(&key.as_str())
                    {
                        return Err(de::Error::custom(format!(
                            "unknown field `{key}`, expected one of {}",
                            POLICY_FIELDS
                                .iter()
                                .map(|field| format!("`{field}`"))
                                .collect::<Vec<_>>()
                                .join(", ")
                        )));
                    }
                    if legacy.contains_key(&key) {
                        return Err(de::Error::custom(format!("duplicate field `{key}`")));
                    }
                    let value = map.next_value::<bool>().map_err(|error| {
                        de::Error::custom(format!("invalid value for `{key}`: {error}"))
                    })?;
                    legacy.insert(key, value);
                }
                if let Some(rules) = rules {
                    if !legacy.is_empty() {
                        return Err(de::Error::custom(
                            "compatibility policy cannot combine `rules` with legacy boolean fields",
                        ));
                    }
                    return CompatibilityPolicy::from_rules(rules).map_err(de::Error::custom);
                }
                CompatibilityPolicy::from_legacy(&legacy).map_err(de::Error::custom)
            }
        }

        deserializer.deserialize_map(PolicyVisitor)
    }
}

/// One rule outcome with its explanation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompatibilityReason {
    /// Whether this reason makes the interface incompatible.
    pub breaking: bool,
    /// A stable path, for example `function::transfer`.
    pub path: String,
    /// Human-readable explanation.
    pub message: String,
}

/// The result of assessing compatibility.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompatibilityAssessment {
    /// Overall verdict.
    pub status: CompatibilityStatus,
    /// The active policy.
    pub policy: CompatibilityPolicy,
    /// Non-secret description of where the policy came from, when it was
    /// resolved by a caller such as the CLI (for example `default`, a profile
    /// name, or a policy file path). Library callers that construct a policy
    /// directly leave this absent so serialized fixtures stay stable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_source: Option<String>,
    /// Reasons that contributed to the verdict, deterministically ordered.
    pub reasons: Vec<CompatibilityReason>,
    /// The underlying diff.
    pub diff: InterfaceDiff,
}

impl CompatibilityAssessment {
    /// Whether the status is [`CompatibilityStatus::Incompatible`].
    #[must_use]
    pub fn is_incompatible(&self) -> bool {
        self.status == CompatibilityStatus::Incompatible
    }

    /// Record a non-secret description of where the policy came from.
    #[must_use]
    pub fn with_policy_source(mut self, source: impl Into<String>) -> Self {
        self.policy_source = Some(source.into());
        self
    }
}

/// Assess compatibility of `new` relative to the `old` baseline under `policy`.
#[must_use]
pub fn assess(
    old: &ContractInterface,
    new: &ContractInterface,
    policy: CompatibilityPolicy,
) -> CompatibilityAssessment {
    let diff = diff(old, new);

    if old.is_empty() {
        return CompatibilityAssessment {
            status: CompatibilityStatus::Unknown,
            policy,
            policy_source: None,
            reasons: vec![CompatibilityReason {
                breaking: false,
                path: "interface".to_string(),
                message:
                    "baseline interface is empty; there is no public surface to compare against"
                        .to_string(),
            }],
            diff,
        };
    }

    let mut reasons = Vec::new();
    let mut incompatible = false;
    for change in &diff.changes {
        if change.severity == Severity::Informational {
            continue;
        }
        let breaking = policy.is_breaking(change.kind);
        incompatible |= breaking;
        reasons.push(CompatibilityReason {
            breaking,
            path: change.path.clone(),
            message: change.detail.clone(),
        });
    }

    let status = if incompatible {
        CompatibilityStatus::Incompatible
    } else {
        CompatibilityStatus::Compatible
    };

    CompatibilityAssessment {
        status,
        policy,
        policy_source: None,
        reasons,
        diff,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use observatory_spec::normalize;
    use observatory_testutil::spec::{
        spec_enum, spec_error_enum, spec_event, spec_event_with_doc, spec_function, spec_struct,
    };
    use stellar_xdr::{
        ScSpecEntry, ScSpecEventDataFormat, ScSpecEventParamLocationV0, ScSpecTypeDef,
    };

    fn interface(entries: Vec<ScSpecEntry>) -> ContractInterface {
        ContractInterface::from_spec(normalize(entries)).expect("valid spec")
    }

    #[test]
    fn removed_function_is_incompatible() {
        let old = interface(vec![
            spec_function("a", &[], None),
            spec_function("b", &[], None),
        ]);
        let new = interface(vec![spec_function("a", &[], None)]);
        let assessment = assess(&old, &new, CompatibilityPolicy::default());
        assert_eq!(assessment.status, CompatibilityStatus::Incompatible);
        assert!(assessment.is_incompatible());
        assert!(assessment
            .reasons
            .iter()
            .any(|r| r.breaking && r.path == "function::b"));
    }

    #[test]
    fn added_function_is_compatible() {
        let old = interface(vec![spec_function("a", &[], None)]);
        let new = interface(vec![
            spec_function("a", &[], None),
            spec_function("b", &[], None),
        ]);
        let assessment = assess(&old, &new, CompatibilityPolicy::default());
        assert_eq!(assessment.status, CompatibilityStatus::Compatible);
    }

    #[test]
    fn changed_signature_is_incompatible() {
        let old = interface(vec![spec_function("f", &[("x", ScSpecTypeDef::U32)], None)]);
        let new = interface(vec![spec_function("f", &[("x", ScSpecTypeDef::U64)], None)]);
        let assessment = assess(&old, &new, CompatibilityPolicy::default());
        assert_eq!(assessment.status, CompatibilityStatus::Incompatible);
    }

    #[test]
    fn type_change_is_incompatible() {
        let old = interface(vec![spec_struct("S", &[("a", ScSpecTypeDef::U32)])]);
        let new = interface(vec![spec_struct("S", &[("a", ScSpecTypeDef::U64)])]);
        assert_eq!(
            assess(&old, &new, CompatibilityPolicy::default()).status,
            CompatibilityStatus::Incompatible
        );
    }

    #[test]
    fn enum_case_addition_is_breaking_by_default() {
        let old = interface(vec![spec_enum("Status", &[("Active", 0)])]);
        let new = interface(vec![spec_enum("Status", &[("Active", 0), ("Paused", 1)])]);
        let assessment = assess(&old, &new, CompatibilityPolicy::default());
        assert_eq!(assessment.status, CompatibilityStatus::Incompatible);
        assert!(assessment.diff.changes.iter().any(|change| {
            change.kind == ChangeKind::EnumCaseAdded && change.path == "type::Status"
        }));
        assert!(assessment
            .reasons
            .iter()
            .any(|reason| reason.breaking && reason.path == "type::Status"));
    }

    #[test]
    fn error_enum_case_addition_is_breaking_by_default() {
        let old = interface(vec![spec_error_enum("Error", &[("NotFound", 1)])]);
        let new = interface(vec![spec_error_enum(
            "Error",
            &[("NotFound", 1), ("Unauthorized", 2)],
        )]);
        let assessment = assess(&old, &new, CompatibilityPolicy::default());
        assert_eq!(assessment.status, CompatibilityStatus::Incompatible);
        assert!(assessment
            .diff
            .changes
            .iter()
            .any(|change| change.kind == ChangeKind::EnumCaseAdded));
    }

    #[test]
    fn enum_case_addition_rule_only_affects_enum_case_additions() {
        let old_enum = interface(vec![spec_enum("Status", &[("Active", 0)])]);
        let added_case = interface(vec![spec_enum("Status", &[("Active", 0), ("Paused", 1)])]);
        let policy = CompatibilityPolicy::strict()
            .with_action(ChangeKind::EnumCaseAdded, ChangeAction::Note);
        let assessment = assess(&old_enum, &added_case, policy.clone());
        assert_eq!(assessment.status, CompatibilityStatus::Compatible);
        assert!(assessment.reasons.iter().all(|reason| !reason.breaking));

        let changed_value = interface(vec![spec_enum("Status", &[("Active", 1)])]);
        let assessment = assess(&old_enum, &changed_value, policy.clone());
        assert_eq!(assessment.status, CompatibilityStatus::Incompatible);

        let old_struct = interface(vec![spec_struct("S", &[("a", ScSpecTypeDef::U32)])]);
        let new_struct = interface(vec![spec_struct("S", &[("a", ScSpecTypeDef::U64)])]);
        let assessment = assess(&old_struct, &new_struct, policy);
        assert_eq!(assessment.status, CompatibilityStatus::Incompatible);
    }

    #[test]
    fn additive_policy_accepts_enum_case_additions() {
        let old = interface(vec![spec_enum("Status", &[("Active", 0)])]);
        let new = interface(vec![spec_enum("Status", &[("Active", 0), ("Paused", 1)])]);
        let assessment = assess(&old, &new, CompatibilityPolicy::additive());
        assert_eq!(assessment.status, CompatibilityStatus::Compatible);
        assert!(assessment.reasons.iter().all(|reason| !reason.breaking));
    }

    #[test]
    fn legacy_enum_case_flag_overrides_type_change_flag() {
        let legacy = r#"{
            "function_removal_is_breaking": true,
            "signature_change_is_breaking": true,
            "type_removal_is_breaking": true,
            "type_change_is_breaking": true,
            "event_removal_is_breaking": true,
            "event_change_is_breaking": true,
            "enum_case_addition_is_breaking": false
        }"#;
        let policy: CompatibilityPolicy = serde_json::from_str(legacy).unwrap();
        assert!(!policy.is_breaking(ChangeKind::EnumCaseAdded));
        assert!(policy.is_breaking(ChangeKind::TypeChanged));
    }

    #[test]
    fn documentation_only_event_change_is_compatible() {
        let params = &[(
            "amount",
            ScSpecTypeDef::I128,
            ScSpecEventParamLocationV0::Data,
        )];
        let old = interface(vec![spec_event("e", &[], params)]);
        let new = interface(vec![spec_event_with_doc(
            "e",
            "updated docs",
            &[],
            params,
            ScSpecEventDataFormat::SingleValue,
        )]);
        let assessment = assess(&old, &new, CompatibilityPolicy::strict());
        assert_eq!(assessment.status, CompatibilityStatus::Compatible);
        assert!(assessment
            .diff
            .changes
            .iter()
            .any(|change| change.kind == ChangeKind::EventChanged
                && change.severity == Severity::Informational));
    }

    #[test]
    fn additive_policy_classifies_every_change_kind() {
        use ChangeKind::*;
        let policy = CompatibilityPolicy::additive();
        for (kind, breaking) in [
            (FunctionAdded, false),
            (TypeAdded, false),
            (EventAdded, false),
            (FunctionRemoved, true),
            (FunctionRenamed, true),
            (FunctionChanged, true),
            (TypeRemoved, true),
            (TypeRenamed, true),
            (TypeChanged, true),
            (EnumCaseAdded, false),
            (EventRemoved, true),
            (EventRenamed, true),
            (EventChanged, true),
        ] {
            assert_eq!(
                policy.is_breaking(kind),
                breaking,
                "unexpected classification for {kind:?}"
            );
        }
    }

    #[test]
    fn additive_policy_accepts_additions_of_every_kind() {
        let old = interface(vec![
            spec_function("f", &[], None),
            spec_struct("S", &[("a", ScSpecTypeDef::U32)]),
            spec_event("e", &[], &[]),
        ]);
        let new = interface(vec![
            spec_function("f", &[], None),
            spec_function("g", &[], None),
            spec_struct("S", &[("a", ScSpecTypeDef::U32)]),
            spec_struct("T", &[("b", ScSpecTypeDef::U32)]),
            spec_event("e", &[], &[]),
            spec_event("e2", &[], &[]),
        ]);
        let assessment = assess(&old, &new, CompatibilityPolicy::additive());
        assert_eq!(assessment.status, CompatibilityStatus::Compatible);
        assert!(assessment.reasons.iter().all(|reason| !reason.breaking));
    }

    #[test]
    fn additive_policy_rejects_removals_and_modifications() {
        let removals = interface(vec![
            spec_function("a", &[], None),
            spec_event("e", &[], &[]),
        ]);
        let removed = assess(
            &removals,
            &interface(vec![spec_function("a", &[], None)]),
            CompatibilityPolicy::additive(),
        );
        assert_eq!(removed.status, CompatibilityStatus::Incompatible);
        assert!(removed
            .reasons
            .iter()
            .any(|r| r.breaking && r.path == "event::e"));

        let old_type = interface(vec![spec_struct("S", &[("a", ScSpecTypeDef::U32)])]);
        let changed_type = interface(vec![spec_struct("S", &[("a", ScSpecTypeDef::U64)])]);
        assert_eq!(
            assess(&old_type, &changed_type, CompatibilityPolicy::additive()).status,
            CompatibilityStatus::Incompatible
        );

        let old_fn = interface(vec![spec_function("f", &[("x", ScSpecTypeDef::U32)], None)]);
        let changed_fn = interface(vec![spec_function("f", &[("x", ScSpecTypeDef::U64)], None)]);
        assert_eq!(
            assess(&old_fn, &changed_fn, CompatibilityPolicy::additive()).status,
            CompatibilityStatus::Incompatible
        );
    }

    #[test]
    fn lenient_policy_accepts_removals_as_notes() {
        let old = interface(vec![
            spec_function("a", &[], None),
            spec_event("e", &[], &[]),
        ]);
        let new = interface(vec![spec_function("a", &[], None)]);
        let assessment = assess(&old, &new, CompatibilityPolicy::lenient());
        assert_eq!(assessment.status, CompatibilityStatus::Compatible);
        assert!(assessment
            .reasons
            .iter()
            .any(|r| !r.breaking && r.path == "event::e"));
    }

    #[test]
    fn empty_baseline_is_unknown() {
        let new = interface(vec![spec_function("a", &[], None)]);
        let assessment = assess(
            &ContractInterface::from_spec(Default::default()).expect("valid spec"),
            &new,
            CompatibilityPolicy::default(),
        );
        assert_eq!(assessment.status, CompatibilityStatus::Unknown);
    }

    #[test]
    fn assessment_is_deterministic() {
        let old = interface(vec![
            spec_function("b", &[], None),
            spec_function("a", &[], None),
        ]);
        let new = interface(vec![spec_function("c", &[], None)]);
        let first = assess(&old, &new, CompatibilityPolicy::default());
        let second = assess(&old, &new, CompatibilityPolicy::default());
        assert_eq!(first, second);
    }

    #[test]
    fn assessment_omits_policy_source_without_caller_provenance() {
        let old = interface(vec![spec_function("a", &[], None)]);
        let new = interface(vec![spec_function("a", &[], None)]);
        let assessment = assess(&old, &new, CompatibilityPolicy::default());
        assert_eq!(assessment.policy_source, None);
        let value = serde_json::to_value(&assessment).unwrap();
        assert!(value.get("policy_source").is_none(), "{value}");
        let decoded: CompatibilityAssessment = serde_json::from_value(value).unwrap();
        assert_eq!(decoded.policy_source, None);

        let sourced = assessment.with_policy_source("default");
        assert_eq!(sourced.policy_source.as_deref(), Some("default"));
        let value = serde_json::to_value(&sourced).unwrap();
        assert_eq!(value["policy_source"], "default");
    }

    #[test]
    fn presets_cover_every_change_kind() {
        let strict = CompatibilityPolicy::strict();
        let lenient = CompatibilityPolicy::lenient();
        assert_eq!(strict.rules().len(), ChangeKind::ALL.len());
        assert_eq!(lenient.rules().len(), ChangeKind::ALL.len());
        for kind in ChangeKind::ALL {
            assert_eq!(
                strict.rules().get(&kind).copied(),
                Some(strict.action(kind))
            );
            assert_eq!(lenient.action(kind), ChangeAction::Note);
            assert!(!lenient.is_breaking(kind), "{}", kind.as_str());
            let expected_breaking = !matches!(
                kind,
                ChangeKind::FunctionAdded | ChangeKind::TypeAdded | ChangeKind::EventAdded
            );
            assert_eq!(
                strict.is_breaking(kind),
                expected_breaking,
                "{}",
                kind.as_str()
            );
        }
    }

    #[test]
    fn every_change_kind_is_configurable() {
        for kind in ChangeKind::ALL {
            let policy = CompatibilityPolicy::lenient().with_action(kind, ChangeAction::Breaking);
            assert!(policy.is_breaking(kind), "{}", kind.as_str());
            for other in ChangeKind::ALL {
                assert_eq!(
                    policy.is_breaking(other),
                    other == kind,
                    "{} vs {}",
                    kind.as_str(),
                    other.as_str()
                );
            }
        }
    }

    #[test]
    fn configured_addition_can_be_breaking() {
        let old = interface(vec![spec_function("a", &[], None)]);
        let new = interface(vec![
            spec_function("a", &[], None),
            spec_function("b", &[], None),
        ]);
        let policy = CompatibilityPolicy::strict()
            .with_action(ChangeKind::FunctionAdded, ChangeAction::Breaking);
        let assessment = assess(&old, &new, policy);
        assert_eq!(assessment.status, CompatibilityStatus::Incompatible);
        assert!(assessment.reasons.iter().any(|reason| reason.breaking));
    }

    #[test]
    fn policy_json_uses_canonical_rules_map() {
        let policy = CompatibilityPolicy::strict();
        let value = serde_json::to_value(&policy).unwrap();
        let rules = value["rules"].as_object().unwrap();
        assert_eq!(rules.len(), ChangeKind::ALL.len());
        assert_eq!(rules["function_added"], "note");
        assert_eq!(rules["function_removed"], "breaking");
        assert_eq!(rules["event_changed"], "breaking");
        let decoded: CompatibilityPolicy = serde_json::from_value(value).unwrap();
        assert_eq!(decoded, policy);
    }

    #[test]
    fn policy_document_validation_rejects_bad_input() {
        let mut document = serde_json::to_value(CompatibilityPolicy::strict()).unwrap();
        document["rules"]["no_such_kind"] = serde_json::json!("breaking");
        let error = serde_json::from_value::<CompatibilityPolicy>(document).unwrap_err();
        assert!(error.to_string().contains("no_such_kind"), "{error}");

        let mut document = serde_json::to_value(CompatibilityPolicy::strict()).unwrap();
        document["rules"]["function_removed"] = serde_json::json!("maybe");
        let error = serde_json::from_value::<CompatibilityPolicy>(document).unwrap_err();
        assert!(error.to_string().contains("maybe"), "{error}");

        let mut document = serde_json::to_value(CompatibilityPolicy::strict()).unwrap();
        document["rules"]
            .as_object_mut()
            .unwrap()
            .remove("function_removed");
        let error = serde_json::from_value::<CompatibilityPolicy>(document).unwrap_err();
        assert!(error.to_string().contains("function_removed"), "{error}");

        let error = serde_json::from_str::<CompatibilityPolicy>(
            r#"{"rules":{"function_removed":"breaking"},"function_removal_is_breaking":true}"#,
        )
        .unwrap_err();
        assert!(error.to_string().contains("cannot combine"), "{error}");

        let error = serde_json::from_str::<CompatibilityPolicy>(r#"{"unknown":true}"#).unwrap_err();
        assert!(error.to_string().contains("unknown"), "{error}");
        assert!(error.to_string().contains("unknown"), "{error}");
    }

    #[test]
    fn legacy_boolean_documents_still_parse() {
        let strict = r#"{
            "function_removal_is_breaking": true,
            "signature_change_is_breaking": true,
            "type_removal_is_breaking": true,
            "type_change_is_breaking": true,
            "event_removal_is_breaking": true,
            "event_change_is_breaking": true
        }"#;
        assert_eq!(
            serde_json::from_str::<CompatibilityPolicy>(strict).unwrap(),
            CompatibilityPolicy::strict()
        );
        let lenient = strict.replace("true", "false");
        assert_eq!(
            serde_json::from_str::<CompatibilityPolicy>(&lenient).unwrap(),
            CompatibilityPolicy::lenient()
        );
        let missing = r#"{"function_removal_is_breaking": false}"#;
        let error = serde_json::from_str::<CompatibilityPolicy>(missing).unwrap_err();
        assert!(error.to_string().contains("missing field"), "{error}");
    }
}
