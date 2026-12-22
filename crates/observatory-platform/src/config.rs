//! Platform configuration with strict validation.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::PathBuf;

use observatory_core::{Network, ObservatoryError, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::ratelimit::RateLimitConfig;

pub use observatory_audit::AuditConfig;

/// The API version prefix.
pub const API_PREFIX: &str = "/api/v1";

/// The Prometheus metrics endpoint path.
pub const METRICS_PATH: &str = "/api/v1/metrics";

/// The machine-readable error catalog endpoint path.
pub const ERRORS_PATH: &str = "/api/v1/errors";

/// The declared API routes: `(method, path)`.
///
/// This is the single route table shared by the API router and configuration
/// validation; the API crate re-exports it as `ROUTES`.
pub const API_ROUTES: &[(&str, &str)] = &[
    ("GET", "/api/v1/health"),
    ("GET", "/api/v1/readiness"),
    ("GET", "/api/v1/version"),
    ("GET", "/api/v1/me"),
    ("GET", METRICS_PATH),
    ("GET", ERRORS_PATH),
    ("POST", "/api/v1/contracts/inspect"),
    ("POST", "/api/v1/contracts/spec"),
    ("POST", "/api/v1/contracts/diff"),
    ("POST", "/api/v1/contracts/compatibility"),
    ("POST", "/api/v1/contracts/fingerprint"),
    ("POST", "/api/v1/contracts/security"),
    ("POST", "/api/v1/contracts/events"),
    ("POST", "/api/v1/contracts/verify"),
    ("POST", "/api/v1/jobs"),
    ("GET", "/api/v1/jobs"),
    ("POST", "/api/v1/jobs/cancel"),
    ("GET", "/api/v1/audit/events"),
    ("POST", "/api/v1/keys"),
    ("GET", "/api/v1/keys"),
    ("POST", "/api/v1/keys/{id}/rotate"),
    ("DELETE", "/api/v1/keys/{id}"),
    ("POST", "/api/v1/webhooks"),
    ("GET", "/api/v1/webhooks"),
    ("GET", "/api/v1/webhooks/{id}"),
    ("PATCH", "/api/v1/webhooks/{id}"),
    ("DELETE", "/api/v1/webhooks/{id}"),
];

/// Normalize a configured route-limit key to its canonical `/api/v1/...` form.
///
/// Leading and trailing slashes are optional, and the `/api/v1` prefix may be
/// omitted: `contracts/inspect`, `/contracts/inspect/`, and
/// `/api/v1/contracts/inspect/` all normalize to `/api/v1/contracts/inspect`.
#[must_use]
pub fn normalize_api_route_key(key: &str) -> String {
    let trimmed = key.trim().trim_end_matches('/');
    let with_leading = if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    };
    if with_leading == API_PREFIX || with_leading.starts_with(&format!("{API_PREFIX}/")) {
        with_leading
    } else {
        format!("{API_PREFIX}{with_leading}")
    }
}

/// Whether a configured route-limit key names a declared API route.
#[must_use]
pub fn is_known_api_route_key(key: &str) -> bool {
    let normalized = normalize_api_route_key(key);
    API_ROUTES.iter().any(|(_, path)| *path == normalized)
}

/// Reject configured route-limit keys that do not match any declared API route.
pub fn validate_api_route_keys<'a>(keys: impl IntoIterator<Item = &'a str>) -> Result<()> {
    let invalid: Vec<&str> = keys
        .into_iter()
        .filter(|key| !is_known_api_route_key(key))
        .collect();
    if invalid.is_empty() {
        return Ok(());
    }
    let mut valid: Vec<&str> = Vec::new();
    for (_, path) in API_ROUTES {
        if !valid.contains(path) {
            valid.push(path);
        }
    }
    let invalid = invalid
        .iter()
        .map(|key| format!("`{key}`"))
        .collect::<Vec<_>>()
        .join(", ");
    Err(ObservatoryError::invalid(format!(
        "unknown api.route_limits key(s): {invalid}; accepted forms are `/api/v1/<route>`, `/<route>`, or `<route>` (leading/trailing slashes optional); valid routes: {}",
        valid.join(", ")
    )))
}

/// Whether a configured route key (possibly a `{param}` pattern) matches a path.
fn api_route_matches(pattern: &str, path: &str) -> bool {
    let pattern = normalize_api_route_key(pattern);
    let path = normalize_api_route_key(path);
    if pattern == path {
        return true;
    }
    let pattern_segments: Vec<&str> = pattern.split('/').collect();
    let path_segments: Vec<&str> = path.split('/').collect();
    pattern_segments.len() == path_segments.len()
        && pattern_segments
            .iter()
            .zip(&path_segments)
            .all(|(expected, actual)| {
                (expected.starts_with('{') && expected.ends_with('}') && !actual.is_empty())
                    || expected == actual
            })
}

fn default_audit_max_file_bytes() -> u64 {
    crate::audit::DEFAULT_AUDIT_MAX_FILE_BYTES
}

fn default_audit_max_file_events() -> usize {
    crate::audit::DEFAULT_AUDIT_MAX_FILE_EVENTS
}

fn default_audit_retained_files() -> usize {
    crate::audit::DEFAULT_AUDIT_RETAINED_FILES
}

/// Configuration for durable audit-event persistence.
///
/// Persistence is opt-in: when `path` is absent the audit log stays in memory.
/// When set, events are appended as JSON lines to `path`, with rotation by
/// size or event count and at most `retained_files` files kept in total
/// (including the active file).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditLogConfig {
    /// File path for persisted audit events. Absent keeps the in-memory log.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<PathBuf>,
    /// Maximum bytes per active file before rotation.
    #[serde(default = "default_audit_max_file_bytes")]
    pub max_file_bytes: u64,
    /// Maximum events per active file before rotation.
    #[serde(default = "default_audit_max_file_events")]
    pub max_file_events: usize,
    /// Number of audit log files retained, including the active file.
    #[serde(default = "default_audit_retained_files")]
    pub retained_files: usize,
}

impl Default for AuditLogConfig {
    fn default() -> Self {
        AuditLogConfig {
            path: None,
            max_file_bytes: default_audit_max_file_bytes(),
            max_file_events: default_audit_max_file_events(),
            retained_files: default_audit_retained_files(),
        }
    }
}

impl AuditLogConfig {
    /// Whether file-backed persistence is enabled.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.path.is_some()
    }

    /// Reject zero rotation limits and paths that do not name a file.
    pub fn validate(&self) -> Result<()> {
        if self.max_file_bytes == 0 {
            return Err(ObservatoryError::invalid(
                "audit_log.max_file_bytes must be greater than 0",
            ));
        }
        if self.max_file_events == 0 {
            return Err(ObservatoryError::invalid(
                "audit_log.max_file_events must be greater than 0",
            ));
        }
        if self.retained_files == 0 {
            return Err(ObservatoryError::invalid(
                "audit_log.retained_files must be greater than 0",
            ));
        }
        if let Some(path) = &self.path {
            if path.as_os_str().is_empty() || path.file_name().is_none() {
                return Err(ObservatoryError::invalid("audit_log.path must name a file"));
            }
        }
        Ok(())
    }
}

/// Configuration for the platform/API layer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlatformConfig {
    /// Whether analysis endpoints require authentication.
    #[serde(default = "default_true")]
    pub require_auth: bool,
    /// Default rate limit applied to any route without an override.
    #[serde(default)]
    pub rate_limit: RateLimitConfig,
    /// Optional per-route limits, keyed by API route pattern.
    ///
    /// Keys may omit the `/api/v1` prefix and optional leading/trailing
    /// slashes. A route not listed here falls back to [PlatformConfig::rate_limit].
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub route_limits: BTreeMap<String, RateLimitConfig>,
    /// Optional per-API-key limits, keyed by principal key id.
    ///
    /// Route/global limits are checked first; when a request is allowed by the
    /// route limit, its key limit is checked in a separate per-key window.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub key_limits: BTreeMap<String, RateLimitConfig>,
    /// Cross-origin resource sharing policy. Denies all origins by default.
    #[serde(default)]
    pub cors: CorsConfig,
    /// Optional file path for persistent webhook subscriptions. Absent keeps
    /// the in-memory store.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webhook_store_path: Option<PathBuf>,
    /// Optional file path for persistent API keys. Absent keeps the in-memory
    /// store.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_store_path: Option<PathBuf>,
    /// Optional file path for persistent background job state. Absent keeps
    /// the in-memory queue.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_store_path: Option<PathBuf>,
    /// Reverse proxies whose forwarding headers are trusted. Empty disables
    /// forwarded-header handling.
    #[serde(default)]
    pub trusted_proxies: TrustedProxyConfig,
    /// Response security headers sent on every API response.
    #[serde(default)]
    pub security_headers: SecurityHeadersConfig,
    /// Optional durable audit log configuration. Absent keeps the in-memory log.
    #[serde(default)]
    pub audit_log: AuditLogConfig,
}

fn default_true() -> bool {
    true
}

impl Default for PlatformConfig {
    fn default() -> Self {
        PlatformConfig {
            require_auth: true,
            rate_limit: RateLimitConfig::default(),
            route_limits: BTreeMap::new(),
            key_limits: BTreeMap::new(),
            cors: CorsConfig::default(),
            webhook_store_path: None,
            key_store_path: None,
            job_store_path: None,
            trusted_proxies: TrustedProxyConfig::default(),
            security_headers: SecurityHeadersConfig::default(),
            audit_log: AuditLogConfig::default(),
        }
    }
}

/// Default defensive response headers sent on every API response.
pub const DEFAULT_SECURITY_HEADERS: &[(&str, &str)] = &[
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("Cache-Control", "no-store"),
];

/// Header names accepted in [`SecurityHeadersConfig::headers`] and
/// [`SecurityHeadersConfig::disabled`].
pub const ALLOWED_SECURITY_HEADER_NAMES: &[&str] = &[
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Cache-Control",
    "X-Frame-Options",
    "Content-Security-Policy",
    "Permissions-Policy",
    "Strict-Transport-Security",
    "Cross-Origin-Opener-Policy",
    "Cross-Origin-Resource-Policy",
];

/// Configuration for defensive API response headers.
///
/// Defaults are enabled. `disabled` omits named default headers, and `headers`
/// adds or overrides headers from the small set of allowed defensive names.
/// Configured values must not contain control characters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityHeadersConfig {
    /// Send the default security headers. Defaults to true.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Additional or overriding headers, keyed by header name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    /// Default header names to omit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disabled: Vec<String>,
}

impl Default for SecurityHeadersConfig {
    fn default() -> Self {
        SecurityHeadersConfig {
            enabled: true,
            headers: BTreeMap::new(),
            disabled: Vec::new(),
        }
    }
}

/// Return the canonical allowed spelling of a configured header name.
#[must_use]
pub fn canonical_security_header_name(name: &str) -> Option<&'static str> {
    ALLOWED_SECURITY_HEADER_NAMES
        .iter()
        .copied()
        .find(|allowed| allowed.eq_ignore_ascii_case(name.trim()))
}

/// Whether a configured header value contains no control characters.
#[must_use]
pub fn is_valid_security_header_value(value: &str) -> bool {
    !value.bytes().any(|byte| byte < 0x20 || byte == 0x7f)
}

impl SecurityHeadersConfig {
    /// Reject unknown header names and values containing control characters.
    pub fn validate(&self) -> Result<()> {
        for name in &self.disabled {
            if canonical_security_header_name(name).is_none() {
                return Err(ObservatoryError::invalid(format!(
                    "security header `{name}` is not in the allowed header set"
                )));
            }
        }
        for (name, value) in &self.headers {
            if canonical_security_header_name(name).is_none() {
                return Err(ObservatoryError::invalid(format!(
                    "security header `{name}` is not in the allowed header set"
                )));
            }
            if !is_valid_security_header_value(value) {
                return Err(ObservatoryError::invalid(format!(
                    "security header `{name}` value must not contain control characters"
                )));
            }
        }
        Ok(())
    }

    /// The effective headers in emission order, with no duplicate names.
    ///
    /// Returns nothing when disabled. Defaults are applied first, disabled
    /// defaults are skipped, and explicit `headers` override values or add
    /// headers before any duplicates are collapsed.
    #[must_use]
    pub fn effective_headers(&self) -> Vec<(String, String)> {
        if !self.enabled {
            return Vec::new();
        }
        let disabled: Vec<&str> = self
            .disabled
            .iter()
            .filter_map(|name| canonical_security_header_name(name))
            .collect();
        let mut out: Vec<(String, String)> = Vec::new();
        let mut set = |name: &str, value: &str| {
            if let Some(existing) = out
                .iter_mut()
                .find(|(existing, _)| existing.eq_ignore_ascii_case(name))
            {
                existing.1 = value.to_string();
            } else {
                out.push((name.to_string(), value.to_string()));
            }
        };
        for (name, value) in DEFAULT_SECURITY_HEADERS {
            if !disabled.contains(name) {
                set(name, value);
            }
        }
        for (name, value) in &self.headers {
            if let Some(canonical) = canonical_security_header_name(name) {
                if is_valid_security_header_value(value) {
                    set(canonical, value);
                }
            }
        }
        out
    }
}

/// Trusted reverse-proxy addresses for `X-Forwarded-For` handling.
///
/// Empty by default, which makes the API ignore forwarding headers and use the
/// socket peer address. Entries are IP addresses or CIDR ranges; invalid
/// entries are rejected when configuration is loaded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct TrustedProxyConfig {
    /// Trusted proxy IP addresses or CIDR ranges (IPv4 or IPv6).
    #[serde(default)]
    pub cidrs: Vec<String>,
}

impl TrustedProxyConfig {
    /// Reject any entry that is not a valid IP address or CIDR range.
    pub fn validate(&self) -> Result<()> {
        for cidr in &self.cidrs {
            if IpCidr::parse(cidr).is_none() {
                return Err(ObservatoryError::invalid(format!(
                    "invalid trusted proxy CIDR `{cidr}`; expected an IP address or CIDR range"
                )));
            }
        }
        Ok(())
    }

    /// Parse every configured range. Returns `None` if any entry is invalid,
    /// so callers can fail closed instead of partially trusting the list.
    #[must_use]
    pub fn prefixes(&self) -> Option<Vec<IpCidr>> {
        self.cidrs.iter().map(|cidr| IpCidr::parse(cidr)).collect()
    }

    /// Whether no trusted proxies are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.cidrs.is_empty()
    }
}

/// A parsed IPv4 or IPv6 address with a prefix length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpCidr {
    addr: IpAddr,
    prefix: u8,
}

impl IpCidr {
    /// Parse a bare IP address (treated as a single-host range) or CIDR range.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        let value = value.trim();
        if value.is_empty() {
            return None;
        }
        let (address, prefix) = match value.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix)),
            None => (value, None),
        };
        let addr: IpAddr = address.parse().ok()?;
        let max_prefix = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            Some(prefix) => prefix.parse::<u8>().ok()?,
            None => max_prefix,
        };
        if prefix > max_prefix {
            return None;
        }
        Some(IpCidr { addr, prefix })
    }

    /// Whether `ip` falls in this range.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(network), IpAddr::V4(candidate)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - u32::from(self.prefix))
                };
                (u32::from(network) & mask) == (u32::from(candidate) & mask)
            }
            (IpAddr::V6(network), IpAddr::V6(candidate)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - u32::from(self.prefix))
                };
                (u128::from(network) & mask) == (u128::from(candidate) & mask)
            }
            _ => false,
        }
    }
}

/// A named configuration profile with per-network overrides.
///
/// Profiles are keyed by a network name (`public`, `testnet`, or `futurenet`)
/// and selected explicitly through `--profile` or the `profile` field. Every
/// override is optional; an omitted field keeps the base configuration value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct NetworkProfile {
    /// Overrides `rpc.endpoint` when the profile is selected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    /// Overrides `analysis.compatibility.policy` when the profile is selected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
}

impl NetworkProfile {
    /// Validate the profile's overrides without applying them.
    pub fn validate(&self) -> Result<()> {
        if let Some(endpoint) = &self.endpoint {
            let _ = observatory_rpc::Endpoint::parse(endpoint)?;
        }
        if let Some(policy) = &self.policy {
            match policy.as_str() {
                "strict" | "lenient" | "additive" => {}
                other => {
                    return Err(ObservatoryError::invalid(format!(
                        "unknown compatibility policy `{other}` in profile; \
                         expected strict, lenient, or additive"
                    )))
                }
            }
        }
        Ok(())
    }
}

/// Validate that `name` can be used as a profile key.
///
/// Profile keys are network labels, so a typo is rejected instead of silently
/// creating a profile that never matches a network.
pub fn validate_profile_name(name: &str) -> Result<()> {
    name.parse::<Network>().map(|_| ())
}

/// A secure-by-default CORS policy.
///
/// An empty `allowed_origins` list denies every cross-origin request. Credentials
/// are never enabled, so a wildcard origin can never be combined with cookies or
/// authorization state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct CorsConfig {
    /// Exact origins that may make cross-origin requests.
    #[serde(default)]
    pub allowed_origins: Vec<String>,
    /// Methods advertised to allowed origins during preflight.
    #[serde(default)]
    pub allowed_methods: Vec<String>,
    /// Request headers advertised to allowed origins during preflight.
    #[serde(default)]
    pub allowed_headers: Vec<String>,
}

impl CorsConfig {
    /// Whether `origin` may make cross-origin requests.
    #[must_use]
    pub fn is_allowed_origin(&self, origin: &str) -> bool {
        self.allowed_origins
            .iter()
            .any(|allowed| allowed == "*" || allowed.eq_ignore_ascii_case(origin))
    }

    /// Whether a wildcard origin is configured.
    #[must_use]
    pub fn allows_any_origin(&self) -> bool {
        self.allowed_origins.iter().any(|origin| origin == "*")
    }

    /// Whether credentialed requests are enabled.
    ///
    /// This implementation never advertises `Access-Control-Allow-Credentials`,
    /// which keeps wildcard origins safe.
    #[must_use]
    pub fn credentials_allowed(&self) -> bool {
        false
    }

    /// The methods advertised during preflight.
    #[must_use]
    pub fn methods(&self) -> Vec<String> {
        if self.allowed_methods.is_empty() {
            ["GET", "POST", "PATCH", "DELETE", "OPTIONS"]
                .iter()
                .map(|method| (*method).to_string())
                .collect()
        } else {
            self.allowed_methods.clone()
        }
    }

    /// The headers advertised during preflight.
    #[must_use]
    pub fn headers(&self) -> Vec<String> {
        if self.allowed_headers.is_empty() {
            ["content-type", "authorization", "x-api-key"]
                .iter()
                .map(|header| (*header).to_string())
                .collect()
        } else {
            self.allowed_headers.clone()
        }
    }
}

impl PlatformConfig {
    /// Parse configuration from a JSON value, rejecting unknown fields.
    pub fn from_json(value: &Value) -> Result<Self> {
        let config: Self = serde_json::from_value(value.clone()).map_err(|error| {
            ObservatoryError::invalid(format!("invalid platform configuration: {error}"))
        })?;
        config.trusted_proxies.validate()?;
        config.security_headers.validate()?;
        config.audit_log.validate()?;
        validate_api_route_keys(config.route_limits.keys().map(String::as_str))?;
        validate_rate_limit_config("rate_limit", &config.rate_limit)?;
        for (route, limit) in &config.route_limits {
            validate_rate_limit_config(&format!("route_limits.{route}"), limit)?;
        }
        validate_key_limits(&config.key_limits)?;
        Ok(config)
    }

    /// The per-route limit override for `path`, if one is configured.
    #[must_use]
    pub fn route_limit_for(&self, path: &str) -> Option<RateLimitConfig> {
        let path = normalize_api_route_key(path);
        if let Some(limit) = self.route_limits.get(&path) {
            return Some(*limit);
        }
        self.route_limits
            .iter()
            .find(|(pattern, _)| api_route_matches(pattern, &path))
            .map(|(_, limit)| *limit)
    }

    /// The effective limit for path.
    ///
    /// Exact-path overrides win, then matching `{param}` route patterns;
    /// otherwise the global default applies. Keys and paths are normalized to
    /// `/api/v1/...` form so documented key forms enforce the same limit.
    #[must_use]
    pub fn rate_limit_for(&self, path: &str) -> RateLimitConfig {
        self.route_limit_for(path).unwrap_or(self.rate_limit)
    }

    /// The optional per-API-key limit for `key_id`.
    #[must_use]
    pub fn key_limit_for(&self, key_id: &str) -> Option<RateLimitConfig> {
        self.key_limits.get(key_id).copied()
    }
}

/// Validate configured per-key rate limits with the documented error wording.
pub(crate) fn validate_key_limits(limits: &BTreeMap<String, RateLimitConfig>) -> Result<()> {
    for (key, limit) in limits {
        if key.trim().is_empty() {
            return Err(ObservatoryError::invalid(
                "key_limits entries must have a non-empty API key id",
            ));
        }
        validate_rate_limit_config(&format!("key_limits.{key}"), limit)?;
    }
    Ok(())
}

fn validate_rate_limit_config(name: &str, limit: &RateLimitConfig) -> Result<()> {
    if limit.limit == 0 {
        return Err(ObservatoryError::invalid(format!(
            "{name}.limit must be at least 1"
        )));
    }
    if limit.window_secs == 0 {
        return Err(ObservatoryError::invalid(format!(
            "{name}.window_secs must be at least 1"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn defaults_are_sane() {
        let config = PlatformConfig::default();
        assert!(config.require_auth);
        assert_eq!(config.rate_limit.limit, 120);
    }

    #[test]
    fn parses_valid_configuration() {
        let config = PlatformConfig::from_json(&json!({
            "require_auth": false,
            "rate_limit": { "limit": 10, "window_secs": 30 }
        }))
        .unwrap();
        assert!(!config.require_auth);
        assert_eq!(config.rate_limit.limit, 10);
    }

    #[test]
    fn rejects_unknown_fields() {
        let error = PlatformConfig::from_json(&json!({ "unknown": true })).unwrap_err();
        assert!(matches!(error, ObservatoryError::InvalidInput(_)));
    }

    #[test]
    fn cors_denies_by_default() {
        let config = PlatformConfig::default();
        assert!(!config.cors.is_allowed_origin("https://app.example.com"));
        assert!(!config.cors.allows_any_origin());
        assert!(!config.cors.credentials_allowed());
    }

    #[test]
    fn parses_cors_allow_list() {
        let config = PlatformConfig::from_json(&json!({
            "cors": {
                "allowed_origins": ["https://app.example.com"],
                "allowed_methods": ["GET", "POST"],
                "allowed_headers": ["content-type"]
            }
        }))
        .unwrap();
        assert!(config.cors.is_allowed_origin("https://app.example.com"));
        assert!(!config.cors.is_allowed_origin("https://evil.example.com"));
        assert_eq!(config.cors.methods(), vec!["GET", "POST"]);
        assert_eq!(config.cors.headers(), vec!["content-type"]);
    }

    #[test]
    fn selecting_a_profile_applies_its_overrides() {
        let config = crate::ProjectConfig::parse(
            "analysis:\n  compatibility:\n    policy: strict\n\
             rpc:\n  endpoint: https://base.example.org\n\
             profiles:\n  testnet:\n    endpoint: https://testnet.example.org\n    policy: lenient\n",
            crate::ConfigFormat::Yaml,
        )
        .unwrap();

        assert!(!config
            .compatibility_policy_for(Some("testnet"))
            .unwrap()
            .is_breaking(observatory_compat::ChangeKind::FunctionRemoved));
        assert_eq!(
            config.rpc_endpoint_for(Some("testnet")).unwrap(),
            Some("https://testnet.example.org")
        );

        // Without a selection the base configuration still applies.
        assert!(config
            .compatibility_policy_for(None)
            .unwrap()
            .is_breaking(observatory_compat::ChangeKind::FunctionRemoved));
        assert_eq!(
            config.rpc_endpoint_for(None).unwrap(),
            Some("https://base.example.org")
        );
    }

    #[test]
    fn configured_default_profile_is_selected() {
        let config = crate::ProjectConfig::parse(
            "profile: public\nprofiles:\n  public:\n    policy: lenient\n",
            crate::ConfigFormat::Yaml,
        )
        .unwrap();
        assert!(!config
            .compatibility_policy_for(None)
            .unwrap()
            .is_breaking(observatory_compat::ChangeKind::FunctionRemoved));
    }

    #[test]
    fn rejects_malformed_profile_names() {
        let error = crate::ProjectConfig::parse(
            "profiles:\n  devnet:\n    policy: lenient\n",
            crate::ConfigFormat::Yaml,
        )
        .unwrap_err();
        assert!(matches!(error, ObservatoryError::InvalidInput(_)));
        assert!(error.to_string().contains("unknown network `devnet`"));
    }

    #[test]
    fn rejects_unknown_selected_profile() {
        let error = crate::ProjectConfig::parse(
            "profile: mainnet\nprofiles:\n  testnet:\n    policy: lenient\n",
            crate::ConfigFormat::Yaml,
        )
        .unwrap_err();
        assert!(error.to_string().contains("unknown profile `mainnet`"));

        let config = crate::ProjectConfig::parse("{}", crate::ConfigFormat::Yaml).unwrap();
        let error = config.selected_profile(Some("testnet")).unwrap_err();
        assert!(error.to_string().contains("unknown profile `testnet`"));
    }

    #[test]
    fn rejects_invalid_profile_overrides() {
        for yaml in [
            "profiles:\n  testnet:\n    policy: wild\n",
            "profiles:\n  testnet:\n    endpoint: not-a-url\n",
        ] {
            let error = crate::ProjectConfig::parse(yaml, crate::ConfigFormat::Yaml).unwrap_err();
            assert!(matches!(error, ObservatoryError::InvalidInput(_)), "{yaml}");
        }
    }

    #[test]
    fn parses_and_validates_trusted_proxies() {
        let config = PlatformConfig::from_json(&json!({
            "trusted_proxies": { "cidrs": ["127.0.0.1/32", "10.0.0.0/8", "::1/128"] }
        }))
        .unwrap();
        assert!(!config.trusted_proxies.is_empty());
        let prefixes = config.trusted_proxies.prefixes().unwrap();
        assert!(prefixes
            .iter()
            .any(|cidr| cidr.contains("10.1.2.3".parse().unwrap())));
        assert!(!prefixes
            .iter()
            .any(|cidr| cidr.contains("192.168.1.1".parse().unwrap())));
        assert!(prefixes
            .iter()
            .any(|cidr| cidr.contains("::1".parse().unwrap())));
        assert!(!prefixes
            .iter()
            .any(|cidr| cidr.contains("2001:db8::1".parse().unwrap())));

        for invalid in ["not-an-ip", "10.0.0.0/33", "::1/129", "10.0.0.0/-1"] {
            let error = PlatformConfig::from_json(&json!({
                "trusted_proxies": { "cidrs": [invalid] }
            }))
            .unwrap_err();
            assert!(
                matches!(error, ObservatoryError::InvalidInput(_)),
                "{invalid}"
            );
        }
        assert!(PlatformConfig::default().trusted_proxies.is_empty());
    }

    #[test]
    fn security_headers_default_enable_and_validate() {
        let config = PlatformConfig::default();
        let headers = config.security_headers.effective_headers();
        assert_eq!(
            headers,
            vec![
                ("X-Content-Type-Options".to_string(), "nosniff".to_string()),
                ("Referrer-Policy".to_string(), "no-referrer".to_string()),
                ("Cache-Control".to_string(), "no-store".to_string()),
            ]
        );

        let config = PlatformConfig::from_json(&json!({
            "security_headers": {
                "disabled": ["Referrer-Policy"],
                "headers": {
                    "cache-control": "private, max-age=60",
                    "X-Frame-Options": "DENY"
                }
            }
        }))
        .unwrap();
        let headers = config.security_headers.effective_headers();
        assert!(headers
            .iter()
            .any(|(name, value)| name == "Cache-Control" && value == "private, max-age=60"));
        assert!(headers
            .iter()
            .any(|(name, value)| name == "X-Frame-Options" && value == "DENY"));
        assert!(!headers.iter().any(|(name, _)| name == "Referrer-Policy"));
        assert_eq!(
            headers
                .iter()
                .filter(|(name, _)| name.eq_ignore_ascii_case("Cache-Control"))
                .count(),
            1
        );

        for value in ["bad\r\nInjected: yes", "bad\nvalue", "bad\u{7f}"] {
            let error = PlatformConfig::from_json(&json!({
                "security_headers": { "headers": { "X-Frame-Options": value } }
            }))
            .unwrap_err();
            assert!(
                matches!(error, ObservatoryError::InvalidInput(_)),
                "{value:?}"
            );
        }
        for name in ["Set-Cookie", "X-Custom", "Transfer-Encoding"] {
            let error = PlatformConfig::from_json(&json!({
                "security_headers": { "headers": { name: "value" } }
            }))
            .unwrap_err();
            assert!(matches!(error, ObservatoryError::InvalidInput(_)), "{name}");
        }

        let config = PlatformConfig::from_json(&json!({
            "security_headers": { "enabled": false }
        }))
        .unwrap();
        assert!(config.security_headers.effective_headers().is_empty());
    }

    #[test]
    fn validates_route_limit_keys_with_documented_forms() {
        for key in [
            "/api/v1/contracts/inspect",
            "contracts/inspect",
            "/contracts/inspect",
            "/api/v1/contracts/inspect/",
            "contracts/inspect/",
            "/api/v1/webhooks/{id}",
        ] {
            validate_api_route_keys([key]).unwrap_or_else(|error| panic!("{key}: {error}"));
        }
        assert_eq!(
            normalize_api_route_key("contracts/inspect/"),
            "/api/v1/contracts/inspect"
        );
        assert_eq!(
            normalize_api_route_key("/api/v1/webhooks/{id}"),
            "/api/v1/webhooks/{id}"
        );
    }

    #[test]
    fn rejects_unknown_route_limit_keys_naming_all_of_them() {
        let error = validate_api_route_keys([
            "/api/v1/contracts/inspct",
            "contracts/inspect/extra",
            "/api/v1/contracts/inspect",
        ])
        .unwrap_err();
        assert!(matches!(error, ObservatoryError::InvalidInput(_)));
        let message = error.to_string();
        assert!(message.contains("/api/v1/contracts/inspct"), "{message}");
        assert!(message.contains("contracts/inspect/extra"), "{message}");
        assert!(message.contains("valid routes:"), "{message}");
        assert!(message.contains("/api/v1/contracts/inspect"), "{message}");
    }

    #[test]
    fn platform_config_rejects_unknown_route_limits_and_enforces_forms() {
        let error = PlatformConfig::from_json(&json!({
            "route_limits": { "/api/v1/contracts/inspct": { "limit": 1, "window_secs": 60 } }
        }))
        .unwrap_err();
        assert!(error.to_string().contains("/api/v1/contracts/inspct"));

        let config = PlatformConfig::from_json(&json!({
            "rate_limit": { "limit": 100, "window_secs": 60 },
            "route_limits": {
                "contracts/inspect/": { "limit": 1, "window_secs": 60 },
                "/webhooks/{id}/": { "limit": 2, "window_secs": 60 }
            }
        }))
        .unwrap();
        assert_eq!(config.rate_limit_for("/api/v1/contracts/inspect").limit, 1);
        assert_eq!(config.rate_limit_for("/api/v1/webhooks/abc").limit, 2);
        assert_eq!(config.rate_limit_for("/api/v1/health").limit, 100);
    }

    #[test]
    fn wildcard_origin_never_enables_credentials() {
        let config = PlatformConfig::from_json(&json!({
            "cors": { "allowed_origins": ["*"] }
        }))
        .unwrap();
        assert!(config.cors.allows_any_origin());
        assert!(!config.cors.credentials_allowed());
    }

    #[test]
    fn audit_log_defaults_to_memory_and_parses_limits() {
        let config = PlatformConfig::default();
        assert!(!config.audit_log.is_enabled());
        assert_eq!(
            config.audit_log.max_file_bytes,
            crate::audit::DEFAULT_AUDIT_MAX_FILE_BYTES
        );
        assert_eq!(
            config.audit_log.max_file_events,
            crate::audit::DEFAULT_AUDIT_MAX_FILE_EVENTS
        );
        assert_eq!(
            config.audit_log.retained_files,
            crate::audit::DEFAULT_AUDIT_RETAINED_FILES
        );

        let config = PlatformConfig::from_json(&json!({
            "audit_log": {
                "path": "var/audit.jsonl",
                "max_file_bytes": 1024,
                "max_file_events": 50,
                "retained_files": 3
            }
        }))
        .unwrap();
        assert!(config.audit_log.is_enabled());
        assert_eq!(config.audit_log.max_file_bytes, 1024);
        assert_eq!(config.audit_log.max_file_events, 50);
        assert_eq!(config.audit_log.retained_files, 3);
    }

    #[test]
    fn audit_log_rejects_invalid_limits_and_paths() {
        for field in ["max_file_bytes", "max_file_events", "retained_files"] {
            let mut value = json!({ "audit_log": { "path": "audit.jsonl" } });
            value["audit_log"][field] = json!(0);
            let error = PlatformConfig::from_json(&value).unwrap_err();
            assert!(
                matches!(error, ObservatoryError::InvalidInput(_)),
                "{field}: {error}"
            );
        }
        let error = PlatformConfig::from_json(&json!({
            "audit_log": { "path": "" }
        }))
        .unwrap_err();
        assert!(error.to_string().contains("audit_log.path"), "{error}");

        let error = PlatformConfig::from_json(&json!({
            "audit_log": { "unknown": true }
        }))
        .unwrap_err();
        assert!(matches!(error, ObservatoryError::InvalidInput(_)));
    }
}
