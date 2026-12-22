//! Structured audit events for privileged and security-relevant actions (#43).
//!
//! Events are machine-readable and deliberately small: actor (the public API-key
//! id, never the secret), action, resource, outcome, request id, and timestamp.
//! The default log is in-memory and bounded, so a burst of requests cannot grow
//! it without limit. An opt-in file-backed sink appends redacted events as
//! JSON lines with size- or event-count-based rotation and bounded retention
//! (#257).

use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use observatory_core::error::redact_secrets;
use observatory_core::{ObservatoryError, Result};
use serde::{Deserialize, Serialize};

use crate::config::AuditLogConfig;

/// Schema version of an audit event.
pub const AUDIT_SCHEMA_VERSION: &str = "1.0";

/// Default maximum bytes per active audit log file before rotation.
pub const DEFAULT_AUDIT_MAX_FILE_BYTES: u64 = 1_048_576;

/// Default maximum events per active audit log file before rotation.
pub const DEFAULT_AUDIT_MAX_FILE_EVENTS: usize = 10_000;

/// Default number of audit log files retained, including the active file.
pub const DEFAULT_AUDIT_RETAINED_FILES: usize = 5;

/// One structured audit event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    /// Schema version.
    pub schema_version: String,
    /// Unix timestamp in seconds.
    pub timestamp: u64,
    /// Public API-key id of the actor, when authenticated.
    pub actor: Option<String>,
    /// Stable action name (for example `analysis.run`).
    pub action: String,
    /// Resource the action targeted (path, key id, job id).
    pub resource: String,
    /// Outcome: `success`, `failure`, or `denied`.
    pub outcome: String,
    /// Correlated request id, when available.
    pub request_id: Option<String>,
}

impl AuditEvent {
    /// Build an event. Callers must not pass secrets in any field.
    #[must_use]
    pub fn new(
        timestamp: u64,
        actor: Option<String>,
        action: impl Into<String>,
        resource: impl Into<String>,
        outcome: impl Into<String>,
        request_id: Option<String>,
    ) -> Self {
        AuditEvent {
            schema_version: AUDIT_SCHEMA_VERSION.to_string(),
            timestamp,
            actor,
            action: action.into(),
            resource: resource.into(),
            outcome: outcome.into(),
            request_id,
        }
    }

    /// A copy with the standard secret-redaction pass applied to every field.
    #[must_use]
    pub fn redacted(&self) -> Self {
        AuditEvent {
            schema_version: self.schema_version.clone(),
            timestamp: self.timestamp,
            actor: self.actor.as_deref().map(redact_secrets),
            action: redact_secrets(&self.action),
            resource: redact_secrets(&self.resource),
            outcome: redact_secrets(&self.outcome),
            request_id: self.request_id.as_deref().map(redact_secrets),
        }
    }
}

/// Durable storage behind an [`AuditLog`].
pub trait AuditSink: std::fmt::Debug + Send + Sync {
    /// Load previously persisted events, oldest first.
    fn load(&mut self) -> Result<Vec<AuditEvent>> {
        Ok(Vec::new())
    }

    /// Persist one event. Implementations must apply secret redaction before
    /// writing and must not interleave partial records.
    fn append(&mut self, event: &AuditEvent) -> Result<()>;
}

/// The default in-memory sink: events are retained only by the [`AuditLog`].
#[derive(Debug, Default)]
pub struct MemoryAuditSink;

impl AuditSink for MemoryAuditSink {
    fn append(&mut self, _event: &AuditEvent) -> Result<()> {
        Ok(())
    }
}

/// An append-only, file-backed audit sink with bounded rotation.
///
/// The configured path is the newest (active) file. Rotated files are named
/// `<path>.1`, `<path>.2`, and so on, with `.1` being the newest rotated file.
/// `retained_files` counts all retained files, including the active one.
#[derive(Debug)]
pub struct FileAuditSink {
    path: PathBuf,
    max_file_bytes: u64,
    max_file_events: usize,
    retained_files: usize,
    active_bytes: u64,
    active_events: usize,
    loaded: Vec<AuditEvent>,
}

impl FileAuditSink {
    /// Open or create the audit log described by `config`.
    ///
    /// Existing events across retained files are read into memory for
    /// [`AuditSink::load`]. Invalid files, unwritable paths, and invalid limits
    /// are reported as errors rather than silently ignored.
    pub fn open(config: &AuditLogConfig) -> Result<Self> {
        config.validate()?;
        let path = config
            .path
            .clone()
            .ok_or_else(|| ObservatoryError::invalid("audit log path is not configured"))?;
        if path.as_os_str().is_empty() || path.file_name().is_none() {
            return Err(ObservatoryError::invalid("audit log path must name a file"));
        }
        if path.exists() && path.is_dir() {
            return Err(ObservatoryError::invalid(format!(
                "audit log path {} is a directory, expected a file",
                path.display()
            )));
        }
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|error| {
                    ObservatoryError::internal(format!(
                        "cannot create audit log directory {}: {error}",
                        parent.display()
                    ))
                })?;
            }
        }
        let retained_files = config.retained_files;
        cleanup_extra_rotated(&path, retained_files)?;

        let mut loaded = Vec::new();
        if retained_files > 1 {
            for index in (1..retained_files).rev() {
                let rotated = rotated_path(&path, index);
                if rotated.exists() {
                    let text = read_audit_file(&rotated)?;
                    loaded.extend(parse_events(&rotated, &text)?);
                }
            }
        }
        let active_text = if path.exists() {
            read_audit_file(&path)?
        } else {
            String::new()
        };
        let active_loaded = parse_events(&path, &active_text)?;
        let active_events = active_loaded.len();
        let active_bytes = active_text.len() as u64;
        loaded.extend(active_loaded);

        let _file = open_active(&path)?;
        Ok(FileAuditSink {
            path,
            max_file_bytes: config.max_file_bytes,
            max_file_events: config.max_file_events,
            retained_files,
            active_bytes,
            active_events,
            loaded,
        })
    }

    fn rotate(&mut self) -> Result<()> {
        if self.retained_files <= 1 {
            remove_if_exists(&self.path)?;
        } else {
            let oldest = rotated_path(&self.path, self.retained_files - 1);
            remove_if_exists(&oldest)?;
            for index in (1..self.retained_files - 1).rev() {
                let from = rotated_path(&self.path, index);
                let to = rotated_path(&self.path, index + 1);
                rename_if_exists(&from, &to)?;
            }
            rename_if_exists(&self.path, &rotated_path(&self.path, 1))?;
        }
        self.active_bytes = 0;
        self.active_events = 0;
        Ok(())
    }
}

impl AuditSink for FileAuditSink {
    fn load(&mut self) -> Result<Vec<AuditEvent>> {
        Ok(std::mem::take(&mut self.loaded))
    }

    fn append(&mut self, event: &AuditEvent) -> Result<()> {
        let mut line = serde_json::to_vec(&event.redacted()).map_err(|error| {
            ObservatoryError::internal(format!("cannot encode audit event: {error}"))
        })?;
        line.push(b'\n');
        let line_len = line.len() as u64;
        if self.active_events > 0
            && (self.active_events >= self.max_file_events
                || self.active_bytes.saturating_add(line_len) > self.max_file_bytes)
        {
            self.rotate()?;
        }
        let mut file = open_active(&self.path)?;
        file.write_all(&line).map_err(|error| {
            ObservatoryError::internal(format!(
                "cannot append to audit log {}: {error}",
                self.path.display()
            ))
        })?;
        file.flush().map_err(|error| {
            ObservatoryError::internal(format!(
                "cannot flush audit log {}: {error}",
                self.path.display()
            ))
        })?;
        self.active_bytes = self.active_bytes.saturating_add(line_len);
        self.active_events += 1;
        Ok(())
    }
}

fn open_active(path: &Path) -> Result<fs::File> {
    let mut options = OpenOptions::new();
    options.append(true).create(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path).map_err(|error| {
        ObservatoryError::internal(format!(
            "cannot open audit log file {}: {error}",
            path.display()
        ))
    })
}

fn rotated_path(path: &Path, index: usize) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(format!(".{index}"));
    PathBuf::from(name)
}

fn read_audit_file(path: &Path) -> Result<String> {
    fs::read_to_string(path).map_err(|error| {
        ObservatoryError::internal(format!(
            "cannot read audit log file {}: {error}",
            path.display()
        ))
    })
}

fn parse_events(path: &Path, text: &str) -> Result<Vec<AuditEvent>> {
    let mut events = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let event: AuditEvent = serde_json::from_str(line).map_err(|error| {
            ObservatoryError::invalid(format!(
                "invalid audit log file {} line {}: {error}",
                path.display(),
                index + 1
            ))
        })?;
        events.push(event);
    }
    Ok(events)
}

fn cleanup_extra_rotated(path: &Path, retained_files: usize) -> Result<()> {
    let Some(file_name) = path.file_name() else {
        return Ok(());
    };
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let prefix = format!("{}.", file_name.to_string_lossy());
    let entries = match fs::read_dir(parent) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(ObservatoryError::internal(format!(
                "cannot inspect audit log directory {}: {error}",
                parent.display()
            )))
        }
    };
    for entry in entries {
        let entry = entry.map_err(|error| {
            ObservatoryError::internal(format!(
                "cannot inspect audit log directory {}: {error}",
                parent.display()
            ))
        })?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let Some(suffix) = name.strip_prefix(&prefix) else {
            continue;
        };
        let Ok(index) = suffix.parse::<usize>() else {
            continue;
        };
        if index == 0 || index >= retained_files {
            remove_if_exists(&entry.path())?;
        }
    }
    Ok(())
}

fn remove_if_exists(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(ObservatoryError::internal(format!(
            "cannot remove audit log file {}: {error}",
            path.display()
        ))),
    }
}

fn rename_if_exists(from: &Path, to: &Path) -> Result<()> {
    match fs::rename(from, to) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(ObservatoryError::internal(format!(
            "cannot rotate audit log file {} to {}: {error}",
            from.display(),
            to.display()
        ))),
    }
}

/// A bounded audit log with an in-memory ring buffer and a pluggable sink.
#[derive(Debug)]
pub struct AuditLog {
    capacity: usize,
    events: VecDeque<AuditEvent>,
    sink: Box<dyn AuditSink>,
}

impl Default for AuditLog {
    fn default() -> Self {
        AuditLog::new(AuditLog::DEFAULT_CAPACITY)
    }
}

impl AuditLog {
    /// Default maximum number of retained events.
    pub const DEFAULT_CAPACITY: usize = 1024;

    /// Create an in-memory log retaining at most `capacity` events.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        AuditLog {
            capacity: capacity.max(1),
            events: VecDeque::new(),
            sink: Box::new(MemoryAuditSink),
        }
    }

    /// Open an audit log according to `config`.
    ///
    /// When no path is configured this is an in-memory log. When a path is
    /// configured, existing persisted events are loaded and new events are
    /// appended to disk.
    pub fn open(config: &AuditLogConfig) -> Result<Self> {
        Self::open_with_capacity(Self::DEFAULT_CAPACITY, config)
    }

    /// Open an audit log with an explicit in-memory capacity.
    pub fn open_with_capacity(capacity: usize, config: &AuditLogConfig) -> Result<Self> {
        if config.path.is_none() {
            config.validate()?;
            return Ok(AuditLog::new(capacity));
        }
        let sink = FileAuditSink::open(config)?;
        AuditLog::with_sink(capacity, Box::new(sink))
    }

    /// Create a log backed by a custom sink, loading any persisted events.
    pub fn with_sink(capacity: usize, mut sink: Box<dyn AuditSink>) -> Result<Self> {
        let loaded = sink.load()?;
        let mut log = AuditLog {
            capacity: capacity.max(1),
            events: VecDeque::new(),
            sink,
        };
        for event in loaded {
            log.push_memory(event);
        }
        Ok(log)
    }

    fn push_memory(&mut self, event: AuditEvent) {
        if self.events.len() >= self.capacity {
            self.events.pop_front();
        }
        self.events.push_back(event);
    }

    /// Record an event, evicting the oldest when the log is full.
    ///
    /// Sink errors are reported by [`AuditLog::try_record`]; this convenience
    /// method is intended for the infallible in-memory default.
    pub fn record(&mut self, event: AuditEvent) {
        let _ = self.try_record(event);
    }

    /// Record an event and persist it through the configured sink.
    ///
    /// The event is retained in memory even if persistence fails so the failure
    /// is never a silent drop; the sink error is returned to the caller.
    pub fn try_record(&mut self, event: AuditEvent) -> Result<()> {
        let result = self.sink.append(&event);
        self.push_memory(event);
        result
    }

    /// Retained events, oldest first.
    #[must_use]
    pub fn events(&self) -> &VecDeque<AuditEvent> {
        &self.events
    }

    /// Clone the retained events.
    #[must_use]
    pub fn snapshot(&self) -> Vec<AuditEvent> {
        self.events.iter().cloned().collect()
    }

    /// Number of retained events.
    #[must_use]
    pub fn len(&self) -> usize {
        self.events.len()
    }

    /// Whether the log is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn event(action: &str) -> AuditEvent {
        AuditEvent::new(1, Some("key-1".into()), action, "/x", "success", None)
    }

    fn temp_dir(label: &str) -> PathBuf {
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "observatory-audit-{}-{label}-{unique}",
            std::process::id()
        ))
    }

    fn file_config(path: PathBuf) -> AuditLogConfig {
        AuditLogConfig {
            path: Some(path),
            ..AuditLogConfig::default()
        }
    }

    #[test]
    fn records_and_evicts_oldest() {
        let mut log = AuditLog::new(2);
        log.record(event("a"));
        log.record(event("b"));
        log.record(event("c"));
        assert_eq!(log.len(), 2);
        let actions: Vec<_> = log.snapshot().into_iter().map(|e| e.action).collect();
        assert_eq!(actions, vec!["b", "c"]);
    }

    #[test]
    fn events_are_machine_readable_and_carry_no_secret_field() {
        let value = serde_json::to_value(event("key.create")).unwrap();
        assert_eq!(value["schema_version"], AUDIT_SCHEMA_VERSION);
        assert_eq!(value["action"], "key.create");
        assert!(value.get("secret").is_none());
        assert!(value.get("plaintext").is_none());
    }

    #[test]
    fn default_in_memory_log_is_unchanged_by_persistence_support() {
        let config = AuditLogConfig::default();
        assert!(!config.is_enabled());
        let mut log = AuditLog::open(&config).unwrap();
        log.record(event("a"));
        assert_eq!(log.len(), 1);
        assert_eq!(log.snapshot(), vec![event("a")]);
        assert!(log.try_record(event("b")).is_ok());
        assert_eq!(log.len(), 2);
    }

    #[test]
    fn file_sink_appends_and_reloads_after_reopen() {
        let dir = temp_dir("reload");
        let path = dir.join("audit.jsonl");
        let config = file_config(path.clone());

        let expected = {
            let mut log = AuditLog::open(&config).unwrap();
            let first = AuditEvent::new(
                10,
                Some("key-1".into()),
                "key.create",
                "key:1",
                "success",
                Some("req-1".into()),
            );
            let second = AuditEvent::new(
                20,
                Some("key-2".into()),
                "analysis.run",
                "/api/v1/contracts/inspect",
                "failure",
                Some("req-2".into()),
            );
            log.try_record(first.clone()).unwrap();
            log.try_record(second.clone()).unwrap();
            vec![first, second]
        };

        let text = fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 2);

        let reopened = AuditLog::open(&config).unwrap();
        assert_eq!(reopened.snapshot(), expected);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotation_by_event_count_is_bounded_and_retains_configured_files() {
        let dir = temp_dir("rotate-events");
        let path = dir.join("audit.jsonl");
        let config = AuditLogConfig {
            path: Some(path.clone()),
            max_file_bytes: DEFAULT_AUDIT_MAX_FILE_BYTES,
            max_file_events: 2,
            retained_files: 2,
        };

        let mut log = AuditLog::open(&config).unwrap();
        for index in 1..=7 {
            log.try_record(AuditEvent::new(
                index,
                Some("key-1".into()),
                format!("action-{index}"),
                "/x",
                "success",
                None,
            ))
            .unwrap();
        }

        assert!(path.exists());
        assert!(rotated_path(&path, 1).exists());
        assert!(
            !rotated_path(&path, 2).exists(),
            "files beyond the retained limit must not be kept"
        );

        let reopened = AuditLog::open(&config).unwrap();
        let timestamps: Vec<u64> = reopened
            .snapshot()
            .into_iter()
            .map(|event| event.timestamp)
            .collect();
        assert_eq!(timestamps, vec![5, 6, 7]);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotation_by_size_respects_small_configured_limits() {
        let dir = temp_dir("rotate-size");
        let path = dir.join("audit.jsonl");
        let config = AuditLogConfig {
            path: Some(path.clone()),
            max_file_bytes: 1,
            max_file_events: DEFAULT_AUDIT_MAX_FILE_EVENTS,
            retained_files: 2,
        };

        let mut log = AuditLog::open(&config).unwrap();
        for index in 1..=3 {
            log.try_record(AuditEvent::new(
                index,
                Some("key-1".into()),
                format!("action-{index}"),
                "/x",
                "success",
                None,
            ))
            .unwrap();
        }

        assert!(path.exists());
        assert!(rotated_path(&path, 1).exists());
        assert!(!rotated_path(&path, 2).exists());

        let reopened = AuditLog::open(&config).unwrap();
        let timestamps: Vec<u64> = reopened
            .snapshot()
            .into_iter()
            .map(|event| event.timestamp)
            .collect();
        assert_eq!(timestamps, vec![2, 3]);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn persisted_events_are_redacted_and_reload_redacted() {
        let dir = temp_dir("redaction");
        let path = dir.join("audit.jsonl");
        let config = file_config(path.clone());

        let mut log = AuditLog::open(&config).unwrap();
        let secret_event = AuditEvent::new(
            1,
            Some("Bearer supersecrettoken".into()),
            "key.create",
            "key:sco_secret123",
            "success",
            Some("api_key=hidden".into()),
        );
        log.try_record(secret_event).unwrap();

        let text = fs::read_to_string(&path).unwrap();
        assert!(!text.contains("supersecrettoken"), "{text}");
        assert!(!text.contains("sco_secret123"), "{text}");
        assert!(!text.contains("hidden"), "{text}");
        assert!(text.contains("***"), "{text}");

        let reopened = AuditLog::open(&config).unwrap();
        let events = reopened.snapshot();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].resource, "key:***");
        assert_eq!(events[0].actor.as_deref(), Some("Bearer ***"));
        assert_eq!(events[0].request_id.as_deref(), Some("api_key=***"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn invalid_paths_and_corrupt_files_report_clear_errors() {
        let dir = temp_dir("errors");
        fs::create_dir_all(&dir).unwrap();

        let directory_path = dir.join("as-directory");
        fs::create_dir_all(&directory_path).unwrap();
        let error = AuditLog::open(&file_config(directory_path)).unwrap_err();
        assert!(error.to_string().contains("audit log path"), "{error}");

        let blocking_file = dir.join("not-a-directory");
        fs::write(&blocking_file, "x").unwrap();
        let nested = blocking_file.join("audit.jsonl");
        let error = AuditLog::open(&file_config(nested)).unwrap_err();
        assert!(error.to_string().contains("audit log"), "{error}");

        let corrupt = dir.join("corrupt.jsonl");
        fs::write(&corrupt, "{not json}\n").unwrap();
        let error = AuditLog::open(&file_config(corrupt)).unwrap_err();
        assert!(
            error.to_string().contains("invalid audit log file"),
            "{error}"
        );

        let invalid_limits = AuditLogConfig {
            path: Some(dir.join("limits.jsonl")),
            max_file_bytes: 0,
            max_file_events: 0,
            retained_files: 0,
        };
        assert!(AuditLog::open(&invalid_limits).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
