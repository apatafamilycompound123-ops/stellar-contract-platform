//! In-process background jobs for long-running analysis (#48).
//!
//! The queue is deterministic and clock-injected: every state transition takes
//! a `now` timestamp, so tests do not depend on the wall clock. Enqueue is
//! idempotent when an idempotency key is supplied, concurrency is bounded, and
//! failures are recorded and retried up to `max_attempts` before becoming final.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use observatory_core::{ObservatoryError, Result};
use serde::{Deserialize, Serialize};

use crate::store::persist_private_file;

/// Maximum retained jobs.
pub const MAX_JOBS: usize = 10_000;
/// Maximum attempts accepted for one job.
pub const MAX_ATTEMPTS: u32 = 10;
/// Terminal jobs older than this are pruned on enqueue.
pub const TERMINAL_RETENTION_SECS: u64 = 3_600;
/// On-disk job store format version.
pub const JOB_STORE_VERSION: u32 = 1;
/// Error recorded when a running job is interrupted by a restart.
pub const INTERRUPTED_ERROR: &str = "interrupted by restart";

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedJobStore {
    version: u32,
    #[serde(default)]
    next_id: u64,
    jobs: Vec<Job>,
}

/// Lifecycle state of a job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    /// Waiting to run.
    Queued,
    /// Currently running.
    Running,
    /// Finished successfully.
    Succeeded,
    /// Failed permanently after the attempt budget.
    Failed,
    /// Cancelled before it started.
    Cancelled,
}

/// A background job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Job {
    /// Stable job id.
    pub id: String,
    /// Caller-defined kind (for example `analysis.inspect`).
    pub kind: String,
    /// Current state.
    pub state: JobState,
    /// Attempts started so far.
    pub attempts: u32,
    /// Attempt budget.
    pub max_attempts: u32,
    /// Idempotency key, when supplied.
    pub idempotency_key: Option<String>,
    /// Creation timestamp.
    pub created_at: u64,
    /// Start of the current/last attempt.
    pub started_at: Option<u64>,
    /// Completion timestamp.
    pub finished_at: Option<u64>,
    /// Last recorded error.
    pub error: Option<String>,
    /// Result payload for a successful job.
    pub result: Option<String>,
}

/// A bounded job queue, in memory or optionally file-backed.
///
/// [`JobQueue::new`] keeps the default in-memory behavior. [`JobQueue::open`]
/// adds opt-in durability: every state transition is written atomically to a
/// versioned JSON snapshot, bounded by [`MAX_JOBS`].
///
/// Recovery policy on load:
/// - A job left `running` with attempts remaining (`attempts < max_attempts`)
///   is requeued with [`INTERRUPTED_ERROR`]; the next start consumes another
///   attempt, so `max_attempts` is never exceeded.
/// - A running job already at `attempts == max_attempts` becomes `failed` with
///   [`INTERRUPTED_ERROR`] and its last start (or creation) timestamp as
///   `finished_at`.
/// - If a store contains more than [`MAX_JOBS`] jobs, the newest
///   [`MAX_JOBS`] by id are kept and the oldest are pruned.
/// - Corrupt JSON, an unsupported version, or invalid/duplicate records are
///   quarantined beside the store (`<path>.corrupt`) and the queue starts empty
///   instead of panicking.
#[derive(Debug)]
pub struct JobQueue {
    jobs: BTreeMap<String, Job>,
    idempotency: BTreeMap<String, String>,
    next_id: u64,
    max_concurrency: usize,
    max_jobs: usize,
    store_path: Option<PathBuf>,
    quarantined_path: Option<PathBuf>,
}

impl JobQueue {
    /// Create an in-memory queue allowing at most `max_concurrency` running jobs.
    #[must_use]
    pub fn new(max_concurrency: usize) -> Self {
        Self::with_limits(max_concurrency, MAX_JOBS)
    }

    /// Create a queue with explicit concurrency and retained-job limits.
    #[must_use]
    pub fn with_limits(max_concurrency: usize, max_jobs: usize) -> Self {
        JobQueue {
            jobs: BTreeMap::new(),
            idempotency: BTreeMap::new(),
            next_id: 0,
            max_concurrency: max_concurrency.max(1),
            max_jobs: max_jobs.max(1),
            store_path: None,
            quarantined_path: None,
        }
    }

    /// Remove expired terminal jobs, then evict the oldest terminal jobs while
    /// the queue is at capacity. Active jobs are never evicted.
    pub fn prune_terminal(&mut self, now: u64) -> usize {
        let cutoff = now.saturating_sub(TERMINAL_RETENTION_SECS);
        let expired: Vec<String> = self
            .jobs
            .values()
            .filter(|job| {
                is_terminal(job.state)
                    && job
                        .finished_at
                        .is_some_and(|finished_at| finished_at < cutoff)
            })
            .map(|job| job.id.clone())
            .collect();
        let mut removed = 0;
        for id in expired {
            self.remove_job(&id);
            removed += 1;
        }
        while self.jobs.len() >= self.max_jobs {
            let oldest = self
                .jobs
                .values()
                .filter(|job| is_terminal(job.state))
                .min_by_key(|job| (job.finished_at.unwrap_or(job.created_at), &job.id))
                .map(|job| job.id.clone());
            let Some(id) = oldest else {
                break;
            };
            self.remove_job(&id);
            removed += 1;
        }
        removed
    }

    fn remove_job(&mut self, id: &str) {
        if let Some(job) = self.jobs.remove(id) {
            if let Some(key) = job.idempotency_key {
                if self
                    .idempotency
                    .get(&key)
                    .is_some_and(|mapped| mapped == id)
                {
                    self.idempotency.remove(&key);
                }
            }
        }
    }

    /// Open (or create) a file-backed queue at `path`.
    ///
    /// The load applies the documented recovery, id, and pruning rules. A
    /// corrupt store is quarantined and treated as empty; the quarantined path
    /// is available from [`JobQueue::quarantined_path`].
    pub fn open(max_concurrency: usize, path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let mut queue = JobQueue {
            jobs: BTreeMap::new(),
            idempotency: BTreeMap::new(),
            next_id: 0,
            max_concurrency: max_concurrency.max(1),
            max_jobs: MAX_JOBS,
            store_path: Some(path.clone()),
            quarantined_path: None,
        };
        if !path.exists() {
            return Ok(queue);
        }
        let text = fs::read_to_string(&path).map_err(|error| {
            ObservatoryError::internal(format!("cannot read job store {}: {error}", path.display()))
        })?;
        let persisted = match parse_store(&text, &path) {
            Ok(persisted) => persisted,
            Err(error) => {
                tracing::warn!(%error, "quarantining corrupt job store");
                queue.quarantined_path = Some(quarantine_file(&path)?);
                return Ok(queue);
            }
        };

        let mut corrupt = None;
        for job in persisted.jobs {
            if !valid_job(&job) {
                corrupt = Some("invalid job record".to_string());
                break;
            }
            if queue.jobs.insert(job.id.clone(), job).is_some() {
                corrupt = Some("duplicate job id".to_string());
                break;
            }
        }
        if let Some(reason) = corrupt {
            tracing::warn!(
                %reason,
                path = %path.display(),
                "quarantining corrupt job store"
            );
            queue.jobs.clear();
            queue.quarantined_path = Some(quarantine_file(&path)?);
            return Ok(queue);
        }

        let mut max_id = 0u64;
        for id in queue.jobs.keys() {
            if let Some(hex) = id.strip_prefix("job-") {
                if let Ok(value) = u64::from_str_radix(hex, 16) {
                    max_id = max_id.max(value);
                }
            }
        }
        queue.next_id = persisted.next_id.max(max_id);

        let mut changed = false;
        for job in queue.jobs.values_mut() {
            if job.state == JobState::Running {
                if job.attempts < job.max_attempts {
                    job.state = JobState::Queued;
                    job.started_at = None;
                    job.finished_at = None;
                    job.error = Some(INTERRUPTED_ERROR.to_string());
                } else {
                    job.state = JobState::Failed;
                    job.finished_at = Some(job.started_at.unwrap_or(job.created_at));
                    job.error = Some(INTERRUPTED_ERROR.to_string());
                }
                changed = true;
            }
        }
        while queue.jobs.len() > MAX_JOBS {
            let Some(oldest) = queue.jobs.keys().next().cloned() else {
                break;
            };
            queue.jobs.remove(&oldest);
            changed = true;
        }
        for job in queue.jobs.values() {
            if let Some(key) = &job.idempotency_key {
                queue.idempotency.insert(key.clone(), job.id.clone());
            }
        }
        if changed {
            queue.persist()?;
        }
        Ok(queue)
    }

    /// The backing store path, if this queue is file-backed.
    #[must_use]
    pub fn storage_path(&self) -> Option<&Path> {
        self.store_path.as_deref()
    }

    /// The quarantined corrupt store path, if one was found while opening.
    #[must_use]
    pub fn quarantined_path(&self) -> Option<&Path> {
        self.quarantined_path.as_deref()
    }

    fn persist(&self) -> Result<()> {
        let Some(path) = &self.store_path else {
            return Ok(());
        };
        let document = PersistedJobStore {
            version: JOB_STORE_VERSION,
            next_id: self.next_id,
            jobs: self.jobs.values().cloned().collect(),
        };
        let text = serde_json::to_string_pretty(&document).map_err(|error| {
            ObservatoryError::internal(format!("cannot encode job store: {error}"))
        })?;
        persist_private_file(path, &text, "job store")
    }

    /// Enqueue a job, returning the existing job for a repeated idempotency key.
    pub fn enqueue(
        &mut self,
        kind: &str,
        idempotency_key: Option<&str>,
        max_attempts: Option<u32>,
        now: u64,
    ) -> Result<Job> {
        let kind = kind.trim();
        if kind.is_empty() || kind.len() > 64 {
            return Err(ObservatoryError::invalid("kind must be 1-64 characters"));
        }
        let attempts = max_attempts.unwrap_or(3);
        if attempts == 0 || attempts > MAX_ATTEMPTS {
            return Err(ObservatoryError::invalid(format!(
                "max_attempts must be between 1 and {MAX_ATTEMPTS}"
            )));
        }
        if let Some(key) = idempotency_key {
            if let Some(existing) = self.idempotency.get(key).and_then(|id| self.jobs.get(id)) {
                return Ok(existing.clone());
            }
        }
        self.prune_terminal(now);
        if self.jobs.len() >= self.max_jobs {
            return Err(ObservatoryError::invalid("job queue is full"));
        }

        let previous_next_id = self.next_id;
        let next_id = self
            .next_id
            .checked_add(1)
            .ok_or_else(|| ObservatoryError::invalid("job id space is exhausted"))?;
        self.next_id = next_id;
        let id = format!("job-{next_id:016x}");
        let job = Job {
            id: id.clone(),
            kind: kind.to_string(),
            state: JobState::Queued,
            attempts: 0,
            max_attempts: attempts,
            idempotency_key: idempotency_key.map(str::to_string),
            created_at: now,
            started_at: None,
            finished_at: None,
            error: None,
            result: None,
        };
        self.jobs.insert(id.clone(), job.clone());
        if let Some(key) = idempotency_key {
            self.idempotency.insert(key.to_string(), id.clone());
        }
        if let Err(error) = self.persist() {
            tracing::warn!(%error, "cannot persist job store");
            self.jobs.remove(&id);
            if let Some(key) = idempotency_key {
                self.idempotency.remove(key);
            }
            self.next_id = previous_next_id;
            return Err(error);
        }
        Ok(job)
    }

    /// Look up a job by id.
    #[must_use]
    pub fn job(&self, id: &str) -> Option<&Job> {
        self.jobs.get(id)
    }

    /// All jobs, ordered by id.
    #[must_use]
    pub fn jobs(&self) -> Vec<Job> {
        self.jobs.values().cloned().collect()
    }

    /// Number of currently running jobs.
    #[must_use]
    pub fn running(&self) -> usize {
        self.jobs
            .values()
            .filter(|job| job.state == JobState::Running)
            .count()
    }

    /// Start the next queued job if concurrency permits.
    pub fn start_next(&mut self, now: u64) -> Option<Job> {
        if self.running() >= self.max_concurrency {
            return None;
        }
        let id = self
            .jobs
            .values()
            .find(|job| job.state == JobState::Queued)
            .map(|job| job.id.clone())?;
        let original = self.jobs.get(&id)?.clone();
        let started = {
            let job = self.jobs.get_mut(&id)?;
            job.state = JobState::Running;
            job.attempts += 1;
            job.started_at = Some(now);
            job.clone()
        };
        if let Err(error) = self.persist() {
            tracing::warn!(%error, "cannot persist job store");
            self.jobs.insert(id, original);
            return None;
        }
        Some(started)
    }

    /// Mark a running job successful.
    pub fn complete(&mut self, id: &str, result: impl Into<String>, now: u64) -> bool {
        let Some(original) = self
            .jobs
            .get(id)
            .filter(|job| job.state == JobState::Running)
            .cloned()
        else {
            return false;
        };
        let result = result.into();
        if let Some(job) = self.jobs.get_mut(id) {
            job.state = JobState::Succeeded;
            job.result = Some(result);
            job.error = None;
            job.finished_at = Some(now);
        }
        if let Err(error) = self.persist() {
            tracing::warn!(%error, "cannot persist job store");
            self.jobs.insert(id.to_string(), original);
            return false;
        }
        true
    }

    /// Record a failure, requeueing while attempts remain.
    pub fn fail(&mut self, id: &str, error: impl Into<String>, now: u64) -> bool {
        let Some(original) = self
            .jobs
            .get(id)
            .filter(|job| job.state == JobState::Running)
            .cloned()
        else {
            return false;
        };
        let error = error.into();
        if let Some(job) = self.jobs.get_mut(id) {
            job.error = Some(error);
            if job.attempts < job.max_attempts {
                job.state = JobState::Queued;
                job.started_at = None;
            } else {
                job.state = JobState::Failed;
                job.finished_at = Some(now);
            }
        }
        if let Err(error) = self.persist() {
            tracing::warn!(%error, "cannot persist job store");
            self.jobs.insert(id.to_string(), original);
            return false;
        }
        true
    }

    /// Cancel a queued or running job.
    pub fn cancel(&mut self, id: &str, now: u64) -> bool {
        let Some(original) = self
            .jobs
            .get(id)
            .filter(|job| matches!(job.state, JobState::Queued | JobState::Running))
            .cloned()
        else {
            return false;
        };
        if let Some(job) = self.jobs.get_mut(id) {
            job.state = JobState::Cancelled;
            job.finished_at = Some(now);
        }
        if let Err(error) = self.persist() {
            tracing::warn!(%error, "cannot persist job store");
            self.jobs.insert(id.to_string(), original);
            return false;
        }
        true
    }
}

fn is_terminal(state: JobState) -> bool {
    matches!(
        state,
        JobState::Succeeded | JobState::Failed | JobState::Cancelled
    )
}

fn parse_store(text: &str, path: &Path) -> Result<PersistedJobStore> {
    let persisted: PersistedJobStore = serde_json::from_str(text).map_err(|error| {
        ObservatoryError::invalid(format!("invalid job store {}: {error}", path.display()))
    })?;
    if persisted.version != JOB_STORE_VERSION {
        return Err(ObservatoryError::invalid(format!(
            "unsupported job store version {} (expected {JOB_STORE_VERSION})",
            persisted.version
        )));
    }
    Ok(persisted)
}

fn valid_job(job: &Job) -> bool {
    !job.id.is_empty()
        && !job.kind.trim().is_empty()
        && job.kind.len() <= 64
        && job.max_attempts >= 1
        && job.max_attempts <= MAX_ATTEMPTS
        && job.attempts <= job.max_attempts
}

fn quarantine_file(path: &Path) -> Result<PathBuf> {
    let base = path.as_os_str().to_string_lossy();
    let mut candidate = PathBuf::from(format!("{base}.corrupt"));
    let mut suffix = 1u32;
    while candidate.exists() {
        candidate = PathBuf::from(format!("{base}.corrupt.{suffix}"));
        suffix += 1;
    }
    fs::rename(path, &candidate).map_err(|error| {
        ObservatoryError::internal(format!(
            "cannot quarantine corrupt job store {}: {error}",
            path.display()
        ))
    })?;
    Ok(candidate)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enqueue_is_idempotent_and_bounded() {
        let mut queue = JobQueue::new(1);
        let first = queue.enqueue("analysis", Some("k1"), Some(2), 10).unwrap();
        let second = queue.enqueue("analysis", Some("k1"), Some(2), 11).unwrap();
        assert_eq!(first.id, second.id);
        assert_eq!(queue.jobs().len(), 1);
        assert!(queue.enqueue("", None, None, 12).is_err());
        assert!(queue.enqueue("x", None, Some(0), 12).is_err());
    }

    #[test]
    fn concurrency_is_bounded_and_failures_retry_then_persist() {
        let mut queue = JobQueue::new(1);
        let job = queue.enqueue("analysis", None, Some(2), 0).unwrap();
        assert!(queue.start_next(1).is_some());
        assert!(queue.start_next(2).is_none(), "concurrency is one");
        assert!(queue.fail(&job.id, "boom", 3));
        assert_eq!(queue.job(&job.id).unwrap().state, JobState::Queued);
        assert!(queue.start_next(4).is_some());
        assert!(queue.fail(&job.id, "boom again", 5));
        let stored = queue.job(&job.id).unwrap();
        assert_eq!(stored.state, JobState::Failed);
        assert_eq!(stored.error.as_deref(), Some("boom again"));
    }

    #[test]
    fn terminal_jobs_are_pruned_at_capacity_and_idempotency_is_cleaned() {
        let mut queue = JobQueue::with_limits(1, 3);
        let running = queue.enqueue("analysis", None, Some(1), 1).unwrap();
        assert_eq!(queue.start_next(2).unwrap().id, running.id);
        let first = queue.enqueue("analysis", Some("k1"), None, 3).unwrap();
        assert!(queue.cancel(&first.id, 4));
        let second = queue.enqueue("analysis", Some("k2"), None, 5).unwrap();
        assert!(queue.cancel(&second.id, 6));

        let third = queue.enqueue("analysis", Some("k3"), None, 7).unwrap();
        assert!(
            queue.job(&first.id).is_none(),
            "oldest terminal job evicted"
        );
        assert!(queue.job(&second.id).is_some());
        assert!(queue.job(&third.id).is_some());
        assert!(queue.job(&running.id).is_some(), "active jobs are kept");

        let reused = queue.enqueue("analysis", Some("k1"), None, 8).unwrap();
        assert_ne!(reused.id, first.id);
        assert_eq!(reused.idempotency_key.as_deref(), Some("k1"));
    }

    #[test]
    fn queue_stays_full_when_only_active_jobs_remain() {
        let mut queue = JobQueue::with_limits(1, 2);
        let running = queue.enqueue("analysis", None, None, 0).unwrap();
        assert_eq!(queue.start_next(1).unwrap().id, running.id);
        queue.enqueue("analysis", None, None, 2).unwrap();
        let error = queue.enqueue("analysis", None, None, 3).unwrap_err();
        assert!(error.to_string().contains("job queue is full"));
        assert_eq!(queue.jobs().len(), 2);
    }

    #[test]
    fn running_jobs_can_be_cancelled() {
        let mut queue = JobQueue::new(1);
        let job = queue.enqueue("analysis", None, None, 0).unwrap();
        assert!(queue.start_next(1).is_some());
        assert!(queue.cancel(&job.id, 2));
        let stored = queue.job(&job.id).unwrap();
        assert_eq!(stored.state, JobState::Cancelled);
        assert_eq!(stored.finished_at, Some(2));
    }

    #[test]
    fn complete_and_cancel_are_explicit() {
        let mut queue = JobQueue::new(1);
        let job = queue.enqueue("analysis", None, None, 0).unwrap();
        assert!(queue.cancel(&job.id, 1));
        assert_eq!(queue.job(&job.id).unwrap().state, JobState::Cancelled);
        assert!(!queue.start_next(2).is_some());

        let job = queue.enqueue("analysis", None, None, 3).unwrap();
        assert!(queue.start_next(4).is_some());
        assert!(queue.complete(&job.id, "ok", 5));
        assert_eq!(queue.job(&job.id).unwrap().state, JobState::Succeeded);
    }

    fn temp_store(name: &str) -> (PathBuf, PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("observatory-jobs-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("jobs.json");
        (dir, path)
    }

    #[test]
    fn file_queue_persists_state_across_restarts_and_ids_stay_unique() {
        let (dir, path) = temp_store("restart");
        let first_id = {
            let mut queue = JobQueue::open(1, &path).unwrap();
            assert_eq!(queue.storage_path(), Some(path.as_path()));
            assert_eq!(queue.quarantined_path(), None);
            let job = queue.enqueue("analysis", Some("k1"), Some(2), 10).unwrap();
            assert_eq!(queue.job(&job.id).unwrap().state, JobState::Queued);
            job.id
        };
        {
            let mut queue = JobQueue::open(1, &path).unwrap();
            assert_eq!(queue.job(&first_id).unwrap().state, JobState::Queued);
            let started = queue.start_next(11).unwrap();
            assert_eq!(started.attempts, 1);
            assert_eq!(started.state, JobState::Running);
            assert!(queue.complete(&first_id, "ok", 12));
        }
        let mut queue = JobQueue::open(1, &path).unwrap();
        let stored = queue.job(&first_id).unwrap();
        assert_eq!(stored.state, JobState::Succeeded);
        assert_eq!(stored.result.as_deref(), Some("ok"));
        assert_eq!(stored.finished_at, Some(12));

        let repeated = queue.enqueue("analysis", Some("k1"), Some(2), 13).unwrap();
        assert_eq!(repeated.id, first_id);
        let next = queue.enqueue("analysis", None, Some(2), 14).unwrap();
        assert_ne!(next.id, first_id);
        assert_eq!(next.id, "job-0000000000000002");
        drop(queue);

        let queue = JobQueue::open(1, &path).unwrap();
        assert_eq!(queue.jobs().len(), 2);
        assert!(queue.job(&first_id).is_some());
        assert!(queue.job(&next.id).is_some());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn interrupted_running_job_is_requeued_until_attempt_budget_is_spent() {
        let (dir, path) = temp_store("interrupted");
        let id;
        {
            let mut queue = JobQueue::open(1, &path).unwrap();
            let job = queue.enqueue("analysis", None, Some(3), 0).unwrap();
            id = job.id;
            assert!(queue.start_next(1).is_some());
        }
        {
            let mut queue = JobQueue::open(1, &path).unwrap();
            let job = queue.job(&id).unwrap().clone();
            assert_eq!(job.state, JobState::Queued);
            assert_eq!(job.attempts, 1);
            assert_eq!(job.error.as_deref(), Some(INTERRUPTED_ERROR));
            assert_eq!(job.started_at, None);
            assert_eq!(queue.start_next(2).unwrap().attempts, 2);
        }
        {
            let mut queue = JobQueue::open(1, &path).unwrap();
            let job = queue.job(&id).unwrap().clone();
            assert_eq!(job.state, JobState::Queued);
            assert_eq!(job.attempts, 2);
            assert_eq!(job.error.as_deref(), Some(INTERRUPTED_ERROR));
            assert_eq!(queue.start_next(3).unwrap().attempts, 3);
        }
        let mut queue = JobQueue::open(1, &path).unwrap();
        let job = queue.job(&id).unwrap().clone();
        assert_eq!(job.state, JobState::Failed);
        assert_eq!(job.attempts, 3);
        assert_eq!(job.error.as_deref(), Some(INTERRUPTED_ERROR));
        assert_eq!(job.finished_at, Some(3));
        assert!(queue.start_next(4).is_none());
        assert_eq!(queue.job(&id).unwrap().attempts, 3);
        drop(queue);

        let queue = JobQueue::open(1, &path).unwrap();
        let reloaded = queue.job(&id).unwrap();
        assert_eq!(reloaded.state, JobState::Failed);
        assert_eq!(reloaded.attempts, 3);
        assert_eq!(reloaded.error.as_deref(), Some(INTERRUPTED_ERROR));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_store_is_quarantined_without_panicking() {
        let (dir, path) = temp_store("corrupt");
        fs::create_dir_all(&dir).unwrap();
        fs::write(&path, "{not json").unwrap();
        let mut queue = JobQueue::open(1, &path).unwrap();
        assert!(queue.jobs().is_empty());
        let quarantined = queue.quarantined_path().unwrap().to_path_buf();
        assert!(quarantined.exists());
        assert!(!path.exists());
        assert_eq!(fs::read_to_string(&quarantined).unwrap(), "{not json");
        let job = queue.enqueue("analysis", None, None, 0).unwrap();
        assert_eq!(job.id, "job-0000000000000001");
        drop(queue);

        let queue = JobQueue::open(1, &path).unwrap();
        assert_eq!(queue.jobs().len(), 1);

        fs::write(&path, r#"{"version":99,"next_id":0,"jobs":[]}"#).unwrap();
        let queue = JobQueue::open(1, &path).unwrap();
        assert!(queue.jobs().is_empty());
        assert!(queue.quarantined_path().is_some());

        let duplicate = r#"{"version":1,"next_id":1,"jobs":[
            {"id":"job-0000000000000001","kind":"a","state":"queued","attempts":0,"max_attempts":3,"idempotency_key":null,"created_at":0,"started_at":null,"finished_at":null,"error":null,"result":null},
            {"id":"job-0000000000000001","kind":"b","state":"queued","attempts":0,"max_attempts":3,"idempotency_key":null,"created_at":1,"started_at":null,"finished_at":null,"error":null,"result":null}
        ]}"#;
        fs::write(&path, duplicate).unwrap();
        let queue = JobQueue::open(1, &path).unwrap();
        assert!(queue.jobs().is_empty());
        assert!(queue.quarantined_path().is_some());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn default_queue_remains_in_memory() {
        let mut queue = JobQueue::new(1);
        assert_eq!(queue.storage_path(), None);
        assert_eq!(queue.quarantined_path(), None);
        let job = queue.enqueue("analysis", Some("k"), Some(1), 0).unwrap();
        assert!(queue.start_next(1).is_some());
        assert!(queue.complete(&job.id, "ok", 2));
        assert_eq!(queue.job(&job.id).unwrap().state, JobState::Succeeded);
    }

    #[test]
    fn ids_do_not_collide_when_stored_counter_is_stale() {
        let (dir, path) = temp_store("stale-counter");
        fs::create_dir_all(&dir).unwrap();
        let document = r#"{"version":1,"next_id":0,"jobs":[
            {"id":"job-000000000000000a","kind":"analysis","state":"succeeded","attempts":1,"max_attempts":2,"idempotency_key":null,"created_at":0,"started_at":0,"finished_at":1,"error":null,"result":"ok"}
        ]}"#;
        fs::write(&path, document).unwrap();
        let mut queue = JobQueue::open(1, &path).unwrap();
        let job = queue.enqueue("analysis", None, None, 2).unwrap();
        assert_eq!(job.id, "job-000000000000000b");
        let _ = fs::remove_dir_all(&dir);
    }
}
