//! Where a run keeps what it works with: its findings, its working note, the progress of an audit
//! and the profile.
//!
//! Several runs may work on one project at once, so each writes into a folder of its own,
//! `.chen/agent-state/runs/<id>`. The files directly in `agent-state` are for a person and for what
//! comes later: the note, the progress and the profile are those of the run that wrote last, and
//! `findings.json` holds the findings of all runs, one for each fingerprint. `last-audit` names the
//! run that `--resume` goes on with.

use super::AgentCtx;
use super::finding::{AuditProgress, FindingSet, RunProfile};
use super::process_note::ProcessNote;
use super::seal;
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

const POINTER: &str = "last-audit";
/// The folders of older runs beyond these are removed.
const KEPT_RUNS: usize = 20;

#[derive(Debug, Clone)]
pub struct RunState {
    id: Arc<str>,
    /// Whether `--resume` is to go on with this run.
    audit: Arc<AtomicBool>,
    begun: Arc<AtomicBool>,
}

impl Default for RunState {
    /// The state of a run that has not been.
    fn default() -> Self {
        static RUNS: AtomicU64 = AtomicU64::new(0);
        let number = RUNS.fetch_add(1, Ordering::Relaxed);
        let time = chrono::Utc::now().format("%Y%m%dT%H%M%S%.3f").to_string().replace('.', "-");
        RunState::of(&format!("{time}-{}-{number}", std::process::id()))
    }
}

fn folder(root: &Path) -> PathBuf {
    crate::shared::places::agent_state(root)
}

impl RunState {
    fn of(id: &str) -> Self {
        RunState { id: id.into(), audit: Arc::default(), begun: Arc::default() }
    }

    /// The run of the last audit of the project at `root`.
    pub fn last_audit(root: &Path) -> Option<Self> {
        let id = seal::read(&folder(root).join(POINTER))?;
        let plain = !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
        plain.then(|| RunState::of(&id))
    }

    /// Let `--resume` go on with this run from its first saved file on.
    pub fn is_an_audit(&self) {
        self.audit.store(true, Ordering::Relaxed);
    }

    /// Where this run keeps the file `name`.
    pub fn file(&self, root: &Path, name: &str) -> PathBuf {
        folder(root).join("runs").join(&*self.id).join(name)
    }

    fn keep(&self, root: &Path, name: &str, content: &str) -> Result<(), String> {
        let path = self.file(root, name);
        seal::refuse_links(&path)?;
        std::fs::create_dir_all(path.parent().unwrap_or(root)).map_err(|e| format!("create agent-state dir: {e}"))?;
        seal::write(&path, content)?;
        if !self.begun.swap(true, Ordering::Relaxed) {
            remove_old_runs(root, &self.id);
        }
        if self.audit.swap(false, Ordering::Relaxed) {
            seal::write(&folder(root).join(POINTER), &self.id)?;
        }
        Ok(())
    }
}

/// Remove the folders of the oldest runs. The names begin with the time, and a run of the last day
/// may still be going on.
fn remove_old_runs(root: &Path, own: &str) {
    let runs = folder(root).join("runs");
    let Ok(entries) = std::fs::read_dir(&runs) else { return };
    let audit = RunState::last_audit(root);
    let mut names: Vec<String> = entries.flatten().filter_map(|e| e.file_name().into_string().ok()).collect();
    names.sort_by(|a, b| b.cmp(a));
    for name in names.into_iter().skip(KEPT_RUNS) {
        let path = runs.join(&name);
        let recent = path.metadata().and_then(|m| m.modified()).is_ok_and(|at| at.elapsed().is_ok_and(|a| a.as_secs() < 86_400));
        if name != own && audit.as_ref().is_none_or(|a| *a.id != *name) && !recent && path.symlink_metadata().is_ok_and(|m| m.is_dir()) {
            let _ = std::fs::remove_dir_all(path);
        }
    }
}

/// The findings of all runs of the project, when this user's chennai wrote the file.
pub(crate) fn all_findings(root: &Path) -> Vec<Value> {
    let path = folder(root).join("findings.json");
    seal::read(&path).and_then(|c| serde_json::from_str(&c).ok()).unwrap_or_default()
}

/// Add `findings` to the file of all runs. One with the same fingerprint takes the place of the
/// older one, and none is removed.
pub(crate) fn merge_findings(root: &Path, findings: &[Value]) -> Result<(), String> {
    let path = folder(root).join("findings.json");
    seal::refuse_links(&path)?;
    std::fs::create_dir_all(folder(root)).map_err(|e| format!("create agent-state dir: {e}"))?;
    let _one_change = seal::lock(&path);
    let own: BTreeSet<&str> = findings.iter().filter_map(|f| f["fingerprint"].as_str()).collect();
    let mut all: Vec<Value> = seal::read(&path).and_then(|c| serde_json::from_str(&c).ok()).unwrap_or_default();
    all.retain(|f| f["fingerprint"].as_str().is_none_or(|f| !own.contains(f)) && !findings.contains(f));
    all.extend(findings.iter().cloned());
    let json = serde_json::to_string_pretty(&all).map_err(|e| format!("serialize findings: {e}"))?;
    seal::write(&path, &json).map_err(|e| format!("write findings: {e}"))
}

/// Take those out that `gone` names, which a later run showed to be repaired.
pub(crate) fn drop_findings(root: &Path, gone: impl Fn(&Value) -> bool) -> Result<(), String> {
    let path = folder(root).join("findings.json");
    seal::refuse_links(&path)?;
    let _one_change = seal::lock(&path);
    let Some(mut all) = seal::read(&path).and_then(|c| serde_json::from_str::<Vec<Value>>(&c).ok()) else { return Ok(()) };
    let before = all.len();
    all.retain(|f| !gone(f));
    if all.len() == before {
        return Ok(());
    }
    let json = serde_json::to_string_pretty(&all).map_err(|e| format!("serialize findings: {e}"))?;
    seal::write(&path, &json).map_err(|e| format!("write findings: {e}"))
}

impl AgentCtx {
    pub(crate) fn run_state(&self) -> RunState {
        self.run.lock().unwrap_or_else(std::sync::PoisonError::into_inner).state.clone()
    }

    /// Go on with the saved working note of this run's place, when there is one.
    pub(crate) fn take_up_note(&self) {
        let persisted = match &self.note {
            Some(file) => ProcessNote::read(file),
            None => ProcessNote::load(self.source_root.as_deref()),
        };
        if !persisted.is_empty() {
            *self.process_note.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = persisted;
        }
    }

    fn keep(&self, name: &str, content: Result<String, serde_json::Error>) {
        if let Some((root, content)) = self.source_root.as_deref().zip(content.ok()) {
            let _ = self.run_state().keep(Path::new(root), name, &content);
        }
    }

    pub(crate) fn save_note(&self) {
        let note = self.process_note.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let _ = note.save(self.source_root.as_deref());
        self.keep("process_note.json", serde_json::to_string_pretty(&*note));
    }

    pub(crate) fn save_findings(&self) {
        let findings = self.findings.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        self.keep_findings(&findings);
    }

    pub(crate) fn keep_findings(&self, findings: &FindingSet) {
        let _ = ProcessNote::save_findings(self.source_root.as_deref(), self.reports_dir.as_deref(), findings);
        self.keep("findings.json", serde_json::to_string_pretty(&findings.findings));
    }

    pub(crate) fn save_progress(&self, progress: &AuditProgress) {
        let _ = progress.save(self.source_root.as_deref());
        self.keep("audit-progress.json", serde_json::to_string_pretty(progress));
    }

    pub(crate) fn save_profile(&self, profile: &RunProfile) {
        let _ = profile.save(self.source_root.as_deref());
        self.keep("profile.json", serde_json::to_string_pretty(&profile.to_json()));
    }
}
