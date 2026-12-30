//! The results of the last run that ended well, in a folder of their own below the reports.
//!
//! The project can put files into that folder too, so a sealed note says which files chennai wrote and
//! when. Without that note, or with other files than it names, there are no results.

use crate::agent::seal;
use crate::evidence;
use crate::shared::run;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Below the reports folder.
pub const FOLDER: &str = "depscan";
pub const FINDINGS: &str = "depscan.findings.json";
pub const MANIFEST: &str = "depscan.manifest.json";
/// The transition to post-quantum cryptography, step by step.
pub const PLAN: &str = "crypto-plan.json";
/// The sealed note about the run.
pub const NOTE: &str = "run.json";
/// More SBOMs than this are not of one project.
const MOST_BOMS: usize = 20;

/// What chennai notes about a run.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Note {
    /// When the run ended, as RFC 3339.
    pub ended: String,
    pub version: String,
    /// The checks that dep-scan was not asked for, by name, and why.
    #[serde(default)]
    pub left_out: BTreeMap<String, String>,
    /// What else there is to say about the run.
    #[serde(default)]
    pub remarks: Vec<String>,
    /// The digest of the SBOMs that were there.
    pub boms: String,
    /// Whether chennai had made the SBOMs that it read. Those that come with a project can leave packages
    /// out.
    #[serde(default)]
    pub made: bool,
    /// The digest of each file of the results.
    pub files: BTreeMap<String, String>,
}

/// The results as they are kept.
#[derive(Debug, Clone, Default)]
pub struct Kept {
    pub note: Note,
    pub findings: String,
    pub manifest: String,
    pub plan: Option<String>,
}

pub fn digest(content: &[u8]) -> String {
    Sha256::digest(content).iter().map(|b| format!("{b:02x}")).collect()
}

/// The SBOMs of the project in its reports folder. What a scan reads is what the interfaces show, so
/// the one of the AI parts alone and lists of vulnerabilities are left out.
pub fn boms_in(reports: &Path) -> Vec<PathBuf> {
    let mut boms: Vec<PathBuf> = std::fs::read_dir(reports)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .collect();
    boms.retain(|p| is_sbom(p));
    boms.sort();
    boms.truncate(MOST_BOMS);
    boms
}

/// Whether a file is an SBOM of a whole project. A link could name any file of the computer.
fn is_sbom(path: &Path) -> bool {
    path.symlink_metadata().is_ok_and(|m| m.is_file())
        && path.file_name().is_some_and(|n| n != evidence::produce::AI_BOM)
        && evidence::is_evidence(path)
        && evidence::is_bom(path)
}

/// One digest for the content of all `boms`.
pub fn digest_of(boms: &[PathBuf]) -> String {
    let mut parts: Vec<String> = boms.iter().filter_map(|b| Some(digest(&std::fs::read(b).ok()?))).collect();
    parts.sort();
    digest(parts.concat().as_bytes())
}

/// Put the results in the place of those before. The note is written last, so that a run that is
/// interrupted leaves none.
pub fn keep(reports: &Path, kept: &mut Kept) -> Result<(), String> {
    let failed = |e: std::io::Error| format!("the results could not be kept in {}: {e}", reports.display());
    std::fs::create_dir_all(reports).map_err(failed)?;
    let target = reports.join(FOLDER);
    seal::refuse_links(reports)?;
    let work = run::temp_dir_beside(reports).map_err(failed)?;
    let fresh = work.path().join(FOLDER);
    std::fs::create_dir(&fresh).map_err(failed)?;
    let mut files = vec![(FINDINGS, kept.findings.as_str()), (MANIFEST, kept.manifest.as_str())];
    files.extend(kept.plan.as_deref().map(|plan| (PLAN, plan)));
    kept.note.files = files.iter().map(|(name, text)| (name.to_string(), digest(text.as_bytes()))).collect();
    for (name, text) in files {
        std::fs::write(fresh.join(name), text).map_err(failed)?;
    }
    // A link in the place of the folder is moved like the folder, and not followed.
    if target.symlink_metadata().is_ok() {
        std::fs::rename(&target, work.path().join("before")).map_err(failed)?;
    }
    std::fs::rename(&fresh, &target).map_err(failed)?;
    let note = serde_json::to_string_pretty(&kept.note).map_err(|e| e.to_string())?;
    seal::write(&target.join(NOTE), &note)
}

/// The results of the last run. `None` without any, and an error when there are some that chennai did
/// not write or that were changed since.
pub fn open(reports: &Path) -> Result<Option<Kept>, String> {
    let folder = reports.join(FOLDER);
    if !folder.join(NOTE).exists() && !folder.join(FINDINGS).exists() {
        return Ok(None);
    }
    let foreign = || {
        format!(
            "The files in {} were not written by chennai, or were changed after it, so they are not shown. Scan again \
             to replace them.",
            folder.display()
        )
    };
    // Behind a link are the results of another project, which have a seal too.
    let linked = |p: &Path| p.symlink_metadata().is_ok_and(|m| m.file_type().is_symlink());
    if linked(&folder) || seal::refuse_links(&folder.join(NOTE)).is_err() {
        return Err(format!("{} is behind a link, so its results are not shown. Scan again to replace them.", folder.display()));
    }
    let note = seal::read(&folder.join(NOTE)).ok_or_else(foreign)?;
    let note: Note = serde_json::from_str(&note).map_err(|_| foreign())?;
    let read = |name: &str| {
        let wanted = note.files.get(name)?;
        seal::read_plain(&folder.join(name)).ok().filter(|text| digest(text.as_bytes()) == *wanted)
    };
    let findings = read(FINDINGS).ok_or_else(foreign)?;
    let manifest = read(MANIFEST).ok_or_else(foreign)?;
    let plan = match note.files.contains_key(PLAN) {
        true => Some(read(PLAN).ok_or_else(foreign)?),
        false => None,
    };
    Ok(Some(Kept { note, findings, manifest, plan }))
}

/// The SBOMs of the files that an interface shows, or else [`current_boms`].
pub fn shown_boms(files: &[PathBuf], project: &Path, reports: &Path) -> Vec<PathBuf> {
    let shown: Vec<PathBuf> = files.iter().filter(|p| is_sbom(p)).take(MOST_BOMS).cloned().collect();
    if shown.is_empty() { current_boms(project, reports) } else { shown }
}

/// The SBOMs that are there without another choice: those of the reports, or else those of the project.
pub fn current_boms(project: &Path, reports: &Path) -> Vec<PathBuf> {
    let own = boms_in(reports);
    if own.is_empty() { boms_in(project) } else { own }
}
