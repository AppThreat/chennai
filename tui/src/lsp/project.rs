//! One folder that the editor has open: the report of its last scan, the decisions about it, and
//! where its findings are now. Nothing is run here, and nothing is read that leads out of the folder.

use super::place::{self, Anchor};
use super::wire::{Encoding, uri_below};
use crate::agent::explain::stops;
use crate::agent::finding::Finding;
use crate::agent::triage::{self, Decisions};
use crate::agent::{seal, shell::confine_path};
use crate::findings::set_aside;
use crate::scan::source::Sources;
use crate::shared::programs::RealPath;
use std::collections::{HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::path::{Component, Path, PathBuf};
use std::time::{Instant, SystemTime};

/// The most findings of one report that are looked at.
const MAX_FINDINGS: usize = 2000;

/// The text of the file `relative` that the editor holds.
pub type Open<'a> = dyn Fn(&str) -> Option<&'a str> + 'a;

/// A line of a file and the columns of its text.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Span {
    /// The file below the folder, with `/` between its parts.
    pub file: String,
    pub line: u32,
    pub start: usize,
    pub end: usize,
}

/// Where a finding is now.
pub struct Shown {
    /// With the lines as they are.
    pub finding: Finding,
    pub sink: Span,
    /// The places of its path, with what happens there.
    pub path: Vec<(Span, String)>,
}

pub struct Held {
    /// As the report has it, with the decision that counts.
    pub finding: Finding,
    anchors: Vec<Anchor>,
    /// What the files of the finding held when it was last placed.
    placed: Option<u64>,
    /// Whether no move of its lines gave the code that was scanned.
    lost: bool,
    /// Whether it waits to be placed, since a refresh takes only so long.
    pub pending: bool,
    /// `None` where its code is not the code that was scanned.
    pub shown: Option<Shown>,
}

type Stamp = Option<(SystemTime, u64)>;

fn stamp(path: &Path) -> Stamp {
    let metadata = path.symlink_metadata().ok()?;
    Some((metadata.modified().ok()?, metadata.len()))
}

fn beside_seal(path: PathBuf) -> [PathBuf; 2] {
    let mut seal = path.clone().into_os_string();
    seal.push(".seal");
    [path, seal.into()]
}

pub struct Project {
    /// The folder as the editor names it, which the URIs of its files begin with.
    pub uri: String,
    pub root: PathBuf,
    pub held: Vec<Held>,
    /// Why the report or the decisions are not used.
    pub problem: Option<String>,
    /// How many findings of the report are not looked at because there are too many.
    pub over: usize,
    /// The part below the folder of each file that a finding names, found once per reading.
    names: HashMap<String, String>,
    stamps: Vec<Stamp>,
}

/// Whether `relative` stays below the folder that it is taken from.
fn below(relative: &str) -> bool {
    !relative.is_empty() && Path::new(relative).components().all(|c| matches!(c, Component::Normal(_)))
}

impl Project {
    /// The project in the folder at `path`, with nothing read yet. `None` when it is no folder.
    pub fn new(uri: &str, path: &Path) -> Option<Project> {
        let root = path.real_path().ok().filter(|p| p.is_dir())?;
        let uri = uri.trim_end_matches('/').to_string();
        Some(Project { uri, root, held: Vec::new(), problem: None, over: 0, names: HashMap::new(), stamps: Vec::new() })
    }

    pub fn uri_of(&self, relative: &str) -> String {
        uri_below(&self.uri, relative)
    }

    /// The part below the folder of the file at `path`, when it lies in it once links are followed.
    pub fn relative(&self, path: &Path) -> Option<String> {
        self.relative_resolved(&crate::shared::places::resolved(path))
    }

    /// [`Project::relative`] for a path whose links are followed already.
    pub fn relative_resolved(&self, real: &Path) -> Option<String> {
        let relative = real.strip_prefix(&self.root).ok()?.to_str()?;
        // Elsewhere a backslash is a part of a name.
        let relative = if cfg!(windows) { relative.replace('\\', "/") } else { relative.to_string() };
        below(&relative).then_some(relative)
    }

    /// The files whose change changes what is shown.
    fn watched(&self) -> Vec<PathBuf> {
        let report = crate::startup::default_reports_dir(&self.root).join("report.json");
        let mut watched: Vec<PathBuf> = beside_seal(report).into();
        watched.extend(beside_seal(Decisions::path(&self.root)));
        watched
    }

    /// The stamps of the files that the paths of the findings go through.
    fn file_stamps(&self) -> impl Iterator<Item = Stamp> {
        let mut files: Vec<&str> = self.names.values().map(String::as_str).filter(|f| below(f)).collect();
        files.sort_unstable();
        files.dedup();
        files.into_iter().map(|f| stamp(&self.root.join(f)))
    }

    /// Whether another program, or the editor, wrote one of them since they were last read.
    pub fn changed(&self) -> bool {
        let now = self.watched().into_iter().map(|p| stamp(&p)).chain(self.file_stamps());
        !now.eq(self.stamps.iter().copied())
    }

    pub fn file_of(&self, finding: &Finding) -> Option<String> {
        let relative = self.name(&finding.sink.file);
        below(relative).then(|| relative.to_string())
    }

    /// The part below the folder that a finding's name of a file stands for.
    fn name<'a>(&'a self, file: &'a str) -> &'a str {
        self.names.get(file).map_or(file, String::as_str)
    }

    /// Read the report and the decisions again.
    pub fn load(&mut self) {
        self.load_then(|| {});
    }

    /// [`Project::load`], with `read` called when the report and the decisions have been read.
    pub(super) fn load_then(&mut self, read: impl FnOnce()) {
        // Taken before reading, so that what is written meanwhile is noticed.
        let stamps: Vec<Stamp> = self.watched().iter().map(|p| stamp(p)).collect();
        let same_report = self.stamps.get(..2) == stamps.get(..2);
        let mut old = std::mem::take(&mut self.held);
        (self.problem, self.over) = (None, 0);
        match self.read() {
            Ok(findings) => {
                self.over = findings.len().saturating_sub(MAX_FINDINGS);
                for finding in findings.into_iter().take(MAX_FINDINGS) {
                    // What was seen of the code belongs to the scan that saw it.
                    let seen = old.iter_mut().find(|h| same_report && h.finding.fingerprint == finding.fingerprint);
                    let anchors = seen.map(|h| std::mem::take(&mut h.anchors)).unwrap_or_default();
                    self.held.push(Held { finding, anchors, placed: None, lost: false, pending: false, shown: None });
                }
            }
            Err(why) => self.problem = Some(why),
        }
        read();
        self.names.clear();
        for file in self.held.iter().flat_map(|h| files(&h.finding)) {
            if !self.names.contains_key(file) {
                let relative = self.relative(&self.root.join(file));
                self.names.insert(file.to_string(), relative.unwrap_or_else(|| file.to_string()));
            }
        }
        self.stamps = stamps.into_iter().chain(self.file_stamps()).collect();
    }

    fn read(&mut self) -> Result<Vec<Finding>, String> {
        let path = crate::startup::default_reports_dir(&self.root).join("report.json");
        if path.symlink_metadata().is_err() {
            return Ok(Vec::new());
        }
        seal::refuse_links(&path).map_err(|e| format!("the report is not used: {e}"))?;
        let mut findings = triage::own_report(&path)?.findings;
        findings.retain(|f| !f.refuted());
        findings.sort_by(|a, b| a.severity.cmp(&b.severity));
        let decisions = seal::refuse_links(&Decisions::path(&self.root)).and_then(|()| Decisions::load(&self.root));
        match decisions {
            Ok(decisions) => decisions.show_in(&mut findings),
            Err(why) => self.problem = Some(format!("the decisions are not used: {why}")),
        }
        Ok(findings)
    }

    /// Say where every finding is now. One whose files are as they were stays where it is. After
    /// `until` the rest wait, and are not shown until then. Returns whether some wait.
    pub fn place(&mut self, open: &Open, encoding: Encoding, until: Instant) -> bool {
        let mut held = std::mem::take(&mut self.held);
        let mut sources = self.sources(&held, open);
        let mut digests = HashMap::new();
        let (mut placed, mut wait) = (0, false);
        for held in &mut held {
            let mut state = DefaultHasher::new();
            for file in files(&held.finding) {
                let digest = digests.entry(file.to_string()).or_insert_with(|| {
                    let mut content = DefaultHasher::new();
                    sources.content(file).hash(&mut content);
                    content.finish()
                });
                digest.hash(&mut state);
            }
            let now = Some(state.finish());
            held.pending = held.placed != now && placed > 0 && Instant::now() >= until;
            if held.pending {
                (held.shown, held.placed, wait) = (None, None, true);
            } else if held.placed != now {
                placed += 1;
                held.placed = now;
                held.shown = self.shown(&held.finding, &mut held.anchors, &mut held.lost, &mut sources, encoding);
            }
        }
        drop(sources);
        self.held = held;
        wait
    }

    /// The code of the project, with what the editor holds in the place of what is on the disk.
    pub fn sources<'a>(&'a self, held: &[Held], open: &Open) -> Sources<'a> {
        let mut sources = Sources::new(self.root.to_str());
        let mut seen = HashSet::new();
        for file in held.iter().flat_map(|h| files(&h.finding)).filter(|f| seen.insert(*f)) {
            if let Some(text) = open(self.name(file)) {
                sources.set_text(file, text);
            }
        }
        sources
    }

    fn shown(
        &self,
        finding: &Finding,
        anchors: &mut Vec<Anchor>,
        lost: &mut bool,
        sources: &mut Sources,
        encoding: Encoding,
    ) -> Option<Shown> {
        self.file_of(finding)?;
        // A link that leads out of the folder is not followed.
        confine_path(&self.root, &finding.sink.file).ok().filter(|p| p.is_file())?;
        let finding = place::now(finding, anchors, lost, sources)?;
        // Its lines are not those that the editor would be told.
        if finding.sink.line.is_some() && files(&finding).any(|f| sources.counts_differently(f)) {
            return None;
        }
        let mut span = |file: &str, line: Option<u32>| {
            let relative = self.name(file).to_string();
            confine_path(&self.root, file).ok().filter(|_| below(&relative))?;
            let Some(line) = line else { return Some(Span { file: relative, ..Span::default() }) };
            let lines = sources.lines(file);
            let line = line.checked_sub(1)?;
            let text = lines.get(line as usize)?;
            let start = encoding.length(&text[..text.len() - text.trim_start().len()]);
            Some(Span { file: relative, line, start, end: encoding.length(text.trim_end()) })
        };
        let sink = span(&finding.sink.file, finding.sink.line)?;
        let steps = finding.proof.witness.as_ref().map(|w| stops(&w.steps)).unwrap_or_default();
        let last = steps.len().saturating_sub(1);
        let path = steps.iter().enumerate().filter_map(|(n, stop)| {
            let what = match n {
                0 => "input enters",
                n if n == last => "the dangerous call",
                _ => "the value is passed on",
            };
            let (file, line) = match n == last {
                true => (&stop.last.file, stop.last.line),
                false => (&stop.first.file, stop.first.line),
            };
            Some((span(file, line)?, format!("{}. {what}", n + 1)))
        });
        let path = if steps.len() > 1 { path.collect() } else { Vec::new() };
        Some(Shown { finding, sink, path })
    }

    /// How many findings that are not set aside are not shown because their code changed.
    pub fn hidden(&self) -> usize {
        self.held.iter().filter(|h| !set_aside(&h.finding) && !h.pending && h.shown.is_none()).count()
    }
}

/// The files that a finding names, as it names them.
fn files(finding: &Finding) -> impl Iterator<Item = &str> {
    let steps = finding.proof.witness.iter().flat_map(|w| &w.steps).map(|s| s.file.as_str());
    let ends = [&finding.source, &finding.sink].into_iter().chain(&finding.other_sources);
    let sinks = finding.other_sinks.iter().map(|l| l.file.as_str());
    steps.chain(ends.map(|l| l.file.as_str())).chain(sinks)
}
