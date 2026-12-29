//! The facts of a project that are kept in git notes: those of the user, and those of the people whom
//! the user trusts.
//!
//! A session opens the store for every prompt and every call of a tool, so what does not change is
//! remembered: what a commit of the memory holds, and what the history of a commit is. Opening it
//! again starts four short git commands.

use super::record::{
    self, Audience, Checks, Draft, FileRef, Files, Op, Origin, Payload, Record, Refusal, Scope, Signer, current,
    next_rev, now, parse_note, purged, union,
};
use super::remote::{Authors, Pushed, Remote};
use super::repo::{Error, NoteMap, Notes, Objects, Oid, RefName, Refs, Repo, Unusable};
use super::trust::{Trust, TrustFile, is_project};
use crate::agent::memory::{Fact, FactStore, FactType};
use crate::shared::places;
use std::cell::{OnceCell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// How many private facts are kept. After that the oldest that the agent noted about a finding or a
/// reference go, as in the store of files.
const MAX_OWN: usize = 200;
/// How many records of forgotten facts one private note keeps. A shared note keeps all, because a copy
/// of it elsewhere still has the facts.
const MAX_FORGOTTEN: usize = 500;
/// From how many remotes the facts of one person are taken.
const MAX_REMOTES: usize = 8;
/// How many authors whom the user does not trust are read at once.
pub const MAX_UNTRUSTED: usize = 50;
/// How many digits of a key stand behind the name of a fact of somebody else.
pub const SHORT_KEY: usize = 12;

/// Why something was not done.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Problem {
    /// Worded by chennai from what was asked for.
    #[error("{0}")]
    Plain(String),
    /// It can hold names from the repository and what a server said, so a model does not get it.
    #[error("{0}")]
    Git(Error),
}

impl From<Error> for Problem {
    fn from(error: Error) -> Self {
        match error {
            Error::Stopped(why) => Problem::Plain(why),
            other => Problem::Git(other),
        }
    }
}

impl From<String> for Problem {
    fn from(why: String) -> Self {
        Problem::Plain(why)
    }
}

impl Problem {
    /// The words for a model, which must not hold what somebody else chose.
    pub fn for_agent(&self) -> String {
        match self {
            Problem::Plain(why) => why.clone(),
            Problem::Git(_) => {
                "The git notes with the facts cannot be read or written now. The user can see why with `chennai memory list`.".into()
            }
        }
    }
}

/// Who signed a fact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Author {
    Me,
    /// Somebody else, by the name that the user gave.
    Trusted(String),
    Untrusted,
}

/// A fact and what is known about it here.
#[derive(Debug, Clone)]
pub struct Found {
    pub record: Record,
    pub author: Author,
    /// Whether it is about the commit that is checked out.
    pub applies: bool,
    /// For a private fact: whether it was shared too, and whether that says the same.
    pub shared: Option<bool>,
}

impl Found {
    pub fn payload(&self) -> &Payload {
        self.record.payload()
    }

    /// What the fact is called where it is asked for. That of somebody else never has a plain name, so
    /// that it cannot pass for one of the user.
    pub fn address(&self) -> String {
        match self.author {
            Author::Me => self.payload().name.clone(),
            _ => format!("{}@{}", self.payload().name, &self.record.key()[..SHORT_KEY]),
        }
    }
}

/// All facts of the user and of those who are trusted here.
#[derive(Debug, Default)]
pub struct View {
    pub facts: Vec<Found>,
}

impl View {
    /// The facts that count for the commit that is checked out: of several with one name and author
    /// the last one, and no shared one that the user has a private one of.
    pub fn in_force(&self) -> Vec<&Found> {
        let mut last: BTreeMap<(&str, &str), &Found> = BTreeMap::new();
        for fact in self.facts.iter().filter(|f| f.applies) {
            let kept = last.entry((fact.record.key(), &fact.payload().name)).or_insert(fact);
            if newer(&fact.record, &kept.record) {
                *kept = fact;
            }
        }
        self.facts.iter().filter(|f| last.get(&(f.record.key(), f.payload().name.as_str())).is_some_and(|l| std::ptr::eq(*l, *f))).collect()
    }

    /// The fact that `address` names: a name for one of the user, or a name and the start of a key.
    /// One that is not about this commit is found when there is no other.
    pub fn find(&self, address: &str) -> Result<&Found, String> {
        let missing = || format!("Fact '{address}' not found.");
        let (name, short) = match address.split_once('@') {
            Some((name, short)) => (name, Some(short)),
            None => (address, None),
        };
        let name = record::slug(name);
        let known: Vec<&Found> = self
            .facts
            .iter()
            .filter(|f| f.payload().name == name)
            .filter(|f| match short {
                Some(short) => f.author != Author::Me && short.len() >= SHORT_KEY && f.record.key().starts_with(short),
                None => f.author == Author::Me,
            })
            .collect();
        if known.iter().any(|f| f.record.key() != known[0].record.key()) {
            return Err(format!("'{address}' is a fact of more than one person; give more digits of the key"));
        }
        let mut best: Option<&Found> = None;
        for fact in known {
            if best.is_none_or(|b| fact.applies && !b.applies || fact.applies == b.applies && newer(&fact.record, &b.record)) {
                best = Some(fact);
            }
        }
        best.ok_or_else(missing)
    }

    /// How many facts are about other commits than the one that is checked out.
    pub fn elsewhere(&self) -> usize {
        self.facts.iter().filter(|f| !f.applies).count()
    }
}

/// Whether `one` counts before `other`, which has the same author and name. A private fact counts
/// before a shared one. The numbers go up over all facts of a name.
fn newer(one: &Record, other: &Record) -> bool {
    let order = |r: &Record| (r.payload().audience == Audience::Private, r.payload().rev, r.payload().updated.clone());
    order(one) > order(other)
}

/// What a new fact is attached to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Place {
    /// Where a fact of this name is already, or else the project.
    #[default]
    Same,
    Project,
    /// This commit, or the one that is checked out.
    Commit(Option<String>),
    Branch(String),
    Tag(String),
    /// What another fact is about.
    At(Spot),
}

/// A fact as it is given to be saved.
#[derive(Debug, Clone)]
pub struct NewFact {
    pub name: String,
    pub description: String,
    pub fact_type: FactType,
    pub grounded_by: Option<String>,
    pub confidence: Option<String>,
    /// `path` or `path:line`, from the folder of the project.
    pub refs: Vec<String>,
    pub body: String,
    pub origin: Origin,
    pub place: Place,
    /// Whether the files that the fact had before stay with it.
    pub keep_refs: bool,
}

/// What saving came to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Saved {
    /// What the fact is about now, for example `the project`.
    pub about: String,
    /// Facts that went because there were too many.
    pub evicted: usize,
    /// Whether something in it looked like a secret and was taken out.
    pub redacted: bool,
    /// Settings with which `git push` would send private facts, said when the first one is written.
    pub exposing: Vec<String>,
}

/// What became of the facts of the store of files.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Imported {
    pub taken: Vec<String>,
    /// Those that were not taken, with the reason.
    pub left: Vec<(String, String)>,
}

/// What sending came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sent {
    UpToDate,
    Sent,
    Moved,
    Rejected(String),
}

/// The own shared facts at a remote, as they were before sending.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct There {
    tip: Option<Oid>,
    records: Vec<Record>,
    /// The names of those that are not here, or that were changed later than here.
    pub ahead: Vec<String>,
    /// Why a part of it is not known.
    pub unread: Option<String>,
}

/// What fetching the facts of one author came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pulled {
    UpToDate,
    New,
    Updated,
    /// Taken although facts are gone, because the user asked for it.
    Replaced,
    /// The remote has nothing of this author, and never had as far as is known here.
    Missing,
    /// Refused: these facts, or their last changes, were there before and are not any more.
    WentBack(Vec<String>),
    Failed(Error),
}

/// The object that a fact is attached to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spot {
    scope: Scope,
    object: String,
    label: Option<String>,
}

impl Spot {
    pub fn of(draft: &Draft) -> Spot {
        Spot { scope: draft.scope, object: draft.object.clone(), label: draft.label.clone() }
    }
}

/// What a fact is about, in words. A name is in quotes, because somebody else can have chosen it.
pub fn about(draft: &Draft) -> String {
    let short = |oid: &str| oid.chars().take(8).collect::<String>();
    match (draft.scope, &draft.label) {
        (Scope::Project, _) => "the project".into(),
        (Scope::Commit, _) => format!("commit {}", short(&draft.object)),
        (Scope::Tag, Some(name)) => format!("tag {name:?}"),
        (Scope::Branch, Some(name)) => format!("branch {name:?} at {}", short(&draft.object)),
        (Scope::Tag, None) => format!("tag {}", short(&draft.object)),
        (Scope::Branch, None) => format!("a branch at {}", short(&draft.object)),
    }
}

/// What a ref says, with every line checked.
#[derive(Debug, Default)]
struct Read {
    /// The last record of each fact, those that were forgotten included.
    records: Vec<Record>,
    /// Lines and notes that were not read.
    refused: usize,
    /// Whether a later chennai wrote some of them.
    later: bool,
    /// Whether something was left out because it is too much, so that records can be missing.
    cut: bool,
}

fn read(notes: &Notes, key: &str, audience: Audience) -> Read {
    let skipped = &notes.skipped;
    let over = skipped.large + skipped.beyond;
    let mut read = Read { refused: over, cut: over > 0, ..Read::default() };
    let mut checks = Checks::default();
    let mut all = Vec::new();
    for (object, note) in &notes.notes {
        let parsed = parse_note(&String::from_utf8_lossy(note), key, audience, object.as_str(), &mut checks);
        read.refused += parsed.refused_lines;
        read.later |= parsed.refused.contains(&Refusal::Version);
        all.extend(parsed.records);
        if parsed.refused.last() == Some(&Refusal::Stopped) {
            read.refused += 1;
            read.cut = true;
            break;
        }
    }
    read.records = union(&all, &[]);
    read
}

fn held<T>(lock: &Mutex<T>) -> MutexGuard<'_, T> {
    lock.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What the refs said when they were read last, for each repository. A commit never changes.
type Commits = BTreeMap<(PathBuf, RefName), (Oid, Arc<Read>)>;
static COMMITS: Mutex<Commits> = Mutex::new(BTreeMap::new());

/// What is known about the history of a commit. To find its roots, git walks all of it.
#[derive(Default)]
struct History {
    at: Option<(PathBuf, Oid)>,
    roots: Option<Vec<String>>,
    reached: HashMap<Oid, bool>,
}
static HISTORIES: Mutex<Vec<History>> = Mutex::new(Vec::new());
const MAX_HISTORIES: usize = 8;

/// Look up or note down what is known about the history of the commit that is checked out in `repo`.
/// All projects of the process wait for each other here, so `work` starts no program.
fn history<T>(repo: &Repo, work: impl FnOnce(&mut History) -> T) -> T {
    // More of the history of a shallow clone can come, so nothing about it is remembered.
    if repo.is_shallow() {
        return work(&mut History::default());
    }
    let at = (repo.git_folder().to_path_buf(), repo.checked_out().clone());
    let mut all = held(&HISTORIES);
    let found = all.iter().position(|h| h.at.as_ref() == Some(&at)).map(|index| all.remove(index));
    if all.len() >= MAX_HISTORIES {
        all.remove(0);
    }
    all.push(found.unwrap_or(History { at: Some(at), ..History::default() }));
    let last = all.len() - 1;
    work(&mut all[last])
}

/// The facts as they were when the store was opened. What is written is seen by the next one that
/// is opened.
pub struct NoteStore {
    repo: Repo,
    signer: Signer,
    key: String,
    /// The folder of the project below the one that holds `.git`, ending in `/` or empty. Files are named
    /// from the top of the repository, so that everybody means the same ones.
    prefix: String,
    /// Those who are trusted in this project, by key and name.
    trusted: Vec<(String, String)>,
    refs: Refs,
    /// What the user should know. A model gets none of it.
    problems: RefCell<Vec<String>>,
    trust_is_damaged: bool,
    view: OnceCell<View>,
}

impl std::fmt::Debug for NoteStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NoteStore").field("repo", &self.repo).field("key", &self.key).finish()
    }
}

/// The key that signs what this user shares.
pub fn own_key() -> Option<String> {
    Signer::of_user().map(|s| s.key())
}

impl NoteStore {
    /// The facts of the project at `source_root`, or why they cannot be kept in git notes.
    pub fn open(source_root: &Path) -> Result<NoteStore, String> {
        let repo = Repo::open(source_root).map_err(|e: Unusable| e.to_string())?;
        let signer = Signer::of_user().ok_or("there is no key to sign them with")?;
        let trust = TrustFile::of_user().map_or_else(|| Ok(Trust::default()), |file| file.load());
        NoteStore::with(repo, signer, trust).map_err(|e| e.to_string())
    }

    pub(super) fn with(repo: Repo, signer: Signer, trust: Result<Trust, String>) -> Result<NoteStore, Problem> {
        let key = signer.key();
        let mut problems = Vec::new();
        let trust_is_damaged = trust.is_err();
        let trust = trust.unwrap_or_else(|why| {
            problems.push(why);
            Trust::default()
        });
        let below = places::resolved(repo.root()).strip_prefix(repo.top()).map(Path::to_path_buf).unwrap_or_default();
        let prefix = below.iter().map(|part| format!("{}/", part.to_string_lossy())).collect();
        let mut store = NoteStore {
            repo,
            signer,
            key,
            prefix,
            trusted: Vec::new(),
            refs: Refs::default(),
            problems: RefCell::new(problems),
            trust_is_damaged,
            view: OnceCell::new(),
        };
        let others: Vec<&str> = trust.list().iter().map(|t| t.key.as_str()).filter(|k| *k != store.key).collect();
        store.refs = store.repo.refs_of(&store.key, &others)?;
        for name in &store.refs.refused {
            store.note(format!("{name} leads to another ref or is a link, so it is not read"));
        }
        store.trusted = store.trusted_of(&trust);
        Ok(store)
    }

    /// Those of the list who are trusted here. The roots are only asked for when somebody is trusted in
    /// some projects and has facts here.
    fn trusted_of(&self, trust: &Trust) -> Vec<(String, String)> {
        let has_facts = |key: &str| self.refs.found.iter().any(|(name, _)| name.key() == key);
        let mut trusted = Vec::new();
        for person in trust.list().iter().filter(|p| p.key != self.key && has_facts(&p.key)) {
            let roots = if person.roots.is_some() { self.roots().unwrap_or_default() } else { Vec::new() };
            if trust.is_trusted(&person.key, &roots).is_some() {
                trusted.push((person.key.clone(), person.name.clone()));
            } else if self.repo.is_shallow() {
                self.note(format!("{} is trusted for some projects, and a shallow clone does not tell which one this is", person.name));
            }
        }
        trusted.sort_by_key(|(_, name)| name.to_lowercase());
        trusted
    }

    fn note(&self, problem: String) {
        let mut problems = self.problems.borrow_mut();
        if !problems.contains(&problem) {
            problems.push(problem);
        }
    }

    pub fn key(&self) -> &str {
        &self.key
    }

    pub fn repo(&self) -> &Repo {
        &self.repo
    }

    /// The settings with which `git push` would send private facts. When they cannot be looked at, the
    /// user is told so with the other problems.
    pub fn exposing(&self) -> Vec<String> {
        super::remote::exposing(&self.repo).unwrap_or_else(|why| {
            self.note(format!("whether a plain `git push` would send private facts is not known: {why}"));
            Vec::new()
        })
    }

    pub fn trust_is_damaged(&self) -> bool {
        self.trust_is_damaged
    }

    /// What the user should know about what was read so far.
    pub fn problems(&self) -> Vec<String> {
        self.problems.borrow().clone()
    }

    /// The files of the project, to compare them with what a fact was about.
    pub fn files(&self) -> Option<Files> {
        Files::of(self.repo.top())
    }

    /// A file of a fact, as it is named from the folder of the project. With `/` before it, it is named
    /// from the top of the repository, because it is outside of that folder.
    pub fn place_of(&self, file: &FileRef) -> String {
        let path = file.path.strip_prefix(&self.prefix).map_or_else(|| format!("/{}", file.path), str::to_string);
        file.line.map_or_else(|| path.clone(), |line| format!("{path}:{line}"))
    }

    /// The root commits of the history, and `None` where they are not known.
    pub fn roots(&self) -> Option<Vec<String>> {
        if self.repo.is_shallow() {
            return None;
        }
        if let Some(known) = history(&self.repo, |history| history.roots.clone()) {
            return Some(known);
        }
        match self.repo.root_commits() {
            Ok(roots) => {
                let roots: Option<Vec<String>> = roots.map(|all| all.iter().map(Oid::to_string).collect());
                history(&self.repo, |history| history.roots.clone_from(&roots));
                roots
            }
            Err(why) => {
                self.note(format!("the first commit of the project was not found: {why}"));
                None
            }
        }
    }

    /// Whether each of `records` is about the commit that is checked out.
    fn applying(&self, records: &[&Record]) -> Vec<bool> {
        let empty = self.repo.empty_tree();
        let of_project = |r: &Record| r.payload().scope == Scope::Project;
        let roots = if records.iter().any(|r| of_project(r)) { self.roots() } else { None };
        let object = |r: &Record| Oid::parse(&r.payload().object).filter(|o| *o != empty);
        let asked: BTreeSet<Oid> = records.iter().filter(|r| !of_project(r)).filter_map(|r| object(r)).collect();
        let mut reached: HashMap<Oid, bool> = history(&self.repo, |history| {
            asked.iter().filter_map(|o| Some((o.clone(), *history.reached.get(o)?))).collect()
        });
        let new: BTreeSet<Oid> = asked.into_iter().filter(|o| !reached.contains_key(o)).collect();
        match self.repo.ancestors_of_head(&new) {
            Ok(found) => {
                let new: Vec<(Oid, bool)> = new.into_iter().map(|o| (o.clone(), found.contains(&o))).collect();
                history(&self.repo, |history| history.reached.extend(new.iter().cloned()));
                reached.extend(new);
            }
            Err(why) => self.note(format!("which facts are about this commit is not known: {why}")),
        }
        let applies = |r: &&Record| match of_project(r) {
            true => {
                r.payload().object == empty.as_str()
                    && roots.as_ref().is_some_and(|roots| is_project(&r.payload().root, roots))
            }
            false => object(r).is_some_and(|o| reached.get(&o) == Some(&true)),
        };
        records.iter().map(applies).collect()
    }

    /// What the ref `name` says at `tip`, from memory when it was read before.
    fn read_ref(&self, name: &RefName, tip: &Oid, audience: Audience) -> Result<Arc<Read>, Error> {
        let place = (self.repo.git_folder().to_path_buf(), name.clone());
        if let Some((_, read)) = held(&COMMITS).get(&place).filter(|(at, _)| at == tip) {
            return Ok(read.clone());
        }
        let read = Arc::new(read(&self.repo.read_commit(tip)?, name.key(), audience));
        held(&COMMITS).insert(place, (tip.clone(), read.clone()));
        Ok(read)
    }

    /// The own records of a kind, those of forgotten facts included.
    pub fn own(&self, audience: Audience) -> Result<Vec<Record>, Problem> {
        Ok(self.own_read(audience)?.records.clone())
    }

    fn own_read(&self, audience: Audience) -> Result<Arc<Read>, Problem> {
        let name = self.own_ref(audience)?;
        let Some((_, tip)) = self.refs.found.iter().find(|(n, _)| *n == name) else { return Ok(Arc::default()) };
        let read = self.read_ref(&name, tip, audience)?;
        if read.refused > 0 {
            self.note(format!("{} line(s) or notes of {name} were not read, because they are not signed by you, too large or of a later chennai", read.refused));
        }
        Ok(read)
    }

    fn own_ref(&self, audience: Audience) -> Result<RefName, Error> {
        match audience {
            Audience::Private => RefName::private(&self.key),
            Audience::Shared => RefName::shared(&self.key),
        }
    }

    /// All facts of the user and of those who are trusted here.
    pub fn view(&self) -> Result<&View, Problem> {
        if self.view.get().is_none() {
            let view = self.look()?;
            let _ = self.view.set(view);
        }
        Ok(self.view.get_or_init(View::default))
    }

    fn look(&self) -> Result<View, Problem> {
        let private = current(&self.own(Audience::Private)?);
        let shared = current(&self.own(Audience::Shared)?);
        let mut all: Vec<(Record, Author)> = private.iter().chain(&shared).map(|r| (r.clone(), Author::Me)).collect();
        for (key, name) in &self.trusted {
            let records = self.records_of(key);
            all.extend(current(&records).into_iter().map(|r| (r, Author::Trusted(name.clone()))));
        }
        let mut facts = self.found(all);
        for fact in facts.iter_mut().filter(|f| f.author == Author::Me && f.payload().audience == Audience::Private) {
            let mut others = shared.iter().filter(|r| r.payload().name == fact.payload().name).peekable();
            fact.shared = others.peek().is_some().then(|| others.any(|r| says_the_same(r.payload(), fact.payload())));
        }
        if self.repo.is_shallow() {
            let lost = facts.iter().filter(|f| f.payload().scope == Scope::Project).count();
            if lost > 0 {
                self.note(format!("{lost} fact(s) about the whole project are not used, because a shallow clone does not tell which project this is; `git fetch --unshallow` helps"));
            }
        }
        Ok(View { facts })
    }

    /// The facts with what is known about them, those of the user first, each author by name.
    fn found(&self, mut all: Vec<(Record, Author)>) -> Vec<Found> {
        all.sort_by_cached_key(|(record, author)| {
            let person = match author {
                Author::Me => (0, String::new()),
                Author::Trusted(name) => (1, name.to_lowercase()),
                Author::Untrusted => (2, String::new()),
            };
            (person, record.key().to_string(), record.payload().name.clone())
        });
        let applies = self.applying(&all.iter().map(|(r, _)| r).collect::<Vec<_>>());
        all.into_iter().zip(applies).map(|((record, author), applies)| Found { record, author, applies, shared: None }).collect()
    }

    /// The records of somebody else, from every remote that they were fetched from.
    fn records_of(&self, key: &str) -> Vec<Record> {
        let mut records = Vec::new();
        for (name, tip) in self.refs.found.iter().filter(|(name, _)| name.key() == key).take(MAX_REMOTES) {
            match self.read_ref(name, tip, Audience::Shared) {
                Ok(read) => records = union(&records, &read.records),
                Err(why) => self.note(format!("{name} cannot be read: {why}")),
            }
        }
        records
    }

    /// The facts of people whom the user does not trust here, for the eyes of the user only, and how
    /// many authors were left out. With `only`, those of this key.
    pub fn untrusted(&self, only: Option<&str>) -> Result<(Vec<Found>, usize), Problem> {
        let mut authors: BTreeMap<String, Vec<(RefName, Oid)>> = BTreeMap::new();
        for (name, tip) in self.repo.list_fetched()? {
            let known = name.key() == self.key || self.trusted.iter().any(|(key, _)| key == name.key());
            if !known && record::is_key(name.key()) && only.is_none_or(|key| key == name.key()) {
                authors.entry(name.key().to_string()).or_default().push((name, tip));
            }
        }
        let beyond = authors.len().saturating_sub(MAX_UNTRUSTED);
        let mut all = Vec::new();
        for (key, refs) in authors.into_iter().take(MAX_UNTRUSTED) {
            let mut records = Vec::new();
            for (name, tip) in refs.iter().take(MAX_REMOTES) {
                if self.repo.refuse_links_of(name).is_err() {
                    continue;
                }
                // Not remembered, since others decide how much it is.
                match self.repo.read_commit(tip) {
                    Ok(notes) => records = union(&records, &read(&notes, &key, Audience::Shared).records),
                    Err(why) => self.note(format!("{name} cannot be read: {why}")),
                }
            }
            all.extend(current(&records).into_iter().map(|r| (r, Author::Untrusted)));
        }
        Ok((self.found(all), beyond))
    }

    /// The keys of everybody whose facts were fetched.
    pub fn fetched(&self) -> Result<BTreeSet<String>, Problem> {
        Ok(self.repo.list_fetched()?.into_iter().map(|(name, _)| name.key().to_string()).filter(|key| record::is_key(key)).collect())
    }

    /// The keys that are trusted for the project of this repository, whether they have facts here or not.
    pub fn trusted_here(&self, trust: &Trust) -> Vec<(String, String)> {
        let roots = self.roots().unwrap_or_default();
        let named = trust.list().iter().filter(|p| p.key != self.key);
        named.filter(|p| trust.is_trusted(&p.key, &roots).is_some()).map(|p| (p.key.clone(), p.name.clone())).collect()
    }

    // -----------------------------------------------------------------------
    // Writing
    // -----------------------------------------------------------------------

    /// Add the records that `edit` makes of the own ones to a ref, or with `afresh` write all of it
    /// again without what is out of date.
    ///
    /// Nothing is written when a part of the ref could not be read, because a later change could be in
    /// it. Lines that are no records stay in the notes as they are, those of a later chennai among
    /// them. Only writing afresh drops them, and keeps those of a later chennai even then.
    fn change(
        &self,
        audience: Audience,
        afresh: bool,
        mut edit: impl FnMut(&[Record]) -> Result<Vec<Record>, String>,
    ) -> Result<bool, Problem> {
        let name = self.own_ref(audience)?;
        let unread = || {
            Err(format!(
                "a part of {name} cannot be read, so nothing is written to it. Look at it with `git log -p {name}`; \
                 `git update-ref -d {name}` starts anew"
            ))
        };
        let work = |old: &Notes| -> Result<NoteMap, String> {
            if old.skipped.large + old.skipped.beyond > 0 {
                return unread();
            }
            let mut checks = Checks::default();
            let mut there: BTreeMap<&Oid, Vec<Record>> = BTreeMap::new();
            for (object, note) in &old.notes {
                let parsed = parse_note(&String::from_utf8_lossy(note), &self.key, audience, object.as_str(), &mut checks);
                if parsed.refused.last() == Some(&Refusal::Stopped) || note.len() > record::MAX_NOTE {
                    return unread();
                }
                there.insert(object, parsed.records);
            }
            let all = union(&there.values().flatten().cloned().collect::<Vec<_>>(), &[]);
            let new = edit(&all)?;
            let touched: BTreeSet<Oid> = match afresh {
                true => old.notes.keys().cloned().collect(),
                false => new.iter().filter_map(|r| Oid::parse(&r.payload().object)).collect(),
            };
            let mut notes = old.notes.clone();
            for object in touched {
                let before = there.get(&object).map(Vec::as_slice).unwrap_or_default();
                let added: Vec<Record> = new.iter().filter(|r| r.payload().object == object.as_str()).cloned().collect();
                let mut records = purged(&union(before, &added));
                if audience == Audience::Private {
                    drop_oldest_forgotten(&mut records);
                }
                let mut note: Vec<u8> = records.iter().flat_map(|r| format!("{}\n", r.line()).into_bytes()).collect();
                let raw = old.notes.get(&object).map(Vec::as_slice).unwrap_or_default();
                for line in other_lines(raw, before) {
                    if !afresh || self.is_later(line, audience, &object) {
                        note.extend_from_slice(line);
                        note.push(b'\n');
                    }
                }
                match note.is_empty() {
                    true => notes.remove(&object),
                    false => notes.insert(object, note),
                };
            }
            Ok(notes)
        };
        let written = if afresh { self.repo.purge(&name, work)? } else { self.repo.update(&name, work)? };
        Ok(written.changed)
    }

    /// Whether a later chennai wrote this line.
    fn is_later(&self, line: &[u8], audience: Audience, object: &Oid) -> bool {
        let parsed = parse_note(&String::from_utf8_lossy(line), &self.key, audience, object.as_str(), &mut Checks::default());
        parsed.refused.contains(&Refusal::Version)
    }

    /// Sign a fact, and read it back as others will.
    fn sign(&self, draft: Draft) -> Result<Record, String> {
        let payload = Payload::new(draft)?;
        let line = self.signer.sign(&payload)?;
        let parsed = parse_note(&line, &self.key, payload.audience, &payload.object, &mut Checks::default());
        parsed.records.into_iter().next().ok_or_else(|| "the fact cannot be read back".into())
    }

    fn spot(&self, place: &Place) -> Result<Option<Spot>, Problem> {
        let shallow = "a shallow clone does not tell which project this is, so a fact can only be about a commit, a tag or a branch here";
        let missing = |what: &str, name: &str| Problem::Plain(format!("there is no {what} '{name}'"));
        let (scope, anchor, label) = match place {
            Place::Same => return Ok(None),
            Place::At(spot) => return Ok(Some(spot.clone())),
            Place::Project if self.repo.is_shallow() => return Err(Problem::Plain(shallow.into())),
            Place::Project => {
                return Ok(Some(Spot { scope: Scope::Project, object: self.repo.empty_tree().to_string(), label: None }));
            }
            Place::Commit(None) => {
                return Ok(Some(Spot { scope: Scope::Commit, object: self.repo.checked_out().to_string(), label: None }));
            }
            Place::Commit(Some(rev)) => (Scope::Commit, self.repo.resolve_commit(rev)?.ok_or_else(|| missing("commit", rev))?, None),
            Place::Branch(name) => {
                (Scope::Branch, self.repo.resolve_branch(name)?.ok_or_else(|| missing("branch", name))?, Some(name.clone()))
            }
            Place::Tag(name) => (Scope::Tag, self.repo.resolve_tag(name)?.ok_or_else(|| missing("tag", name))?, Some(name.clone())),
        };
        Ok(Some(Spot { scope, object: anchor.object.to_string(), label }))
    }

    /// `path` or `path:line`, as [`Self::place_of`] writes it or with the full path of the project, as
    /// the file from the top of the repository.
    fn file(&self, files: &mut Option<Files>, text: &str) -> Option<FileRef> {
        let own = self.repo.root().to_string_lossy();
        let inside = |rest: &&str| rest.starts_with(['/', '\\']);
        let text = text.trim();
        let text = text.strip_prefix(own.as_ref()).filter(inside).map_or(text, |rest| &rest[1..]);
        let (path, line) = text.split_once(':').unwrap_or((text, ""));
        let line: String = line.chars().take_while(char::is_ascii_digit).collect();
        let path = match path.strip_prefix('/') {
            Some(from_top) => from_top.to_string(),
            None => format!("{}{}", self.prefix, path.strip_prefix("./").unwrap_or(path)),
        };
        let line = line.parse().ok();
        let known = files.as_mut().map(|files| files.reference(&path, line));
        (!text.is_empty()).then(|| known.unwrap_or(FileRef { path, line, sha256: None }))
    }

    /// Save a private fact, or change the one of that name.
    pub fn save(&self, fact: NewFact) -> Result<Saved, Problem> {
        check_name(&fact.name)?;
        let name = record::slug(&fact.name);
        let spot = self.spot(&fact.place)?;
        let private = self.own_ref(Audience::Private)?;
        let first = !self.refs.found.iter().any(|(name, _)| *name == private);
        let roots = self.roots().unwrap_or_default();
        let mut files = self.files();
        let refs: Vec<FileRef> = fact.refs.iter().filter_map(|r| self.file(&mut files, r)).collect();
        let mut saved = Saved::default();
        self.change(Audience::Private, false, |own| {
            let held = current(own);
            let same: Vec<&Record> = held.iter().filter(|r| r.payload().name == name).collect();
            let same: Vec<&Record> = match &spot {
                Some(spot) => same.into_iter().filter(|r| r.payload().object == spot.object).collect(),
                None => same.iter().zip(self.applying(&same)).filter(|(_, applies)| *applies).map(|(r, _)| *r).collect(),
            };
            let mut old: Option<&Record> = None;
            for record in same {
                if old.is_none_or(|old| newer(record, old)) {
                    old = Some(record);
                }
            }
            let spot = match (&spot, old) {
                (Some(spot), _) => spot.clone(),
                (None, Some(old)) => Spot::of(old.payload()),
                (None, None) => {
                    let place = if self.repo.is_shallow() { Place::Commit(None) } else { Place::Project };
                    self.spot(&place).map_err(|e| e.to_string())?.ok_or("there is nothing to attach the fact to")?
                }
            };
            // They are compared with the files as they are now, since the fact is said again now.
            let mut all = refs.clone();
            for file in old.filter(|_| fact.keep_refs).map(|r| r.payload().refs.as_slice()).unwrap_or_default() {
                if !all.iter().any(|f| (&f.path, f.line) == (&file.path, file.line)) {
                    all.extend(files.as_mut().map(|files| files.reference(&file.path, file.line)));
                }
            }
            all.truncate(record::MAX_REFS.max(refs.len()));
            let draft = Draft {
                v: record::VERSION,
                rev: next_rev(own, &name),
                op: Op::Set,
                audience: Audience::Private,
                scope: spot.scope,
                label: spot.label,
                object: spot.object,
                root: roots.clone(),
                commit: self.repo.checked_out().to_string(),
                name: name.clone(),
                description: fact.description.clone(),
                fact_type: fact.fact_type,
                grounded_by: fact.grounded_by.clone(),
                confidence: fact.confidence.clone(),
                origin: fact.origin,
                refs: all,
                created: old.map_or_else(now, |old| old.payload().created.clone()),
                updated: now(),
                body: fact.body.clone(),
            };
            let record = self.sign(draft)?;
            let mark = "***redacted***";
            let count = |text: &str| text.matches(mark).count();
            saved = Saved {
                about: about(record.payload()),
                redacted: count(&record.payload().body) + count(&record.payload().description) > count(&fact.body) + count(&fact.description),
                ..Saved::default()
            };
            let (more, evicted) = self.evict(own, &record)?;
            saved.evicted = evicted;
            Ok([vec![record], more].concat())
        })?;
        if first {
            saved.exposing = super::remote::exposing(&self.repo).unwrap_or_default();
        }
        Ok(saved)
    }

    /// The records that forget the oldest facts of the agent, when there are too many with `new`.
    fn evict(&self, own: &[Record], new: &Record) -> Result<(Vec<Record>, usize), String> {
        let held = current(&union(own, std::slice::from_ref(new)));
        let over = held.len().saturating_sub(MAX_OWN);
        let goes = |r: &&Record| {
            let kind = matches!(r.payload().fact_type, FactType::Finding | FactType::Reference);
            kind && r.payload().origin == Origin::Agent && r.line() != new.line()
        };
        let mut old: Vec<&Record> = held.iter().filter(goes).collect();
        old.sort_by(|a, b| a.payload().updated.cmp(&b.payload().updated));
        let gone: Vec<Record> = old.into_iter().take(over).map(|r| self.forgotten(own, r)).collect::<Result<_, _>>()?;
        let count = gone.len();
        Ok((gone, count))
    }

    /// The record that forgets `record`.
    fn forgotten(&self, own: &[Record], record: &Record) -> Result<Record, String> {
        let rev = next_rev(own, &record.payload().name);
        self.sign(Draft { op: Op::Forget, rev, updated: now(), ..Draft::clone(record.payload()) })
    }

    /// Forget every own fact of this name and kind. Returns how many there were.
    pub fn forget(&self, name: &str, audience: Audience) -> Result<usize, Problem> {
        check_name(name)?;
        let name = record::slug(name);
        let mut count = 0;
        self.change(audience, false, |own| {
            let gone = current(own).iter().filter(|r| r.payload().name == name).map(|r| self.forgotten(own, r)).collect::<Result<Vec<_>, _>>()?;
            count = gone.len();
            Ok(gone)
        })?;
        Ok(count)
    }

    /// Lower the confidence of the private facts of which no file is left. Returns how many.
    pub fn prune(&self) -> Result<usize, Problem> {
        let gone = |r: &Record| {
            let refs = &r.payload().refs;
            !refs.is_empty() && refs.iter().all(|f| !self.repo.top().join(&f.path).exists())
        };
        let mut count = 0;
        self.change(Audience::Private, false, |own| {
            let held = current(own);
            let held: Vec<&Record> = held.iter().filter(|r| r.payload().confidence.as_deref() != Some("low") && gone(r)).collect();
            let mut new = Vec::new();
            for (record, _) in held.iter().zip(self.applying(&held)).filter(|(_, applies)| *applies) {
                let mut draft = Draft::clone(record.payload());
                draft.rev = next_rev(own, &draft.name);
                (draft.confidence, draft.updated) = (Some("low".into()), now());
                new.push(self.sign(draft)?);
            }
            count = new.len();
            Ok(new)
        })?;
        Ok(count)
    }

    /// Write the ref of the private or shared facts again, without the text of what was forgotten.
    /// `false` when there is none.
    pub fn purge(&self, audience: Audience) -> Result<bool, Problem> {
        self.change(audience, true, |_| Ok(Vec::new()))
    }

    /// Take over the facts of the store of files that are not here yet.
    pub fn import(&self, files: &FactStore) -> Result<Imported, Problem> {
        let spot = self.spot(&if self.repo.is_shallow() { Place::Commit(None) } else { Place::Project })?;
        let spot = spot.ok_or_else(|| Problem::Plain("there is nothing to attach the facts to".into()))?;
        let facts: Vec<Fact> = files.list().iter().filter_map(|meta| files.load(&meta.name)).collect();
        let roots = self.roots().unwrap_or_default();
        let commits: Vec<String> = facts.iter().map(|f| self.commit_of(f.commit.as_deref())).collect();
        let Imported { mut taken, mut left } = Imported::default();
        self.change(Audience::Private, false, |own| {
            Imported { taken, left } = Imported::default();
            let held = current(own);
            let mut new: Vec<Record> = Vec::new();
            for (fact, commit) in facts.iter().zip(&commits) {
                let name = record::slug(&fact.name);
                if held.iter().chain(&new).any(|r| r.payload().name == name) {
                    left.push((name, "there is a fact of this name already".into()));
                    continue;
                }
                let day = |day: &str| Some(format!("{day}T00:00:00Z")).filter(|t| record::is_time(t)).unwrap_or_else(now);
                let by_user = fact.grounded_by.as_deref() == Some("user");
                let mut nothing = None;
                let refs = fact.source_refs.iter().filter_map(|r| self.file(&mut nothing, r)).collect();
                let draft = Draft {
                    v: record::VERSION,
                    rev: next_rev(own, &name),
                    op: Op::Set,
                    audience: Audience::Private,
                    scope: spot.scope,
                    label: None,
                    object: spot.object.clone(),
                    root: roots.clone(),
                    commit: commit.clone(),
                    name: name.clone(),
                    description: description_of_file(fact),
                    fact_type: fact.fact_type,
                    grounded_by: fact.grounded_by.clone(),
                    confidence: fact.confidence.clone(),
                    origin: if by_user { Origin::User } else { Origin::Agent },
                    // How the files were then is not known.
                    refs,
                    created: day(&fact.created),
                    updated: day(&fact.updated),
                    body: fact.body.clone(),
                };
                match self.sign(draft) {
                    Ok(record) => {
                        taken.push(name);
                        new.push(record);
                    }
                    Err(why) => left.push((name, why)),
                }
            }
            Ok(new)
        })?;
        Ok(Imported { taken, left })
    }

    /// The full id of a commit that the store of files has the start of, or else the one checked out.
    fn commit_of(&self, short: Option<&str>) -> String {
        let hex = |s: &&str| s.len() >= 7 && s.bytes().all(|b| b.is_ascii_hexdigit());
        let found = short.filter(hex).and_then(|s| self.repo.resolve_commit(s).ok().flatten());
        found.map_or_else(|| self.repo.checked_out().to_string(), |anchor| anchor.commit.to_string())
    }

    // -----------------------------------------------------------------------
    // Sharing
    // -----------------------------------------------------------------------

    /// Sign private facts again as shared ones, just as they were shown to the user. Returns how many
    /// are new or say something else than before.
    pub fn share(&self, facts: &[Record]) -> Result<usize, Problem> {
        let mut count = 0;
        self.change(Audience::Shared, false, |shared| {
            let held = current(shared);
            let mut new = Vec::new();
            for fact in facts {
                let there = |r: &&Record| r.payload().name == fact.payload().name && r.payload().object == fact.payload().object;
                if held.iter().find(there).is_some_and(|r| says_the_same(r.payload(), fact.payload())) {
                    continue;
                }
                let mut draft = Draft::clone(fact.payload());
                (draft.audience, draft.rev, draft.updated) = (Audience::Shared, next_rev(shared, &draft.name), now());
                new.push(self.sign(draft)?);
            }
            count = new.len();
            Ok(new)
        })?;
        Ok(count)
    }

    /// Whether all of the own shared ref was read, so that it can be sent.
    pub fn can_send(&self) -> Result<(), Problem> {
        match self.own_read(Audience::Shared)?.later {
            true => Err(Problem::Plain("a later chennai wrote some of the shared facts; use it to send them".into())),
            false => Ok(()),
        }
    }

    /// What was sent to `remote` last, or fetched from there.
    pub fn sent_before(&self, remote: &str) -> Result<Vec<Record>, Problem> {
        let name = RefName::remote(remote, &self.key)?;
        match self.repo.tip(&name)? {
            Some(tip) => Ok(self.read_ref(&name, &tip, Audience::Shared)?.records.clone()),
            None => Ok(Vec::new()),
        }
    }

    /// Look at the own facts at the remote, to compare them with `shared`, all own shared records.
    pub fn look_there(&self, remote: &Remote, shared: &[Record]) -> Result<There, Problem> {
        let there = remote.look(&self.repo, &self.key)?;
        let read = match there.notes {
            Ok(notes) => read(&notes, &self.key, Audience::Shared),
            Err(why) => return Ok(There { tip: there.tip, unread: Some(why.to_string()), ..There::default() }),
        };
        let unread = match (read.later, read.cut) {
            (true, _) => Some("a later chennai wrote some of them".to_string()),
            (_, true) => Some("there is more than is read".to_string()),
            _ => None,
        };
        // What others put there in the name of the user is no reason to wait.
        let ahead = union(shared, &read.records).into_iter().filter(|r| !shared.contains(r));
        let ahead: BTreeSet<String> = ahead.map(|r| r.payload().name.clone()).collect();
        Ok(There { tip: there.tip, records: read.records, ahead: ahead.into_iter().collect(), unread })
    }

    /// Send `shared` as the user was shown them, in the place of what is `there`. The user has agreed to
    /// lose what is ahead or unread there. Only these lines can go out, and nothing of the repository.
    pub fn push(&self, remote: &Remote, shared: &[Record], there: &There) -> Result<Sent, Problem> {
        self.can_send()?;
        // Nobody has to be told to forget what was never sent.
        let before = self.sent_before(remote.name())?;
        let known = |r: &Record| there.records.iter().chain(&before).any(|o| place(o) == place(r));
        let records: Vec<Record> = shared.iter().filter(|r| r.payload().op == Op::Set || known(r)).cloned().collect();
        let notes = notes_of(&records);
        let sent = match remote.push(&self.repo, &self.key, &notes, there.tip.as_ref())? {
            Pushed::UpToDate => Sent::UpToDate,
            Pushed::Sent => Sent::Sent,
            Pushed::Moved => return Ok(Sent::Moved),
            Pushed::Rejected(why) => return Ok(Sent::Rejected(why)),
        };
        let name = RefName::remote(remote.name(), &self.key)?;
        self.repo.keep(&name, self.repo.tip(&name)?.as_ref(), &notes)?;
        Ok(sent)
    }

    /// Fetch the facts of `keys` that `there` has. What is not signed by its author stays away, and so
    /// does a state in which something is missing that was there before, unless the key is in `accept`:
    /// whoever can write to the remote could bring back what was forgotten.
    pub fn pull(&self, remote: &Remote, there: &Authors, keys: &BTreeSet<String>, accept: &BTreeSet<String>) -> Vec<(String, Pulled)> {
        let mut results = BTreeMap::new();
        let mut wanted = Vec::new();
        for key in keys {
            let tip = RefName::remote(remote.name(), key).and_then(|name| self.repo.tip(&name));
            let at = there.found.iter().find(|(found, _)| found == key).map(|(_, tip)| tip);
            match (tip, at) {
                (Err(why), _) => drop(results.insert(key.clone(), Pulled::Failed(why))),
                (Ok(Some(here)), Some(there)) if here == *there => drop(results.insert(key.clone(), Pulled::UpToDate)),
                (Ok(None), None) => drop(results.insert(key.clone(), Pulled::Missing)),
                // The own ones are sent again with the next push.
                (Ok(_), None) if *key == self.key => drop(results.insert(key.clone(), Pulled::Missing)),
                (Ok(tip), None) => {
                    let taken = self.take(remote, key, tip.as_ref(), &Notes::default(), accept.contains(key));
                    results.insert(key.clone(), taken.unwrap_or_else(Pulled::Failed));
                }
                (Ok(tip), Some(_)) => wanted.push((key, tip)),
            }
        }
        let asked: Vec<&str> = wanted.iter().map(|(key, _)| key.as_str()).collect();
        for ((key, tip), notes) in wanted.iter().zip(remote.fetch(&self.repo, &asked)) {
            let taken = notes.and_then(|notes| self.take(remote, key, tip.as_ref(), &notes, accept.contains(*key)));
            results.insert((*key).clone(), taken.unwrap_or_else(Pulled::Failed));
        }
        results.into_iter().collect()
    }

    /// Keep what the remote has of `key` now, when nothing that was known is missing in it.
    fn take(&self, remote: &Remote, key: &str, tip: Option<&Oid>, notes: &Notes, accept: bool) -> Result<Pulled, Error> {
        let name = RefName::remote(remote.name(), key)?;
        let known = match tip.map(|tip| self.repo.read_commit(tip)).transpose() {
            Ok(notes) => notes.map(|notes| read(&notes, key, Audience::Shared).records).unwrap_or_default(),
            // What cannot be read cannot be compared, and is only given up on request.
            Err(_) if accept => Vec::new(),
            Err(why) => return Err(why),
        };
        let new = read(notes, key, Audience::Shared);
        if new.later {
            self.note(format!("a later chennai wrote some of the facts of {key} at {}, which are not read", remote.name()));
        }
        let is_there = |old: &Record| new.records.iter().any(|r| place(r) == place(old) && r.payload().rev >= old.payload().rev);
        let gone: BTreeSet<String> = known.iter().filter(|old| !is_there(old)).map(|r| r.payload().name.clone()).collect();
        if !gone.is_empty() && !accept {
            return Ok(Pulled::WentBack(gone.into_iter().collect()));
        }
        if tip.is_none() && new.records.is_empty() {
            return Ok(Pulled::Missing);
        }
        let kept = self.repo.keep(&name, tip, &notes_of(&new.records))?;
        Ok(match tip {
            None => Pulled::New,
            Some(old) if *old == kept => Pulled::UpToDate,
            Some(_) if gone.is_empty() => Pulled::Updated,
            Some(_) => Pulled::Replaced,
        })
    }

    /// Take in what was fetched of the own shared facts, which another machine of the user sent.
    /// Returns whether there was anything new.
    pub fn take_own(&self, remote: &str) -> Result<bool, Problem> {
        let theirs = self.sent_before(remote)?;
        self.change(Audience::Shared, false, |own| {
            let all = union(own, &theirs);
            Ok(all.into_iter().filter(|r| !own.iter().any(|o| o.line() == r.line())).collect())
        })
    }
}

/// What a record is about: one can only follow another of the same.
fn place(record: &Record) -> (&str, &str) {
    (&record.payload().object, &record.payload().name)
}

/// The notes with the lines of these records and nothing else.
fn notes_of(records: &[Record]) -> NoteMap {
    let mut notes = NoteMap::new();
    for record in records {
        if let Some(object) = Oid::parse(&record.payload().object) {
            notes.entry(object).or_default().extend(format!("{}\n", record.line()).bytes());
        }
    }
    notes
}

/// The description of a fact in a file. `:memory save` cuts the text off for it, perhaps in a secret,
/// so such a one is made again.
fn description_of_file(fact: &Fact) -> String {
    let given = record::clean_line(&fact.description);
    let cut = record::clean_line(&fact.body.chars().take(80).collect::<String>());
    if given == cut { super::command::description_of(&fact.body) } else { given }
}

/// Whether two facts tell a reader the same, whatever their numbers and times.
fn says_the_same(one: &Draft, other: &Draft) -> bool {
    let plain = |d: &Draft| Draft { rev: 1, audience: Audience::Private, created: String::new(), updated: String::new(), ..d.clone() };
    plain(one) == plain(other)
}

/// The names that the store of files takes, without the sign for a fact of somebody else.
fn check_name(name: &str) -> Result<(), Problem> {
    if name.contains('@') {
        return Err(Problem::Plain("a name with '@' is a fact of somebody else, which only they can change".into()));
    }
    FactStore::validate_name(name).map_err(Problem::Plain)
}

/// The lines of a note that are none of `records`.
fn other_lines<'a>(note: &'a [u8], records: &[Record]) -> Vec<&'a [u8]> {
    let known: HashSet<&[u8]> = records.iter().map(|r| r.line().as_bytes()).collect();
    let mut seen = HashSet::new();
    note.split(|b| *b == b'\n').filter(|line| !line.is_empty() && !known.contains(line) && seen.insert(*line)).collect()
}

fn drop_oldest_forgotten(records: &mut Vec<Record>) {
    let mut times: Vec<String> = records.iter().filter(|r| r.payload().op == Op::Forget).map(|r| r.payload().updated.clone()).collect();
    if times.len() > MAX_FORGOTTEN {
        times.sort();
        let first = times[times.len() - MAX_FORGOTTEN].clone();
        records.retain(|r| r.payload().op == Op::Set || r.payload().updated >= first);
    }
}

#[cfg(test)]
mod tests;
