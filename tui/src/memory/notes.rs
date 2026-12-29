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
use crate::agent::shell::git_text;
use crate::shared::places;
use std::cell::{OnceCell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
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
    /// How many facts of this name and author count here, when it is one of several.
    pub one_of: Option<usize>,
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
    /// those of [`strongest`], and no shared one that the user has a private one of.
    pub fn in_force(&self) -> Vec<&Found> {
        let groups = groups(&self.facts).map(|group| group.iter().filter(|f| f.applies).collect::<Vec<_>>());
        groups.flat_map(|group| in_force_of(&group)).collect()
    }

    /// The facts that `address` names: a name for one of the user, or a name and the start of a key.
    /// One that is not about this commit is found when there is no other. There is more than one only
    /// where histories came together and nothing tells which of their facts counts.
    pub fn find_all(&self, address: &str) -> Result<Vec<&Found>, String> {
        let (name, short) = match address.split_once('@') {
            Some((name, short)) => (name, Some(short)),
            None => (address, None),
        };
        let name = record::name_of(name);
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
        match in_force_of(&known) {
            found if found.is_empty() => Err(format!("Fact '{address}' not found.")),
            found => Ok(found),
        }
    }

    /// The one fact that `address` names.
    pub fn find(&self, address: &str) -> Result<&Found, String> {
        match self.find_all(address)?.as_slice() {
            [fact] => Ok(fact),
            several => Err(format!(
                "there are {} facts '{address}', from histories that came together here, and none counts before the others. \
                 `chennai memory show {address}` shows them, and `chennai memory save {address}` puts one in their place",
                several.len()
            )),
        }
    }
}

/// `facts`, which are sorted, by author and name.
fn groups(facts: &[Found]) -> impl Iterator<Item = &[Found]> {
    facts.chunk_by(|a, b| (a.record.key(), &a.payload().name) == (b.record.key(), &b.payload().name))
}

/// Those that count of the facts of one name and author, before all others those about this commit.
pub fn in_force_of<'a>(facts: &[&'a Found]) -> Vec<&'a Found> {
    let here = facts.iter().any(|f| f.applies);
    let facts: Vec<&Found> = facts.iter().copied().filter(|f| f.applies == here).collect();
    strongest(&facts.iter().map(|f| &f.record).collect::<Vec<_>>()).into_iter().map(|at| facts[at]).collect()
}

/// Which of `records`, all of one name and author, count.
///
/// Each history has its own fact about the project. Where histories came together, the one that was
/// saved for more of them counts, and only then the last one. When neither history is a part of the
/// other, nothing tells which is right, so all of them are given.
fn strongest(records: &[&Record]) -> Vec<usize> {
    let mut last: BTreeMap<&[String], usize> = BTreeMap::new();
    let mut other: Option<usize> = None;
    for (at, record) in records.iter().enumerate() {
        let is_last = |kept: usize| newer(record, records[kept]);
        if record.payload().scope != Scope::Project {
            other = other.filter(|kept| !is_last(*kept)).or(Some(at));
        } else if last.get(record.payload().root.as_slice()).is_none_or(|kept| is_last(*kept)) {
            last.insert(&record.payload().root, at);
        }
    }
    let inside = |one: &[String], all: &[String]| one.len() < all.len() && one.iter().all(|root| all.contains(root));
    let mut wide: Vec<usize> = last.iter().filter(|(root, _)| !last.keys().any(|all| inside(root, all))).map(|(_, at)| *at).collect();
    wide.sort_unstable();
    match other {
        Some(other) if wide.iter().all(|at| newer(records[other], records[*at])) => vec![other],
        _ => wide,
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
    /// `path` or `path:line`, from the folder of the project, or with `:/` from the top of the
    /// repository.
    pub refs: Vec<String>,
    pub body: String,
    pub origin: Origin,
    pub place: Place,
    /// Whether the files that the fact had before stay with it.
    pub keep_refs: bool,
    /// Whether the agent does this, which may not change what the user worded.
    pub by_agent: bool,
}

/// What saving came to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Saved {
    /// The name that it has, which can differ from the one that was given.
    pub name: String,
    /// What the fact is about now, for example `the project`.
    pub about: String,
    /// Facts that went because there were too many.
    pub evicted: usize,
    /// Whether something in it looked like a secret and was taken out.
    pub redacted: bool,
    /// Files that were named for it and are not there.
    pub missing: Vec<String>,
    /// Settings with which `git push` would send private facts, said when the first one is written.
    pub exposing: Vec<String>,
}

/// What became of the facts of the store of files.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Imported {
    pub taken: Vec<String>,
    /// Those that are here already with the same words.
    pub known: Vec<String>,
    /// Those that the user has forgotten here, which stay so.
    pub forgotten: Vec<String>,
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
    /// Own ones about a history that no branch or tag here has, from the remote and from here. They go
    /// along as they are, because nobody could tell here that they were lost.
    pub kept: Vec<Record>,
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
    /// The root commits that a fact about the project has already. It keeps them, so that it stays the
    /// same fact when the project takes in the history of another one.
    root: Option<Vec<String>>,
}

impl Spot {
    pub fn of(draft: &Draft) -> Spot {
        let root = (draft.scope == Scope::Project).then(|| draft.root.clone());
        Spot { scope: draft.scope, object: draft.object.clone(), label: draft.label.clone(), root }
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
    all_roots: OnceCell<Option<Vec<String>>>,
}

impl std::fmt::Debug for NoteStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NoteStore").field("repo", &self.repo).field("key", &self.key).finish()
    }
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
            all_roots: OnceCell::new(),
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
            } else {
                self.note(format!(
                    "facts of {} are not used here, because the trust is for another history than the one that is checked out; \
                     `chennai memory trust {} --name {:?}` adds this one",
                    person.name, person.key, person.name
                ));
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

    /// A file of a fact, as it is named from the folder of the project. With `:/` before it, as git
    /// writes that, it is named from the top of the repository, because it is outside of that folder.
    pub fn place_of(&self, file: &FileRef) -> String {
        let path = file.path.strip_prefix(&self.prefix).map_or_else(|| format!(":/{}", file.path), str::to_string);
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

    /// The records that can be about something in this repository. Everybody who can write to a remote
    /// can put the signed lines there that an author wrote for another project.
    fn of_this_project(&self, records: &[Record]) -> Vec<Record> {
        let of_project = |r: &Record| r.payload().scope == Scope::Project;
        let roots = if records.iter().any(of_project) { self.all_roots() } else { None };
        let fits = |r: &&Record| !of_project(r) || roots.as_ref().is_none_or(|roots| is_project(&r.payload().root, roots));
        records.iter().filter(fits).cloned().collect()
    }

    /// Whether each of `records` is about something in this repository as far as is known, so not when it
    /// is about the project and its history is on no branch or tag here.
    fn is_known_here(&self, records: &[Record]) -> Vec<bool> {
        let of_project = |r: &Record| r.payload().scope == Scope::Project;
        let roots = if records.iter().any(of_project) { self.all_roots() } else { None };
        records.iter().map(|r| !of_project(r) || roots.is_some_and(|roots| is_project(&r.payload().root, roots))).collect()
    }

    /// The root commits of all branches and tags, since a repository can have several histories, and
    /// `None` where they are not known.
    fn all_roots(&self) -> Option<&Vec<String>> {
        let roots = self.all_roots.get_or_init(|| match self.repo.all_root_commits() {
            Ok(roots) => roots.map(|all| all.iter().map(Oid::to_string).collect()),
            Err(why) => {
                self.note(format!("the first commits of the repository were not found: {why}"));
                None
            }
        });
        roots.as_ref()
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
            // One of the same name about another project has nothing to do with it.
            let other_project = |r: &Record| matches!((r.payload().id().2, fact.payload().id().2), (Some(a), Some(b)) if a != b);
            let mut others = shared.iter().filter(|r| r.payload().name == fact.payload().name && !other_project(r)).peekable();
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
        let found = |((record, author), applies)| Found { record, author, applies, shared: None, one_of: None };
        let mut facts: Vec<Found> = all.into_iter().zip(applies).map(found).collect();
        let mut several: Vec<(usize, usize)> = Vec::new();
        let mut start = 0;
        for group in groups(&facts) {
            let here = group.iter().any(|f| f.applies);
            let at: Vec<usize> = (0..group.len()).filter(|at| group[*at].applies == here).collect();
            let count = strongest(&at.iter().map(|at| &group[*at].record).collect::<Vec<_>>());
            if count.len() > 1 {
                several.extend(count.iter().map(|place| (start + at[*place], count.len())));
            }
            start += group.len();
        }
        several.into_iter().for_each(|(at, count)| facts[at].one_of = Some(count));
        facts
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

/// Whether two facts tell a reader the same, whatever their numbers and times. A shared one can lack
/// the hash of a file.
fn says_the_same(one: &Draft, other: &Draft) -> bool {
    let plain = |d: &Draft| Draft {
        rev: 1,
        audience: Audience::Private,
        created: String::new(),
        updated: String::new(),
        refs: Vec::new(),
        ..d.clone()
    };
    let same_file = |(a, b): (&FileRef, &FileRef)| {
        (&a.path, a.line) == (&b.path, b.line) && (a.sha256 == b.sha256 || a.sha256.is_none() || b.sha256.is_none())
    };
    plain(one) == plain(other) && one.refs.len() == other.refs.len() && one.refs.iter().zip(&other.refs).all(same_file)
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

mod share;
mod write;

#[cfg(test)]
mod tests;
