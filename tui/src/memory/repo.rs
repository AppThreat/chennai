//! The git side of the shared memory: refs, notes and the history that they are attached to.
//!
//! The repository can be hostile as a whole. No command runs what it names, a ref or a folder that
//! leads elsewhere is not used, and everything that is read has a limit. What a note says is bytes
//! here; who signed it is for others to judge.

use crate::agent::seal;
use crate::agent::shell::Hardened;
use crate::shared::run::Launch;
use crate::shared::{environment, places, programs, sandbox};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::{Duration, SystemTime};

/// The folder of all refs of the memory.
const REFS: &str = "refs/notes/chennai";
/// Who every commit of the memory is by, so that sharing it gives away no name.
const IDENTITY: (&str, &str) = ("chennai", "chennai@localhost");
const MESSAGE: &str = "Update memory";

pub const MAX_NOTE: usize = 1024 * 1024;
pub const MAX_NOTES: usize = 2000;
/// The most that is read of one ref.
pub const MAX_TOTAL: usize = 16 * 1024 * 1024;
/// The most that git may print where the content of notes is not asked for.
const MAX_LISTING: usize = 64 * 1024 * 1024;
const MAX_REFS: usize = 10_000;

/// A command that only works on the repository has this long.
const LOCAL_LIMIT: Duration = Duration::from_secs(60);
/// How often a change is tried again when another program changed the ref in between.
const TRIES: u32 = 25;

/// Variables that name another repository, or another part of this one. They are there when chennai
/// is started by a hook.
pub(crate) const REPOSITORY_VARS: [&str; 14] = [
    "GIT_DIR",
    "GIT_COMMON_DIR",
    "GIT_WORK_TREE",
    "GIT_IMPLICIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_QUARANTINE_PATH",
    "GIT_NAMESPACE",
    "GIT_NOTES_REF",
    "GIT_PREFIX",
    "GIT_REFERENCE_BACKEND",
    "GIT_REPLACE_REF_BASE",
    "GIT_SHALLOW_FILE",
];

/// Why the notes of a project cannot be used.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unusable {
    #[error("git was not found")]
    NoGit,
    #[error("the project is in no git repository")]
    NoRepository,
    #[error("the repository has no commit yet")]
    NoCommit,
    #[error("{} cannot be written", .0.display())]
    NotWritable(PathBuf),
    #[error("chennai keeps what it makes for this project in {}, so nothing is written into the project", .0.display())]
    StateMoved(PathBuf),
    /// The `.git` of the project names a folder that does not belong to it.
    #[error("the .git of the project leads to {}, which does not belong to it", .0.display())]
    Foreign(PathBuf),
    #[error("{} is a link", .0.display())]
    Link(PathBuf),
    /// `extensions.refStorage` names a folder, where refs of another repository can be.
    #[error("the repository keeps its refs in another folder")]
    RefsElsewhere,
    #[error("{0}")]
    Git(String),
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("git: {0}")]
    Git(String),
    #[error("git did not end within {0} s")]
    TimedOut(u64),
    #[error("git printed more than is read")]
    TooLarge,
    #[error("{0:?} is not a name that can be used here")]
    Name(String),
    #[error("{} is a link; it is neither read nor written", .0.display())]
    Link(PathBuf),
    #[error("{0} only points to another ref; it is neither read nor written")]
    Symbolic(String),
    #[error("{0} does not point to a commit")]
    NotACommit(String),
    #[error("over the limit: {0}")]
    Limit(String),
    #[error("{0} was changed by others at the same time, again and again: {1}")]
    Busy(String, String),
    /// Commits or files that chennai does not write.
    #[error("the history of {0} holds something that chennai did not write")]
    ForeignHistory(String),
    /// The function that makes the new notes gave up.
    #[error("{0}")]
    Stopped(String),
}

/// The full id of an object.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Oid(String);

impl Oid {
    /// Only the full id in lower case, of SHA-1 or SHA-256, which can never be read as an option.
    pub fn parse(text: &str) -> Option<Oid> {
        (matches!(text.len(), 40 | 64) && is_hex(text)).then(|| Oid(text.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for Oid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn is_hex(text: &str) -> bool {
    text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Whether `key` is the full key of an author, in lower case.
pub fn is_key(key: &str) -> bool {
    key.len() == 64 && is_hex(key)
}

/// Whether the name of a remote can be a part of a ref and an argument. Git allows more, such as a
/// path, which is never what is meant here.
pub fn is_remote_name(name: &str) -> bool {
    let plain = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.');
    (1..=100).contains(&name.len())
        && name.bytes().all(plain)
        && !name.starts_with(['-', '.'])
        && !name.contains("..")
        && !name.ends_with('.')
        && !name.to_ascii_lowercase().ends_with(".lock")
}

/// Which of the refs of the memory.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Area {
    /// The facts of a key, which are never sent.
    Private,
    /// The facts that the owner of a key shared.
    Shared,
    /// What was fetched from the remote of this name.
    Remote(String),
}

/// The name of a ref of the memory. It is made only from checked parts.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RefName {
    area: Area,
    key: String,
}

impl RefName {
    pub fn new(area: Area, key: &str) -> Result<RefName, Error> {
        if let Area::Remote(remote) = &area
            && !is_remote_name(remote)
        {
            return Err(Error::Name(remote.clone()));
        }
        if !is_key(key) {
            return Err(Error::Name(key.chars().take(80).collect()));
        }
        Ok(RefName { area, key: key.to_string() })
    }

    pub fn private(key: &str) -> Result<RefName, Error> {
        RefName::new(Area::Private, key)
    }

    pub fn shared(key: &str) -> Result<RefName, Error> {
        RefName::new(Area::Shared, key)
    }

    pub fn remote(remote: &str, key: &str) -> Result<RefName, Error> {
        RefName::new(Area::Remote(remote.to_string()), key)
    }

    fn parse(full: &str) -> Option<RefName> {
        let parts: Vec<&str> = full.strip_prefix(REFS)?.strip_prefix('/')?.split('/').collect();
        match parts.as_slice() {
            ["private", key] => RefName::private(key),
            ["shared", key] => RefName::shared(key),
            ["remotes", remote, key] => RefName::remote(remote, key),
            _ => return None,
        }
        .ok()
    }

    pub fn area(&self) -> &Area {
        &self.area
    }

    pub fn key(&self) -> &str {
        &self.key
    }
}

impl std::fmt::Display for RefName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.area {
            Area::Private => write!(f, "{REFS}/private/{}", self.key),
            Area::Shared => write!(f, "{REFS}/shared/{}", self.key),
            Area::Remote(remote) => write!(f, "{REFS}/remotes/{remote}/{}", self.key),
        }
    }
}

/// What a fact is attached to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Anchor {
    /// The object that gets the note: a commit, or an annotated tag.
    pub object: Oid,
    /// The commit that the object stands for.
    pub commit: Oid,
}

/// The notes of one ref, by the object that each is attached to.
pub type NoteMap = BTreeMap<Oid, Vec<u8>>;

/// How many notes were left out of what was read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Skipped {
    /// Entries that are no note of an object.
    pub malformed: usize,
    /// Notes of more than [`MAX_NOTE`].
    pub large: usize,
    /// Notes after the first [`MAX_NOTES`] or [`MAX_TOTAL`] bytes.
    pub beyond: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Notes {
    /// The commit that was read, and `None` when the ref does not exist.
    pub tip: Option<Oid>,
    pub notes: NoteMap,
    pub skipped: Skipped,
}

/// What a change of a ref came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Written {
    pub tip: Option<Oid>,
    pub changed: bool,
}

/// One file of a tree of notes.
struct Entry {
    object: Oid,
    blob: Oid,
    size: usize,
}

/// How the new commit continues the ref.
#[derive(Clone, Copy, PartialEq, Eq)]
enum How {
    Onto,
    /// Without any parent.
    Afresh,
}

/// The refs of some authors, as [`Repo::refs_of`] finds them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Refs {
    pub found: Vec<(RefName, Oid)>,
    /// Refs that lead to another one, or are a link, which are not read.
    pub refused: Vec<RefName>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hash {
    Sha1,
    Sha256,
}

pub struct Repo {
    root: PathBuf,
    /// The folder that holds `.git`, without links.
    top: PathBuf,
    /// The folder of git that all worktrees share, without links.
    common: PathBuf,
    hash: Hash,
    /// The commit that was checked out when the repository was opened.
    checked_out: Oid,
    shallow: bool,
    git: Hardened,
    /// Variables for every command, which only the tests set.
    pub(super) env: Vec<(String, OsString)>,
}

impl std::fmt::Debug for Repo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Repo").field("root", &self.root).field("common", &self.common).finish()
    }
}

/// The error of a program that did not end well by itself.
pub(super) fn failed(error: &std::io::Error, limit: Duration) -> Error {
    match error.kind() {
        ErrorKind::TimedOut => Error::TimedOut(limit.as_secs()),
        ErrorKind::FileTooLarge => Error::TooLarge,
        _ => Error::Git(error.to_string()),
    }
}

/// What git complained about, for a person to read.
pub(super) fn complaint(output: &Output) -> String {
    let said = String::from_utf8_lossy(&output.stderr);
    let said: String = crate::agent::markdown::visible(said.trim()).chars().take(1000).collect();
    if said.is_empty() { format!("it ended with {}", output.status) } else { said }
}

fn checked(output: Output) -> Result<Output, Error> {
    if output.status.success() { Ok(output) } else { Err(Error::Git(complaint(&output))) }
}

/// The settings that the environment of chennai gives to git, as `GIT_CONFIG_COUNT` does.
fn settings_of_env(env: &[(String, OsString)]) -> Vec<(String, String)> {
    let var = |name: String| match env.iter().find(|(n, _)| *n == name) {
        Some((_, value)) => value.to_str().map(str::to_string),
        None => environment::var(&name),
    };
    let count = var("GIT_CONFIG_COUNT".into()).and_then(|c| c.trim().parse().ok()).unwrap_or(0usize).min(1000);
    (0..count).filter_map(|i| Some((var(format!("GIT_CONFIG_KEY_{i}"))?, var(format!("GIT_CONFIG_VALUE_{i}"))?))).collect()
}

impl Repo {
    /// The repository around the project at `source_root`, when notes can be read and written there.
    pub fn open(source_root: &Path) -> Result<Repo, Unusable> {
        let place = places::place(source_root);
        if place.moved() {
            return Err(Unusable::StateMoved(place.state));
        }
        Repo::open_with(source_root, Vec::new())
    }

    pub(super) fn open_with(source_root: &Path, mut env: Vec<(String, OsString)>) -> Result<Repo, Unusable> {
        if programs::on_path("git").is_none() {
            return Err(Unusable::NoGit);
        }
        env.push(("LC_ALL".into(), "C".into()));
        let found = sandbox::own_repository(source_root).map_err(Unusable::Foreign)?;
        let sandbox::OwnRepository { top, common } = found.ok_or(Unusable::NoRepository)?;
        // The repository of the settings of a user is not the one of a project below their home.
        let home = std::env::home_dir().map(|h| places::resolved(&h));
        if home.is_some_and(|h| h.starts_with(&top)) && places::resolved(source_root) != top {
            return Err(Unusable::NoRepository);
        }
        let mut git = Hardened::of(source_root, env.clone()).map_err(Unusable::Git)?;
        // Only this one of the settings in the environment is about whether git works here at all.
        for (key, value) in settings_of_env(&env).iter().filter(|(key, _)| key.eq_ignore_ascii_case("safe.directory")) {
            git.set(key, value);
        }
        git.set("i18n.commitEncoding", "UTF-8");
        git.set("core.quotePath", "false");
        // The three that `check` finds out.
        let (hash, checked_out, shallow) = (Hash::Sha1, Oid(String::new()), false);
        let mut repo = Repo { root: source_root.to_path_buf(), top, common, hash, checked_out, shallow, git, env };
        repo.check()?;
        Ok(repo)
    }

    /// Whether git finds the same repository, and whether it can be used. A session opens the
    /// repository again and again, so as much as possible is asked with one command.
    fn check(&mut self) -> Result<(), Unusable> {
        let failed = |e: Error| Unusable::Git(e.to_string());
        let args = [
            "rev-parse",
            "--path-format=absolute",
            "--git-common-dir",
            "--show-object-format",
            "--is-shallow-repository",
            "HEAD^{commit}",
        ];
        let output = self.run(&mut self.git(&args), None).map_err(failed)?;
        // Without a commit it fails too, after it has said the rest.
        let said = String::from_utf8_lossy(&output.stdout).into_owned();
        let mut lines = said.lines();
        let common = lines.next().ok_or_else(|| Unusable::Git(complaint(&output)))?;
        let common = places::resolved(Path::new(common));
        if common != self.common {
            return Err(Unusable::Foreign(common));
        }
        self.hash = match lines.next() {
            Some("sha1") => Hash::Sha1,
            Some("sha256") => Hash::Sha256,
            other => return Err(Unusable::Git(format!("unknown object format {other:?} in {}", self.top.display()))),
        };
        self.shallow = lines.next() == Some("true");
        let head = lines.next().and_then(|line| self.oid(line));
        let storage = self.run(&mut self.git(&["config", "--get-all", "extensions.refStorage"]), None).map_err(failed)?;
        if String::from_utf8_lossy(&storage.stdout).contains(':') {
            return Err(Unusable::RefsElsewhere);
        }
        self.refuse_links(None).map_err(|e| match e {
            Error::Link(path) => Unusable::Link(path),
            other => failed(other),
        })?;
        for folder in [self.common.clone(), self.common.join("objects"), self.common.join("refs")] {
            if !places::can_write(&folder) {
                return Err(Unusable::NotWritable(folder));
            }
        }
        self.checked_out = head.ok_or(Unusable::NoCommit)?;
        Ok(())
    }

    /// The folder of the project that was opened.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The folder that holds `.git`.
    pub fn top(&self) -> &Path {
        &self.top
    }

    /// The commit that was checked out when the repository was opened.
    pub fn checked_out(&self) -> &Oid {
        &self.checked_out
    }

    /// The folder of git that all worktrees share.
    pub fn git_folder(&self) -> &Path {
        &self.common
    }

    pub(super) fn is_sha256(&self) -> bool {
        self.hash == Hash::Sha256
    }

    fn git(&self, args: &[&str]) -> Launch {
        let mut command = self.git.command(&self.root);
        for name in &REPOSITORY_VARS {
            command.env_remove(name);
        }
        command.args(args);
        command
    }

    /// A command that may write into the folder of git, in a sandbox too. `open` has made sure that
    /// the folder belongs to the project.
    fn writing(&self, args: &[&str]) -> Launch {
        let mut command = self.git(args);
        command.writes(&self.common);
        command
    }

    fn run(&self, command: &mut Launch, input: Option<Vec<u8>>) -> Result<Output, Error> {
        command.output_within(input, LOCAL_LIMIT, MAX_LISTING).map_err(|e| failed(&e, LOCAL_LIMIT))
    }

    fn text(&self, args: &[&str]) -> Result<String, Error> {
        self.said(&mut self.git(args), None)
    }

    fn said(&self, command: &mut Launch, input: Option<Vec<u8>>) -> Result<String, Error> {
        let output = checked(self.run(command, input)?)?;
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    /// The object that `command` prints.
    fn object(&self, command: &mut Launch, input: Option<Vec<u8>>) -> Result<Oid, Error> {
        let said = self.said(command, input)?;
        self.oid(said.trim()).ok_or_else(|| Error::Git("it named no object".into()))
    }

    /// The id, when it is one of this repository.
    fn oid(&self, text: &str) -> Option<Oid> {
        Oid::parse(text).filter(|oid| (oid.0.len() == 64) == self.is_sha256())
    }

    // -----------------------------------------------------------------------
    // History
    // -----------------------------------------------------------------------

    /// What `revision` names, and `None` when that is nothing or more than one object.
    fn resolve(&self, revision: &str) -> Result<Option<Oid>, Error> {
        let args = ["rev-parse", "--verify", "--quiet", "--end-of-options", revision];
        let output = self.run(&mut self.git(&args), None)?;
        Ok(output.status.success().then(|| self.oid(String::from_utf8_lossy(&output.stdout).trim())).flatten())
    }

    /// The commit that is checked out.
    pub fn head(&self) -> Result<Option<Oid>, Error> {
        self.resolve("HEAD^{commit}")
    }

    pub fn is_shallow(&self) -> bool {
        self.shallow
    }

    /// The commits without a parent that the commit that is checked out goes back to, in order.
    /// `None` in a shallow clone, where they are not known. All of the history is walked, so ask once.
    pub fn root_commits(&self) -> Result<Option<Vec<Oid>>, Error> {
        if self.shallow {
            return Ok(None);
        }
        let said = self.text(&["rev-list", "--max-parents=0", self.checked_out.as_str()])?;
        let roots: BTreeSet<Oid> = said.lines().filter_map(|line| self.oid(line)).collect();
        Ok(Some(roots.into_iter().collect()))
    }

    /// The tree without files, which every repository knows. Facts about the whole project are
    /// attached to it.
    pub fn empty_tree(&self) -> Oid {
        Oid(match self.hash {
            Hash::Sha1 => "4b825dc642cb6eb9a060e54bf8d69288fbee4904",
            Hash::Sha256 => "6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321",
        }
        .to_string())
    }

    /// The commit that a revision of the user names.
    pub fn resolve_commit(&self, revision: &str) -> Result<Option<Anchor>, Error> {
        if revision.is_empty() || revision.starts_with('-') || revision.chars().any(char::is_control) {
            return Err(Error::Name(revision.to_string()));
        }
        let commit = self.resolve(&format!("{revision}^{{commit}}"))?;
        Ok(commit.map(|commit| Anchor { object: commit.clone(), commit }))
    }

    /// The tip of a local branch.
    pub fn resolve_branch(&self, name: &str) -> Result<Option<Anchor>, Error> {
        let commit = self.resolve(&format!("refs/heads/{}^{{commit}}", label(name)?))?;
        Ok(commit.map(|commit| Anchor { object: commit.clone(), commit }))
    }

    /// A tag: the tag itself when it is annotated, and otherwise its commit. `None` also for a tag
    /// of something else than a commit.
    pub fn resolve_tag(&self, name: &str) -> Result<Option<Anchor>, Error> {
        let full = format!("refs/tags/{}", label(name)?);
        let Some(commit) = self.resolve(&format!("{full}^{{commit}}"))? else { return Ok(None) };
        Ok(self.resolve(&full)?.map(|object| Anchor { object, commit }))
    }

    /// Those of `objects`, commits or annotated tags, whose commit is the one that is checked out or an
    /// ancestor of it. Any number is asked for with two commands.
    pub fn ancestors_of_head(&self, objects: &BTreeSet<Oid>) -> Result<BTreeSet<Oid>, Error> {
        if objects.is_empty() {
            return Ok(BTreeSet::new());
        }
        let asked: String = objects.iter().map(|o| format!("{o}^{{commit}}\n")).collect();
        let said = self.said(&mut self.git(&["cat-file", "--batch-check=%(objecttype) %(objectname)"]), Some(asked.into()))?;
        // There is one line for each. What is not there, or is no commit, has another text on it.
        let commits: Vec<(&Oid, Oid)> = objects
            .iter()
            .zip(said.lines())
            .filter_map(|(object, line)| Some((object, self.oid(line.strip_prefix("commit ")?)?)))
            .collect();
        // What can be reached from them and not from HEAD: each one that is no ancestor is in it.
        let asked: String = commits.iter().map(|(_, c)| format!("{c}\n")).chain([format!("^{}\n", self.checked_out)]).collect();
        let said = self.said(&mut self.git(&["rev-list", "--stdin"]), Some(asked.into()))?;
        let beside: BTreeSet<&str> = said.lines().collect();
        Ok(commits.into_iter().filter(|(_, c)| !beside.contains(c.as_str())).map(|(object, _)| object.clone()).collect())
    }

    /// Whether `old` is `new` or an ancestor of it.
    pub fn is_ancestor(&self, old: &Oid, new: &Oid) -> Result<bool, Error> {
        let output = self.run(&mut self.git(&["merge-base", "--is-ancestor", old.as_str(), new.as_str()]), None)?;
        match output.status.code() {
            Some(0) => Ok(true),
            Some(1) => Ok(false),
            _ => Err(Error::Git(complaint(&output))),
        }
    }

    // -----------------------------------------------------------------------
    // Refs
    // -----------------------------------------------------------------------

    /// Refuse links where git writes. It follows some of them, so a project could have files outside
    /// written, or one ref of the memory stand for another.
    fn refuse_links(&self, name: Option<&RefName>) -> Result<(), Error> {
        let mut parts = Vec::new();
        for part in ["objects/pack", "objects/info", "packed-refs", "reftable", "refs", "logs"] {
            parts.push(part.to_string());
        }
        parts.push("objects".into());
        parts.extend((0..=255).map(|n| format!("objects/{n:02x}")));
        self.refuse_links_at(&parts)?;
        name.map_or(Ok(()), |name| self.refuse_links_of(name))
    }

    fn refuse_links_at(&self, parts: &[String]) -> Result<(), Error> {
        for part in parts {
            let mut path = self.common.clone();
            for name in part.split('/') {
                path.push(name);
                if path.symlink_metadata().is_ok_and(|m| m.file_type().is_symlink()) {
                    return Err(Error::Link(path));
                }
            }
        }
        Ok(())
    }

    /// The part of [`Repo::refuse_links`] that is about one ref.
    pub(super) fn refuse_links_of(&self, name: &RefName) -> Result<(), Error> {
        self.refuse_links_at(&[name.to_string(), format!("logs/{name}")])?;
        // The log is appended to, which would also change a file outside that is the same one.
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let log = name.to_string().split('/').fold(self.common.join("logs"), |path, part| path.join(part));
            if log.symlink_metadata().is_ok_and(|m| m.is_file() && m.nlink() > 1) {
                return Err(Error::Link(log));
            }
        }
        Ok(())
    }

    /// The refs below `prefix` with the commit of each, without those that only point to another ref.
    fn refs_below(&self, patterns: &[&str]) -> Result<Vec<(String, Oid, bool)>, Error> {
        let format = "--format=%(refname)%00%(objectname)%00%(objecttype)%00%(symref)";
        let count = format!("--count={MAX_REFS}");
        let said = self.text(&[&["for-each-ref", &count, format], patterns].concat())?;
        let mut found = Vec::new();
        for line in said.lines() {
            let fields: Vec<&str> = line.split('\0').collect();
            if let [name, oid, kind, target] = fields.as_slice()
                && let Some(oid) = self.oid(oid)
                && (!target.is_empty() || *kind == "commit")
            {
                found.push((name.to_string(), oid, !target.is_empty()));
            }
        }
        Ok(found)
    }

    /// The refs of an area that exist. Of [`Area::Remote`], those of that remote.
    pub fn list_refs(&self, area: &Area) -> Result<Vec<(RefName, Oid)>, Error> {
        let below = match area {
            Area::Private => format!("{REFS}/private/"),
            Area::Shared => format!("{REFS}/shared/"),
            Area::Remote(remote) if is_remote_name(remote) => format!("{REFS}/remotes/{remote}/"),
            Area::Remote(remote) => return Err(Error::Name(remote.clone())),
        };
        self.named(&below)
    }

    /// Everything that was fetched, from any remote.
    pub fn list_fetched(&self) -> Result<Vec<(RefName, Oid)>, Error> {
        self.named(&format!("{REFS}/remotes/"))
    }

    fn named(&self, below: &str) -> Result<Vec<(RefName, Oid)>, Error> {
        let found = self.refs_below(&[below])?.into_iter().filter(|(_, _, symbolic)| !symbolic);
        Ok(found.filter_map(|(name, oid, _)| Some((RefName::parse(&name)?, oid))).collect())
    }

    /// The own refs of `own`, and what was fetched of `others` from any remote, asked with one command.
    /// Only the names that are looked for are read, however many a project has planted.
    pub fn refs_of(&self, own: &str, others: &[&str]) -> Result<Refs, Error> {
        let own = [RefName::private(own)?.to_string(), RefName::shared(own)?.to_string()];
        let fetched = others.iter().map(|key| RefName::shared(key).map(|name| format!("{REFS}/remotes/*/{}", name.key)));
        let patterns: Vec<String> = own.into_iter().map(Ok).chain(fetched).collect::<Result<_, Error>>()?;
        let patterns: Vec<&str> = patterns.iter().map(String::as_str).collect();
        let mut refs = Refs::default();
        for (name, oid, symbolic) in self.refs_below(&patterns)? {
            let Some(name) = RefName::parse(&name) else { continue };
            match symbolic || self.refuse_links_of(&name).is_err() {
                true => refs.refused.push(name),
                false => refs.found.push((name, oid)),
            }
        }
        Ok(refs)
    }

    /// The commit of a ref. One that a link or a symbolic ref makes stand for another is an error: the
    /// project could have private facts sent as shared ones.
    pub fn tip(&self, name: &RefName) -> Result<Option<Oid>, Error> {
        self.refuse_links(Some(name))?;
        let full = name.to_string();
        if self.run(&mut self.git(&["symbolic-ref", "--quiet", &full]), None)?.status.success() {
            return Err(Error::Symbolic(full));
        }
        if let Some((_, oid, _)) = self.refs_below(&[&full])?.into_iter().find(|(name, _, _)| *name == full) {
            return Ok(Some(oid));
        }
        match self.resolve(&full)? {
            Some(_) => Err(Error::NotACommit(full)),
            None => Ok(None),
        }
    }

    /// Move a ref from `old` to `new`, and fail when it is not at `old`.
    fn move_ref(&self, name: &RefName, new: &Oid, old: Option<&Oid>) -> Result<(), Error> {
        let none = "0".repeat(new.as_str().len());
        let old = old.map_or(none.as_str(), Oid::as_str);
        let args = ["update-ref", "--no-deref", "-m", MESSAGE, &name.to_string(), new.as_str(), old];
        self.said(&mut self.writing(&args), None).map(drop)
    }

    /// Take what was fetched for `name`. It has to continue what is there, unless `rewritten` is
    /// allowed. Returns what was there, and whether the ref was moved.
    pub(super) fn adopt(&self, name: &RefName, new: &Oid, rewritten: bool) -> Result<(Option<Oid>, bool), Error> {
        if self.text(&["cat-file", "-t", new.as_str()])?.trim() != "commit" {
            return Err(Error::NotACommit(name.to_string()));
        }
        let _one_writer = self.lock();
        let old = self.tip(name)?;
        if let Some(old) = &old
            && (old == new || !(rewritten || self.is_ancestor(old, new)?))
        {
            return Ok((Some(old.clone()), false));
        }
        self.move_ref(name, new, old.as_ref())?;
        // A history is written anew to take something out of it, which the log would keep.
        if let Some(old) = old.as_ref().filter(|_| rewritten)
            && !self.is_ancestor(old, new)?
        {
            self.empty_log(name)?;
        }
        Ok((old, true))
    }

    /// Delete a ref with its log, also one that only points to another ref. The objects stay until git
    /// removes them.
    pub fn delete_ref(&self, name: &RefName) -> Result<(), Error> {
        let _one_writer = self.lock();
        self.refuse_links(Some(name))?;
        let args = ["update-ref", "--no-deref", "-d", &name.to_string()];
        self.patiently(name, || self.said(&mut self.writing(&args), None).map(drop))
    }

    /// Do `work` again while other programs hold the locks of git.
    fn patiently(&self, name: &RefName, mut work: impl FnMut() -> Result<(), Error>) -> Result<(), Error> {
        for attempt in 1.. {
            match work() {
                Err(Error::Git(why)) if why.contains(".lock") && attempt < TRIES => pause(attempt),
                Err(Error::Git(why)) if why.contains(".lock") => return Err(Error::Busy(name.to_string(), why)),
                done => return done,
            }
        }
        Ok(())
    }

    /// Keep other runs of chennai from changing the memory of this repository, in any worktree.
    fn lock(&self) -> Option<seal::Lock> {
        seal::lock(&self.common.join("chennai-memory"))
    }

    // -----------------------------------------------------------------------
    // Notes
    // -----------------------------------------------------------------------

    /// All notes of a ref.
    pub fn read_notes(&self, name: &RefName) -> Result<Notes, Error> {
        match self.tip(name)? {
            Some(tip) => self.read_commit(&tip),
            None => Ok(Notes::default()),
        }
    }

    /// All notes in a commit of the memory, whatever its ref says by now.
    pub fn read_commit(&self, tip: &Oid) -> Result<Notes, Error> {
        let (entries, malformed) = self.entries(tip)?;
        self.contents(tip, &entries, malformed)
    }

    /// The files of a tree of notes with their sizes, and how many are none. Git spreads the notes
    /// over folders when there are many: `ab/cdef...`.
    fn entries(&self, tip: &Oid) -> Result<(Vec<Entry>, usize), Error> {
        let output = checked(self.run(&mut self.git(&["ls-tree", "-r", "-l", "-z", "--full-tree", tip.as_str()]), None)?)?;
        let (mut entries, mut malformed) = (Vec::new(), 0);
        for line in output.stdout.split(|b| *b == 0).filter(|l| !l.is_empty()) {
            let entry = std::str::from_utf8(line).ok().and_then(|line| {
                let (about, path) = line.split_once('\t')?;
                let about: Vec<&str> = about.split_ascii_whitespace().collect();
                let ["100644" | "100755", "blob", blob, size] = about.as_slice() else { return None };
                let mut folders = path.split('/').rev().skip(1);
                let object = folders.all(|f| f.len() == 2).then(|| path.replace('/', ""))?;
                Some(Entry { object: self.oid(&object)?, blob: self.oid(blob)?, size: size.parse().ok()? })
            });
            match entry {
                Some(entry) => entries.push(entry),
                None => malformed += 1,
            }
        }
        Ok((entries, malformed))
    }

    fn contents(&self, tip: &Oid, entries: &[Entry], malformed: usize) -> Result<Notes, Error> {
        let mut read = Notes { tip: Some(tip.clone()), skipped: Skipped { malformed, ..Skipped::default() }, ..Notes::default() };
        let (mut wanted, mut total) = (Vec::new(), 0);
        for entry in entries {
            if entry.size > MAX_NOTE {
                read.skipped.large += 1;
            } else if wanted.len() == MAX_NOTES || total + entry.size > MAX_TOTAL {
                read.skipped.beyond += 1;
            } else {
                total += entry.size;
                wanted.push(entry);
            }
        }
        if wanted.is_empty() {
            return Ok(read);
        }
        let asked: String = wanted.iter().map(|e| format!("{}\n", e.blob)).collect();
        let output = checked(self.run(&mut self.git(&["cat-file", "--batch"]), Some(asked.into()))?)?;
        let mut rest = output.stdout.as_slice();
        for entry in wanted {
            let end = rest.iter().position(|b| *b == b'\n').ok_or_else(|| Error::Git("a note is cut short".into()))?;
            let head = format!("{} blob {}", entry.blob, entry.size);
            let found = &rest[..end] == head.as_bytes();
            rest = &rest[end + 1..];
            if !found {
                return Err(Error::Git(format!("the note {} cannot be read", entry.blob)));
            }
            let content = rest.get(..entry.size).ok_or_else(|| Error::Git("a note is cut short".into()))?;
            rest = rest.get(entry.size + 1..).unwrap_or_default();
            // Both `abcdef` and `ab/cdef` can be there. Git reads the two as one note as well.
            let note = read.notes.entry(entry.object.clone()).or_default();
            if !note.is_empty() && !note.ends_with(b"\n") {
                note.push(b'\n');
            }
            note.extend_from_slice(content);
        }
        Ok(read)
    }

    /// Replace the notes of a private or shared ref by what `change` makes of them. It is asked again
    /// when another program has changed the ref in between, so it does nothing else. A note that was
    /// too large to be read stays as it is, unless `change` gives another one for its object.
    ///
    /// The lock of the state is held meanwhile, so neither `change` nor the caller may hold one.
    pub fn update(
        &self,
        name: &RefName,
        change: impl FnMut(&Notes) -> Result<NoteMap, String>,
    ) -> Result<Written, Error> {
        self.write(name, How::Onto, change)
    }

    /// A commit with these notes that continues `onto`, for [`super::remote::Remote::push`]. No ref
    /// leads to it. A push sends all commits that the remote does not have, so the commits of the own
    /// ref are never sent: they hold what was forgotten since the last push.
    pub fn commit_notes(&self, notes: &NoteMap, onto: Option<&Oid>) -> Result<Oid, Error> {
        let tree = self.write_tree(&[], &Notes::default(), notes, How::Afresh)?;
        self.write_commit(&tree, &onto.into_iter().collect::<Vec<_>>())
    }

    /// Whether the object is here.
    pub fn has(&self, oid: &Oid) -> Result<bool, Error> {
        Ok(self.run(&mut self.git(&["cat-file", "-e", oid.as_str()]), None)?.status.success())
    }

    /// Put what `change` makes of the notes into a commit without a parent, and empty the log of the
    /// ref. What was left out can still be found until git removes the objects. Notes that were not
    /// read are left out too. A ref that does not exist stays so.
    pub fn purge(
        &self,
        name: &RefName,
        change: impl FnMut(&Notes) -> Result<NoteMap, String>,
    ) -> Result<Written, Error> {
        self.write(name, How::Afresh, change)
    }

    fn write(
        &self,
        name: &RefName,
        how: How,
        mut change: impl FnMut(&Notes) -> Result<NoteMap, String>,
    ) -> Result<Written, Error> {
        if matches!(name.area, Area::Remote(_)) {
            return Err(Error::Name(name.to_string()));
        }
        let _one_writer = self.lock();
        let mut why = String::new();
        for attempt in 1..=TRIES {
            let tip = self.tip(name)?;
            if tip.is_none() && how == How::Afresh {
                return Ok(Written { tip, changed: false });
            }
            let (entries, malformed) = tip.as_ref().map_or(Ok((Vec::new(), 0)), |tip| self.entries(tip))?;
            let old = match &tip {
                Some(tip) => self.contents(tip, &entries, malformed)?,
                None => Notes::default(),
            };
            let new = change(&old).map_err(Error::Stopped)?;
            if how == How::Onto && new == old.notes {
                return Ok(Written { tip, changed: false });
            }
            let parents: Vec<&Oid> = if how == How::Afresh { Vec::new() } else { tip.iter().collect() };
            let tree = self.write_tree(&entries, &old, &new, how)?;
            let commit = self.write_commit(&tree, &parents)?;
            match self.move_ref(name, &commit, tip.as_ref()) {
                Ok(()) => {
                    if how == How::Afresh {
                        self.empty_log(name)?;
                    }
                    return Ok(Written { tip: Some(commit), changed: true });
                }
                Err(Error::Git(said)) => why = said,
                Err(other) => return Err(other),
            }
            pause(attempt);
        }
        Err(Error::Busy(name.to_string(), why))
    }

    fn write_tree(&self, entries: &[Entry], old: &Notes, new: &NoteMap, how: How) -> Result<Oid, Error> {
        let over = |what: String| Err(Error::Limit(what));
        if let Some((object, note)) = new.iter().find(|(_, note)| note.len() > MAX_NOTE) {
            return over(format!("the note of {object} has {} bytes of at most {MAX_NOTE}", note.len()));
        }
        if new.values().map(Vec::len).sum::<usize>() > MAX_TOTAL {
            return over(format!("the notes have more than {MAX_TOTAL} bytes"));
        }
        let mut files: BTreeMap<&Oid, Oid> = BTreeMap::new();
        // What was not read is not lost by a change of something else.
        for entry in entries.iter().filter(|e| how == How::Onto && !old.notes.contains_key(&e.object)) {
            files.insert(&entry.object, entry.blob.clone());
        }
        for (object, note) in new {
            if self.oid(object.as_str()).is_none() {
                return Err(Error::Name(object.to_string()));
            }
            let same: Vec<&Entry> = match old.notes.get(object) == Some(note) {
                true => entries.iter().filter(|e| e.object == *object).collect(),
                false => Vec::new(),
            };
            let blob = match same.as_slice() {
                [entry] => entry.blob.clone(),
                _ => self.object(&mut self.writing(&["hash-object", "-w", "-t", "blob", "--stdin"]), Some(note.clone()))?,
            };
            files.insert(object, blob);
        }
        if files.len() > MAX_NOTES {
            return over(format!("{} notes of at most {MAX_NOTES}", files.len()));
        }
        let tree: String = files.iter().map(|(object, blob)| format!("100644 blob {blob}\t{object}\0")).collect();
        self.object(&mut self.writing(&["mktree", "-z"]), Some(tree.into()))
    }

    fn write_commit(&self, tree: &Oid, parents: &[&Oid]) -> Result<Oid, Error> {
        let mut command = self.writing(&["commit-tree", "--no-gpg-sign", "-m", MESSAGE]);
        for parent in parents {
            command.args(["-p", parent.as_str()]);
        }
        command.arg(tree.as_str());
        // The time is said without the zone, which would tell where the user is.
        let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default();
        let date = format!("@{} +0000", now.as_secs());
        for who in ["AUTHOR", "COMMITTER"] {
            command.env(format!("GIT_{who}_NAME"), IDENTITY.0).env(format!("GIT_{who}_EMAIL"), IDENTITY.1);
            command.env(format!("GIT_{who}_DATE"), &date);
        }
        self.object(&mut command, None)
    }

    /// Remove all entries from the log of a ref.
    fn empty_log(&self, name: &RefName) -> Result<(), Error> {
        let full = name.to_string();
        if !self.run(&mut self.git(&["reflog", "exists", &full]), None)?.status.success() {
            return Ok(());
        }
        let args = ["reflog", "expire", "--expire=now", "--expire-unreachable=now", &full];
        self.patiently(name, || self.said(&mut self.writing(&args), None).map(drop))
    }

    /// Make sure that the commits up to `tip`, without those up to `known`, hold nothing but what
    /// chennai writes for its memory. A project could have a ref of the memory lead to other
    /// commits, for example of a private repository whose objects it borrows, to have them sent.
    pub(super) fn check_history(&self, name: &RefName, tip: &Oid, known: Option<&Oid>) -> Result<(), Error> {
        let foreign = || Error::ForeignHistory(name.to_string());
        let without = known.map(|oid| format!("^{oid}"));
        let range = |args: &[&str]| {
            let mut command = self.git(args);
            command.arg(tip.as_str()).args(&without).arg("--");
            self.said(&mut command, None)
        };
        let expected = format!("{0}%{1}%{0}%{1}%{MESSAGE}", IDENTITY.0, IDENTITY.1);
        let commits = range(&["rev-list", "--format=%an%%%ae%%%cn%%%ce%%%B"])?;
        let texts = commits.lines().filter(|line| !line.is_empty() && !line.starts_with("commit "));
        if texts.into_iter().any(|line| line != expected) {
            return Err(foreign());
        }
        // Each object is named with its path: a part of the id of an annotated object.
        let objects = range(&["rev-list", "--objects"])?;
        let is_part = |path: &str| {
            path.split('/').rev().skip(1).all(|folder| folder.len() == 2) && path.len() <= 64 + 32 && is_hex(&path.replace('/', ""))
        };
        let mut paths = objects.lines().filter_map(|line| line.split_once(' ')).map(|(_, path)| path);
        if paths.any(|path| !path.is_empty() && !is_part(path)) { Err(foreign()) } else { Ok(()) }
    }
}

/// Wait a little longer each time, and not as long as others that wait too.
fn pause(attempt: u32) {
    let mut byte = [0u8; 1];
    let _ = getrandom::fill(&mut byte);
    std::thread::sleep(Duration::from_millis(u64::from(attempt * 5 + u32::from(byte[0]) / 8)));
}

/// The name of a branch or tag by the rules of git, so that nothing in it is read as a part of a
/// revision, such as `~3`.
fn label(name: &str) -> Result<&str, Error> {
    let bad = |c: char| c.is_control() || " ~^:?*[\\".contains(c);
    let part = |p: &str| !p.is_empty() && !p.starts_with('.') && !p.ends_with(".lock");
    let good = !name.contains(bad)
        && !name.starts_with('-')
        && !name.contains("..")
        && !name.contains("@{")
        && !name.ends_with('.')
        && name.split('/').all(part);
    if good { Ok(name) } else { Err(Error::Name(name.to_string())) }
}

#[cfg(test)]
pub(super) mod tests;
