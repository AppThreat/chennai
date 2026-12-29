//! Getting at a change: its diff, its files as they are after it, and what is said about it.
//!
//! What is checked out is reviewed where it is. Anything else is written into a temp folder with a
//! repository of its own, so that neither the checkout of the user nor its settings and hooks have
//! a part in it.

use super::github::{self, Pull, Repo, Said};
use super::target::Target;
use crate::agent::change::is_output;
use crate::agent::shell::git_text;
use crate::shared::run::{self, Errors, Launch, Tool};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Stdio;

/// The tree without files, which every repository has.
const EMPTY_TREE: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
/// The most of a new file that is shown as a part of the change.
const MAX_NEW_FILE: u64 = 1 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    #[default]
    Changes,
    Commit,
    Range,
    Pull,
    Project,
}

/// What was reviewed.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Subject {
    pub kind: Kind,
    /// What it is, as it is listed.
    pub words: String,
    #[serde(default)]
    pub title: String,
    /// Where remarks on it can be posted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<Repo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub number: Option<u64>,
    #[serde(default)]
    pub base: String,
    /// The commit whose lines the remarks name. Empty for what is not committed.
    #[serde(default)]
    pub head: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

pub struct Opened {
    pub subject: Subject,
    /// What its author says about it.
    pub description: String,
    /// The folder with the files as they are after the change.
    pub root: PathBuf,
    pub patch: String,
    pub said: Vec<Said>,
    /// Whether `root` is the checkout of the user.
    pub in_place: bool,
    _folder: Option<tempfile::TempDir>,
}

fn short(sha: &str) -> &str {
    sha.get(..10).unwrap_or(sha)
}

/// The folder of the repository that `path` is in.
pub fn toplevel(path: &Path) -> Option<PathBuf> {
    let found = git_text(path, &["rev-parse", "--show-toplevel"]).ok()?;
    Some(PathBuf::from(found.trim_end_matches(['\n', '\r'])))
}

fn resolve(root: &Path, rev: &str) -> Result<String, String> {
    let found = git_text(root, &["rev-parse", "--verify", "--quiet", "--end-of-options", &format!("{rev}^{{commit}}")]);
    found.map(|sha| sha.trim().to_string()).map_err(|_| format!("there is no revision {rev} in {}", root.display()))
}

/// The repository on GitHub that pull requests of this checkout go to: that of the remote
/// `upstream`, which a fork has, or else of `origin`.
pub fn repo_of(root: &Path) -> Option<Repo> {
    ["upstream", "origin"].iter().find_map(|remote| remote_repo(root, remote))
}

fn remote_repo(root: &Path, remote: &str) -> Option<Repo> {
    Repo::of_remote(&git_text(root, &["config", "--get", &format!("remote.{remote}.url")]).ok()?)
}

fn needs_repo(root: Option<&Path>) -> Result<Repo, String> {
    root.and_then(repo_of).ok_or_else(|| "this folder has no remote on GitHub; name the pull request by its address".into())
}

/// The branch that changes are compared with when none is named.
fn default_base(root: &Path) -> Result<String, String> {
    ["origin/HEAD", "origin/main", "origin/master", "main", "master"]
        .into_iter()
        .find(|rev| resolve(root, rev).is_ok())
        .map(String::from)
        .ok_or_else(|| "it is not known which branch your changes are for; name it with --base".into())
}

/// The arguments of a diff as GitHub shows it, whatever the settings of the user are.
fn diff_args<'a>(revisions: &[&'a str]) -> Vec<&'a str> {
    let mut args = vec!["diff", "--find-renames", "--unified=3", "--inter-hunk-context=0", "--src-prefix=a/", "--dst-prefix=b/"];
    args.push("--submodule=short");
    args.extend(revisions);
    args.push("--");
    args
}

fn diff(root: &Path, revisions: &[&str]) -> Result<String, String> {
    git_text(root, &diff_args(revisions))
}

#[cfg(unix)]
fn can_run(file: &std::fs::Metadata) -> bool {
    std::os::unix::fs::PermissionsExt::mode(&file.permissions()) & 0o111 != 0
}

#[cfg(not(unix))]
fn can_run(_: &std::fs::Metadata) -> bool {
    false
}

/// The files that git does not know yet, as a diff that adds them.
fn untracked(root: &Path) -> Result<String, String> {
    let list = git_text(root, &["ls-files", "--others", "--exclude-standard", "-z"])?;
    let mut out = String::new();
    for name in list.split('\0').filter(|name| !name.is_empty() && !is_output(name) && !name.contains('\n')) {
        let path = root.join(name);
        // A link can lead out of the project.
        let Some(about) = path.symlink_metadata().ok().filter(|m| m.is_file() && m.len() <= MAX_NEW_FILE) else { continue };
        let Ok(text) = std::fs::read_to_string(&path) else { continue };
        let mode = if can_run(&about) { "100755" } else { "100644" };
        out.push_str(&format!("diff --git a/{name} b/{name}\nnew file mode {mode}\n--- /dev/null\n+++ b/{name}\n"));
        let lines: Vec<&str> = text.lines().collect();
        if !lines.is_empty() {
            out.push_str(&format!("@@ -0,0 +1,{} @@\n", lines.len()));
        }
        out.extend(lines.iter().map(|line| format!("+{line}\n")));
    }
    Ok(out)
}

/// The variables that make git work on another repository than that of its folder.
pub(super) const ELSEWHERE: [&str; 7] = [
    "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR", "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_NAMESPACE",
];

/// Run git in the folder that chennai made, without anything that a project could set. Returns what
/// it printed.
fn own_git(folder: &Path, tool: Tool, reads: Option<&Path>, options: &[String], args: &[&str]) -> Result<String, String> {
    let mut launch = Launch::new(tool, Path::new("git"));
    launch.current_dir(folder).writes(folder);
    ELSEWHERE.iter().for_each(|name| {
        launch.env_remove(name);
    });
    if let Some(reads) = reads {
        launch.reads(reads);
    }
    for option in ["core.hooksPath=/dev/null", "core.fsmonitor=false", "core.symlinks=false", "core.autocrlf=false", "advice.detachedHead=false"] {
        launch.args(["-c", option]);
    }
    for option in options {
        launch.args(["-c", option]);
    }
    // The attributes of a change can name a filter that the user has set up. Only what goes to
    // GitHub needs the settings of the user, such as a proxy, and it writes no files of the change.
    if tool == Tool::Git {
        launch.env("GIT_CONFIG_GLOBAL", "/dev/null").env("GIT_CONFIG_NOSYSTEM", "1");
    }
    launch.args(args).env("GIT_LFS_SKIP_SMUDGE", "1").env("GIT_TERMINAL_PROMPT", "0");
    let output = launch.stdout(Stdio::piped()).stderr(Errors::Piped).output().map_err(|e| format!("git: {e}"))?;
    if output.status.success() {
        return Ok(String::from_utf8_lossy(&output.stdout).into_owned());
    }
    let errors = String::from_utf8_lossy(&output.stderr);
    let said = errors.lines().find(|l| l.starts_with("fatal:") || l.starts_with("error:")).unwrap_or(errors.trim());
    Err(format!("git: {}", crate::agent::markdown::visible(said)))
}

/// An empty repository in a temp folder.
fn own_repository() -> Result<tempfile::TempDir, String> {
    let folder = run::temp_dir("review").map_err(|e| e.to_string())?;
    own_git(folder.path(), Tool::Git, None, &[], &["init", "--quiet", "--template="])?;
    Ok(folder)
}

/// The files of `commit` of the repository at `root` in a temp folder.
fn checkout(root: &Path, commit: &str) -> Result<tempfile::TempDir, String> {
    let objects = git_text(root, &["rev-parse", "--path-format=absolute", "--git-path", "objects"])?;
    let objects = objects.trim_end_matches(['\n', '\r']);
    let folder = own_repository()?;
    let alternates = folder.path().join(".git/objects/info");
    std::fs::create_dir_all(&alternates).map_err(|e| e.to_string())?;
    std::fs::write(alternates.join("alternates"), format!("{objects}\n")).map_err(|e| e.to_string())?;
    own_git(folder.path(), Tool::Git, Some(Path::new(objects)), &[], &["checkout", "--quiet", "--detach", commit])?;
    Ok(folder)
}

/// Two commits of a repository on GitHub, with the files of `head` checked out, and what differs
/// between them.
fn fetched(repo: &Repo, base: &str, head: &str) -> Result<(tempfile::TempDir, String), String> {
    let folder = own_repository()?;
    let credentials = github::credentials(&github::program()?);
    let address = repo.clone_address();
    let mut args = vec!["fetch", "--quiet", "--depth=1", "--no-tags", "--no-recurse-submodules", &address];
    args.extend([base, head].into_iter().filter(|sha| *sha != EMPTY_TREE));
    own_git(folder.path(), Tool::GitHub, None, &credentials, &args)?;
    own_git(folder.path(), Tool::Git, None, &[], &["checkout", "--quiet", "--detach", head])?;
    let mut args = diff_args(&[base, head]);
    args.splice(1..1, ["--text", "--no-color", "--no-ext-diff", "--no-textconv"]);
    let patch = own_git(folder.path(), Tool::Git, None, &["core.quotePath=false".into()], &args)?;
    Ok((folder, patch))
}

/// The first line of a message, and the rest.
fn message(text: &str) -> (String, String) {
    let (title, rest) = text.trim().split_once('\n').unwrap_or((text.trim(), ""));
    (crate::views::one_line(title), rest.trim().to_string())
}

/// The pull request of the branch that is checked out.
fn pull_of_checkout(root: &Path, repo: &Repo) -> Result<u64, String> {
    let branch = git_text(root, &["rev-parse", "--abbrev-ref", "HEAD"])?.trim().to_string();
    let set = |key: &str| {
        let found = git_text(root, &["config", "--get", &format!("branch.{branch}.{key}")]).ok()?;
        Some(found.trim().to_string()).filter(|v| !v.is_empty())
    };
    let followed = set("merge").unwrap_or_default();
    // `gh pr checkout` follows this for a fork that it cannot push to.
    if let Some(number) = followed.strip_prefix("refs/pull/").and_then(|rest| rest.split('/').next()?.parse().ok()) {
        return Ok(number);
    }
    let remote = set("pushRemote").or_else(|| set("remote")).unwrap_or_else(|| "origin".into());
    let from = if remote.contains([':', '/']) { Repo::of_remote(&remote) } else { remote_repo(root, &remote) };
    let owner = from.map_or_else(|| repo.owner.clone(), |r| r.owner);
    // A branch can have another name on GitHub, and one that was made from main often follows main.
    let found = github::pull_of_branch(repo, &branch, &owner);
    match followed.strip_prefix("refs/heads/").filter(|name| *name != branch) {
        Some(name) => found.or_else(|why| github::pull_of_branch(repo, name, &owner).map_err(|_| why)),
        None => found,
    }
}

impl Target {
    /// Find the change and get its files. `path` is the project that is open or the current folder.
    pub fn open(&self, path: &Path) -> Result<Opened, String> {
        let root = toplevel(path);
        let here = || root.as_deref().ok_or_else(|| format!("{} is not in a git repository", path.display()));
        match self {
            Target::Project => Ok(Opened {
                subject: Subject { kind: Kind::Project, words: "All of the code".into(), ..Subject::default() },
                description: String::new(),
                root: path.to_path_buf(),
                patch: String::new(),
                said: Vec::new(),
                in_place: true,
                _folder: None,
            }),
            Target::Changes { base } => changes(here()?, base.as_deref()),
            Target::Commit(rev) => {
                let root = here()?;
                let sha = resolve(root, rev)?;
                let base = match resolve(root, &format!("{sha}^")) {
                    Ok(parent) => parent,
                    Err(_) if git_text(root, &["rev-parse", "--is-shallow-repository"]).is_ok_and(|s| s.trim() == "true") => {
                        return Err(format!("the history of this clone ends at {}, so what it changed is not known", short(&sha)));
                    }
                    Err(_) => EMPTY_TREE.into(),
                };
                let (title, description) = message(&git_text(root, &["log", "-1", "--format=%B", &sha])?);
                let words = format!("Commit {}", short(&sha));
                committed(root, Subject { kind: Kind::Commit, words, title, repo: repo_of(root), base, head: sha, ..Subject::default() }, description)
            }
            Target::Range { from, to, merge } => {
                let root = here()?;
                let (mut base, head) = (resolve(root, from)?, resolve(root, to)?);
                if *merge {
                    let found = git_text(root, &["merge-base", &base, &head]);
                    base = found.map_err(|_| format!("{from} and {to} have no commit in common"))?.trim().to_string();
                }
                let dots = if *merge { "..." } else { ".." };
                let words = format!("{from}{dots}{to}");
                let log = git_text(root, &["log", "--format=%s", "--max-count=50", &format!("{base}..{head}")])?;
                committed(root, Subject { kind: Kind::Range, words, base, head, ..Subject::default() }, log)
            }
            Target::Pull { repo, number } => {
                let repo = repo.clone().map_or_else(|| needs_repo(root.as_deref()), Ok)?;
                pull(repo, *number)
            }
            Target::BranchPull => {
                let root = here()?;
                let repo = needs_repo(Some(root))?;
                let number = pull_of_checkout(root, &repo)?;
                pull(repo, number)
            }
            Target::RemoteCommit { repo, sha } => {
                let (head, parent, said, url) = github::commit(repo, sha)?;
                let base = parent.unwrap_or_else(|| EMPTY_TREE.into());
                let (folder, patch) = fetched(repo, &base, &head)?;
                let (title, description) = message(&said);
                let words = format!("Commit {} of {}", short(&head), repo.words());
                let subject = Subject { kind: Kind::Commit, words, title, repo: Some(repo.clone()), number: None, base, head, url: Some(url) };
                Ok(Opened { subject, description, root: folder.path().to_path_buf(), patch, said: Vec::new(), in_place: false, _folder: Some(folder) })
            }
        }
    }
}

/// What differs from the merge base with `base`, with what is not committed.
fn changes(root: &Path, base: Option<&str>) -> Result<Opened, String> {
    let name = base.map_or_else(|| default_base(root), |b| Ok(b.to_string()))?;
    let base = resolve(root, &name)?;
    let base = git_text(root, &["merge-base", &base, "HEAD"])
        .map_err(|_| format!("{name} has no commit in common with HEAD (a shallow clone lacks them)"))?
        .trim()
        .to_string();
    let mut patch = diff(root, &[&base])?;
    patch.push_str(&untracked(root)?);
    let log = git_text(root, &["log", "--format=%s", "--max-count=50", &format!("{base}..HEAD")])?;
    let subject = Subject { words: format!("Changes since {name}"), base, ..Subject::default() };
    Ok(Opened { subject, description: log, root: root.to_path_buf(), patch, said: Vec::new(), in_place: true, _folder: None })
}

fn committed(root: &Path, subject: Subject, description: String) -> Result<Opened, String> {
    let patch = diff(root, &[&subject.base, &subject.head])?;
    let folder = checkout(root, &subject.head)?;
    Ok(Opened { subject, description, root: folder.path().to_path_buf(), patch, said: Vec::new(), in_place: false, _folder: Some(folder) })
}

fn pull(repo: Repo, number: u64) -> Result<Opened, String> {
    let Pull { title, body, url, base, head, .. } = github::pull(&repo, number)?;
    let base = github::merge_base(&repo, &base, &head)?;
    let said = github::said(&repo, number)?;
    let (folder, patch) = fetched(&repo, &base, &head)?;
    let subject = Subject {
        kind: Kind::Pull,
        words: format!("Pull request {number} of {}", repo.words()),
        title: crate::views::one_line(&title),
        repo: Some(repo),
        number: Some(number),
        base,
        head,
        url: Some(url),
    };
    Ok(Opened { subject, description: body, root: folder.path().to_path_buf(), patch, said, in_place: false, _folder: Some(folder) })
}
