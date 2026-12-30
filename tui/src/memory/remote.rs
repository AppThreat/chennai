//! Sending shared facts to a remote and fetching those of others.
//!
//! Git would take programs, proxies and other addresses from the configuration of the repository,
//! which the project may have written. A server can also ask for any object that the repository has.
//! So no command that uses the network runs in the repository. Its configuration is read once and
//! vetted, and each command runs in an empty repository of its own in the temp folder of this run,
//! which gets the address and the settings of the user. It has none of the objects of the project:
//! what is sent is made in it from the notes that are given, and what is fetched is read in it and
//! goes away with it.

use super::record::clean_line;
use super::repo::{
    Error, NoteMap, Notes, Objects, Oid, REPOSITORY_VARS, RefName, Repo, complaint, failed, is_key, is_remote_name,
};
use crate::agent::markdown::visible;
use crate::agent::shell::{NULL_DEVICE, set_through_env, without_other_history};
use crate::shared::places;
use crate::shared::run::{self, Launch, Tool};
use crate::shared::sandbox;
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::Duration;

/// Where the shared facts of all authors lie, here and at the remote.
const SHARED: &str = "refs/notes/chennai/shared/";
/// The most authors of a remote that are looked at.
pub const MAX_AUTHORS: usize = 1000;
/// The most that a remote may answer when it is asked for its refs.
const MAX_ANSWER: usize = 4 * 1024 * 1024;
/// The most that git may print about objects that were fetched.
const MAX_LISTING: usize = 64 * 1024 * 1024;
/// The most lines of what a remote says that are shown, and the most characters of each.
const MAX_SAID: usize = 20;
const MAX_LINE: usize = 300;
const MAX_ADDRESS: usize = 300;
const ASK_LIMIT: Duration = Duration::from_secs(60);
const TRANSFER_LIMIT: Duration = Duration::from_secs(300);
/// For commands that only look at settings or work in the empty repository.
const LOCAL_LIMIT: Duration = Duration::from_secs(30);

/// Why nothing was sent or fetched, before any connection.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("{0:?} is not the name of a remote of this repository")]
    Unknown(String),
    /// The configuration of the repository has a setting that could start a program, or lead
    /// somewhere else.
    #[error("the configuration of the repository sets {0}, which could start a program or lead elsewhere; set it in your own configuration, or remove it")]
    Setting(String),
    #[error("{0} has several values, so it is not clear where to send to")]
    Several(String),
    #[error("{shown} is not used: {why}")]
    Address { shown: String, why: &'static str },
    #[error("git has no network in the sandbox; use --sandbox off for this command")]
    Sandboxed,
    #[error(transparent)]
    Repo(#[from] Error),
}

/// The authors who shared facts at a remote.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Authors {
    /// The key of each and the commit of their facts, in the order of the keys.
    pub found: Vec<(String, Oid)>,
    /// Refs that name no key.
    pub malformed: usize,
    /// Keys after the first [`MAX_AUTHORS`].
    pub beyond: usize,
}

/// The facts of an author at the remote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct There {
    /// The commit of them, and `None` when there are none.
    pub tip: Option<Oid>,
    /// What it says, or why it cannot be read.
    pub notes: Result<Notes, Error>,
}

/// What sending came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pushed {
    UpToDate,
    Sent,
    /// Refused: the remote is not as it was seen before.
    Moved,
    /// The remote did not take it.
    Rejected(String),
}

/// A remote whose configuration was vetted.
#[derive(Debug)]
pub struct Remote {
    name: String,
    url: String,
    push_url: Option<String>,
    /// The settings of the user, as they hold in the repository.
    settings: Vec<Setting>,
    /// The headers for requests that the repository sets, as actions/checkout does.
    headers: Vec<Setting>,
    exposing: Vec<String>,
    allow_local: bool,
    destination: String,
    push_destination: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Setting {
    /// Whether the project could have written it.
    theirs: bool,
    /// The section and the name are in lower case.
    key: String,
    /// `None` for a name without `=`, which means true.
    value: Option<String>,
}

impl Setting {
    fn is_true(&self) -> bool {
        self.value.as_deref().is_none_or(|v| !matches!(v.to_ascii_lowercase().as_str(), "" | "0" | "false" | "no" | "off"))
    }

    fn new(key: String, value: &str) -> Setting {
        Setting { theirs: false, key, value: Some(value.to_string()) }
    }
}

/// Which address a command uses.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Way {
    Fetch,
    Push,
}

/// An empty repository that a command runs in. It goes when it is dropped.
struct Clean {
    dir: tempfile::TempDir,
    /// Variables for every command, which only the tests set.
    env: Vec<(String, OsString)>,
    sha256: bool,
    allow_local: bool,
}

impl Clean {
    fn git_dir(&self) -> PathBuf {
        self.dir.path().join("git")
    }

    fn run(&self, args: &[&str], input: Option<Vec<u8>>, limit: Duration, most: usize) -> Result<Output, Error> {
        let mut command = Launch::new(Tool::Git, Path::new("git"));
        for (name, value) in &self.env {
            command.env(name, value);
        }
        for name in REPOSITORY_VARS.iter().chain(&["GIT_CONFIG_PARAMETERS", "GIT_CONFIG_SYSTEM", "GIT_CONFIG"]) {
            command.env_remove(name);
        }
        without_other_history(&mut command);
        let null = |key: &str| (key.to_string(), NULL_DEVICE.to_string());
        let set = |key: &str, value: &str| (key.to_string(), value.to_string());
        set_through_env(
            &mut command,
            &[
                null("core.hooksPath"),
                set("advice.graftFileDeprecated", "false"),
                set("transfer.fsckObjects", "true"),
                set("fetch.fsckObjects", "true"),
                set("transfer.bundleURI", "false"),
                set("promisor.acceptFromServer", "none"),
                set("fetch.writeCommitGraph", "false"),
                set("push.pushOption", ""),
                set("maintenance.auto", "false"),
                set("gc.auto", "0"),
            ],
        );
        command
            .current_dir(self.dir.path())
            .env("GIT_DIR", self.git_dir())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", self.dir.path().join("user.config"))
            .env("GIT_ALLOW_PROTOCOL", if self.allow_local { "https:ssh:file" } else { "https:ssh" })
            .env("LC_ALL", "C")
            // The command is in a process group of its own, where reading from the terminal would stop
            // it. A login comes from the helper or the agent of the user.
            .env("GIT_TERMINAL_PROMPT", "0")
            .args(args);
        if crate::shared::environment::var_os("SSH_ASKPASS_REQUIRE").is_none() {
            command.env("SSH_ASKPASS_REQUIRE", "force");
        }
        command.output_within(input, limit, most).map_err(|e| failed(&e, limit))
    }

    fn network(&self, args: &[&str], limit: Duration) -> Result<Output, Error> {
        self.run(args, None, limit, MAX_ANSWER)
    }
}

impl Objects for Clean {
    fn is_sha256(&self) -> bool {
        self.sha256
    }

    fn ask(&self, args: &[&str], input: Option<Vec<u8>>) -> Result<Output, Error> {
        self.run(args, input, LOCAL_LIMIT, MAX_LISTING)
    }

    fn add(&self, args: &[&str], input: Vec<u8>) -> Result<Oid, Error> {
        self.named_by(self.ask(args, Some(input))?)
    }
}

impl Remote {
    /// Vet the remote `name` of the repository. Nothing is sent yet. Only with `allow_local` may it be
    /// a folder of this machine.
    pub fn open(repo: &Repo, name: &str, allow_local: bool) -> Result<Remote, Refusal> {
        if sandbox::mode() != sandbox::Mode::Off {
            return Err(Refusal::Sandboxed);
        }
        if !is_remote_name(name) {
            return Err(Refusal::Unknown(visible(name).chars().take(80).collect()));
        }
        // A value that is not Unicode could not be passed on as it is.
        let text = String::from_utf8(settings_of(repo)?).map_err(|_| Error::Git("the configuration is not UTF-8".into()))?;
        let mut remote = vet(parsed(&text), name, allow_local)?;
        remote.exposing.extend(exposing_files(repo));
        remote.exposing.extend(repo.leading_to_private()?);
        let clean = remote.clean(repo, Way::Fetch)?;
        let address = |args: &[&str]| -> Result<String, Refusal> {
            let output = clean.network(args, LOCAL_LIMIT)?;
            if !output.status.success() {
                return Err(remote.failure(&output).into());
            }
            Ok(String::from_utf8_lossy(&output.stdout).trim_end_matches(['\r', '\n']).to_string())
        };
        // The settings of the user may write another address, so what git makes of it counts.
        let url = address(&["ls-remote", "--get-url", name])?;
        let push_url = address(&["remote", "get-url", "--push", name])?;
        let (destination, push_destination) =
            (check_address(&url, allow_local, repo)?, check_address(&push_url, allow_local, repo)?);
        (remote.destination, remote.push_destination) = (destination, push_destination);
        // From here on the addresses are used as they were checked, and none is written anew.
        (remote.url, remote.push_url) = (url, Some(push_url));
        remote.settings.retain(|s| !s.key.starts_with("url."));
        Ok(remote)
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Where facts are fetched from, without a password.
    pub fn destination(&self) -> &str {
        &self.destination
    }

    /// Where facts are sent to, without a password.
    pub fn push_destination(&self) -> &str {
        &self.push_destination
    }

    /// The settings with which a plain `git push` of the user would send the private facts too, such
    /// as `remote.origin.mirror`. The user has to be warned of them.
    pub fn exposing(&self) -> &[String] {
        &self.exposing
    }

    /// Ask the remote who shared facts there. Those of `wanted` are found among however many others,
    /// since everybody who can write to the remote can add authors.
    pub fn list_authors(&self, repo: &Repo, wanted: &BTreeSet<String>) -> Result<Authors, Error> {
        let clean = self.clean(repo, Way::Fetch)?;
        let said = self.refs_there(&clean, &format!("{SHARED}*"))?;
        let mut authors = Authors::default();
        let mut found = BTreeSet::new();
        for (name, oid) in said {
            let Some(key) = name.strip_prefix(SHARED) else { continue };
            if is_key(key) {
                found.insert((key.to_string(), oid));
            } else {
                authors.malformed += 1;
            }
        }
        authors.beyond = found.len().saturating_sub(MAX_AUTHORS);
        let (first, others): (Vec<_>, Vec<_>) = found.into_iter().partition(|(key, _)| wanted.contains(key));
        authors.found = first.into_iter().chain(others).take(MAX_AUTHORS).collect();
        Ok(authors)
    }

    fn refs_there(&self, clean: &Clean, pattern: &str) -> Result<Vec<(String, Oid)>, Error> {
        let output = clean.network(&["ls-remote", "--refs", "--", &self.name, pattern], ASK_LIMIT)?;
        if !output.status.success() {
            return Err(self.failure(&output));
        }
        let said = String::from_utf8_lossy(&output.stdout).into_owned();
        let refs = said.lines().filter_map(|line| line.split_once('\t'));
        Ok(refs.filter_map(|(oid, name)| Some((name.to_string(), Oid::parse(oid)?))).collect())
    }

    /// What the remote says about each of `keys`, as nobody has checked it yet. Nothing of it is kept.
    pub fn fetch(&self, repo: &Repo, keys: &[&str]) -> Vec<Result<Notes, Error>> {
        // One connection for all. When that fails, one for each, so that what is wrong with the facts
        // of one author keeps nobody else's away.
        if keys.len() > 1
            && let Ok(clean) = self.transfer(repo, Way::Fetch, keys)
        {
            return keys.iter().map(|key| fetched(&clean, key)).collect();
        }
        keys.iter().map(|key| fetched(&self.transfer(repo, Way::Fetch, &[key])?, key)).collect()
    }

    /// Get the last commit of the shared facts of `keys`, into an empty repository.
    fn transfer(&self, repo: &Repo, way: Way, keys: &[&str]) -> Result<Clean, Error> {
        let clean = self.clean(repo, way)?;
        let refspecs = keys.iter().map(|key| Ok(format!("{}:refs/new/{key}", RefName::shared(key)?)));
        let refspecs: Vec<String> = refspecs.collect::<Result<_, Error>>()?;
        let mut args = vec![
            "fetch",
            "--quiet",
            "--depth=1",
            "--no-tags",
            "--no-recurse-submodules",
            "--no-write-fetch-head",
            "--no-auto-maintenance",
            "--no-prune",
            "--refmap=",
            "--",
            &self.name,
        ];
        args.extend(refspecs.iter().map(String::as_str));
        let output = clean.network(&args, TRANSFER_LIMIT)?;
        if output.status.success() { Ok(clean) } else { Err(self.failure(&output)) }
    }

    /// The shared facts of `key` where [`Remote::push`] sends to.
    pub fn look(&self, repo: &Repo, key: &str) -> Result<There, Error> {
        let name = RefName::shared(key)?.to_string();
        let found = self.refs_there(&self.clean(repo, Way::Push)?, &name)?;
        let Some((_, seen)) = found.into_iter().find(|(there, _)| *there == name) else {
            return Ok(There { tip: None, notes: Ok(Notes::default()) });
        };
        let notes = self.transfer(repo, Way::Push, &[key]).and_then(|clean| fetched(&clean, key));
        // They can have changed since the first question. What was read is what counts.
        let tip = notes.as_ref().ok().and_then(|notes| notes.tip.clone());
        Ok(There { tip: tip.or(Some(seen)), notes })
    }

    /// Put `notes`, which are all shared facts of `key`, in the place of what the remote has, when that
    /// is still the commit `seen`. `None` stands for a remote that had nothing. The commit has no
    /// parent, so what is left out can no longer be reached there.
    pub fn push(&self, repo: &Repo, key: &str, notes: &NoteMap, seen: Option<&Oid>) -> Result<Pushed, Error> {
        let clean = self.clean(repo, Way::Push)?;
        let commit = clean.write_afresh(notes)?;
        if seen == Some(&commit) {
            return Ok(Pushed::UpToDate);
        }
        let name = RefName::shared(key)?;
        let refspec = format!("{commit}:{name}");
        let lease = format!("--force-with-lease={name}:{}", seen.map_or("", Oid::as_str));
        let args = [
            "push",
            "--porcelain",
            "--no-verify",
            "--no-follow-tags",
            "--no-signed",
            "--recurse-submodules=no",
            &lease,
            "--",
            &self.name,
            &refspec,
        ];
        let output = clean.network(&args, TRANSFER_LIMIT)?;
        let said = String::from_utf8_lossy(&output.stdout).into_owned();
        // `<flag>\t<from>:<to>\t<summary> (<reason>)`
        let line = said.lines().find(|line| line.split('\t').nth(1) == Some(refspec.as_str()));
        let refused = line.filter(|line| line.starts_with('!')).and_then(|line| line.split('\t').nth(2));
        match refused {
            Some(why) if why.starts_with("[rejected]") => Ok(Pushed::Moved),
            Some(why) => Ok(Pushed::Rejected(self.said(&format!("{why}\n{}", String::from_utf8_lossy(&output.stderr))))),
            None if output.status.success() && line.is_some() => Ok(Pushed::Sent),
            None => Err(self.failure(&output)),
        }
    }

    // -----------------------------------------------------------------------
    // The empty repository
    // -----------------------------------------------------------------------

    fn clean(&self, repo: &Repo, way: Way) -> Result<Clean, Error> {
        let make = || -> std::io::Result<Clean> {
            let (dir, env) = (run::temp_dir("memory")?, repo.env.clone());
            let clean = Clean { dir, env, sha256: repo.is_sha256(), allow_local: self.allow_local };
            let git = clean.git_dir();
            // Made by hand, since `git init` would copy the hooks of a template.
            for folder in ["objects", "refs"] {
                std::fs::create_dir_all(git.join(folder))?;
            }
            std::fs::write(git.join("HEAD"), "ref: refs/heads/none\n")?;
            let mut own = vec![
                Setting::new("core.repositoryformatversion".into(), if repo.is_sha256() { "1" } else { "0" }),
                Setting::new("core.bare".into(), "true"),
            ];
            if repo.is_sha256() {
                own.push(Setting::new("extensions.objectformat".into(), "sha256"));
            }
            let sent_to = self.push_url.as_ref();
            let url = sent_to.filter(|_| way == Way::Push).unwrap_or(&self.url);
            own.push(Setting::new(format!("remote.{}.url", self.name), url));
            if way == Way::Fetch {
                own.extend(sent_to.map(|url| Setting::new(format!("remote.{}.pushurl", self.name), url)));
            }
            own.extend(self.headers.iter().cloned());
            std::fs::write(git.join("config"), config_text(&own))?;
            // A remote that is a folder of this machine reads this too, and starts its own hooks.
            let mut user = self.settings.clone();
            user.push(Setting::new("core.hookspath".into(), NULL_DEVICE));
            std::fs::write(clean.dir.path().join("user.config"), config_text(&user))?;
            Ok(clean)
        };
        make().map_err(|e| Error::Git(e.to_string()))
    }

    fn failure(&self, output: &Output) -> Error {
        let said = self.said(&String::from_utf8_lossy(&output.stderr));
        Error::Remote(if said.is_empty() { complaint(output) } else { said })
    }

    /// What git and the server wrote, without passwords. The two cannot be told apart, and a server
    /// could write lines that look like those of chennai, so each says where it is from.
    fn said(&self, text: &str) -> String {
        let breaks = ['\n', '\r', '\u{b}', '\u{c}', '\u{85}', '\u{2028}', '\u{2029}'];
        let secrets = self.headers.iter().chain(&self.settings).filter(|s| s.key.ends_with(".extraheader"));
        let secrets: Vec<&str> = secrets.filter_map(|s| s.value.as_deref()).filter(|v| !v.is_empty()).collect();
        let lines = text.split(breaks).map(clean_line).filter(|line| !line.is_empty()).take(MAX_SAID);
        let line = |line: String| {
            let line = secrets.iter().fold(without_login(&line), |line, secret| line.replace(secret, "***"));
            format!("remote said: {}", line.chars().take(MAX_LINE).collect::<String>())
        };
        lines.map(line).collect::<Vec<_>>().join("\n")
    }
}

/// What was fetched of `key` into `clean`.
fn fetched(clean: &Clean, key: &str) -> Result<Notes, Error> {
    let name = format!("refs/new/{key}");
    clean.read_commit(&clean.named_by(clean.ask(&["rev-parse", "--verify", &name], None)?)?)
}

/// Everything that git reads as configuration in the repository, in the order in which it counts.
fn settings_of(repo: &Repo) -> Result<Vec<u8>, Error> {
    let mut command = Launch::new(Tool::Git, Path::new("git"));
    for (name, value) in &repo.env {
        command.env(name, value);
    }
    for name in &REPOSITORY_VARS {
        command.env_remove(name);
    }
    command.current_dir(repo.root()).args(["config", "--list", "--show-scope", "-z"]);
    let output = command.output_within(None, LOCAL_LIMIT, MAX_ANSWER).map_err(|e| failed(&e, LOCAL_LIMIT))?;
    if !output.status.success() {
        return Err(Error::Git(without_login(&complaint(&output))));
    }
    Ok(output.stdout)
}

fn parsed(said: &str) -> Vec<Setting> {
    let fields: Vec<&str> = said.split('\0').collect();
    let settings = fields.as_chunks::<2>().0.iter().map(|[scope, setting]| {
        let (key, value) = setting.split_once('\n').map_or((*setting, None), |(key, value)| (key, Some(value.to_string())));
        Setting { theirs: !matches!(*scope, "system" | "global" | "command"), key: key.to_string(), value }
    });
    settings.collect()
}

/// Look at all settings for the remote `name`: refuse those of the project that could start a program
/// or lead elsewhere, and keep those of the user.
fn vet(settings: Vec<Setting>, name: &str, allow_local: bool) -> Result<Remote, Refusal> {
    let ours = format!("remote.{name}.");
    if let Some(bad) = settings.iter().find(|s| s.theirs && is_refused(s, &ours)) {
        return Err(Refusal::Setting(without_login(&visible(&bad.key))));
    }
    let one = |what: &str| {
        let key = format!("{ours}{what}");
        let mut values: Vec<String> = Vec::new();
        for setting in settings.iter().filter(|s| s.key == key) {
            match setting.value.as_deref().unwrap_or_default() {
                // An empty one takes back those before it.
                "" => values.clear(),
                value => values.push(value.to_string()),
            }
        }
        if values.len() > 1 { Err(Refusal::Several(key)) } else { Ok(values.pop()) }
    };
    let url = one("url")?.ok_or_else(|| Refusal::Unknown(name.to_string()))?;
    let push_url = one("pushurl")?;
    for url in [Some(&url), push_url.as_ref()].into_iter().flatten() {
        plain_address(url)?;
    }
    let exposing = exposing_in(&settings);
    let headers = settings.iter().filter(|s| s.theirs && is_scoped_header(&s.key)).cloned().collect();
    let settings = settings.into_iter().filter(|s| !s.theirs && is_kept(&s.key, &ours)).collect();
    Ok(Remote {
        name: name.to_string(),
        url,
        push_url,
        settings,
        headers,
        exposing,
        allow_local,
        destination: String::new(),
        push_destination: String::new(),
    })
}

/// Whether a setting of the project keeps its remote from being used. The others have no effect,
/// because they are not passed on. These are the ones that the user may have set for a reason, so
/// going on without them could fail or lead to another place than `git push` does.
fn is_refused(setting: &Setting, ours: &str) -> bool {
    let key = setting.key.as_str();
    let programs = ["core.sshcommand", "core.gitproxy", "core.askpass", "core.alternaterefscommand", "ssh.variant"];
    if programs.contains(&key) || ["credential.", "url.", "protocol."].iter().any(|s| key.starts_with(s)) {
        return true;
    }
    if key.starts_with("http.") {
        let clean = setting.value.as_deref().is_some_and(|v| !v.chars().any(char::is_control));
        return !(is_scoped_header(key) && clean);
    }
    let named = key.strip_prefix(ours);
    named.is_some_and(|what| matches!(what, "uploadpack" | "receivepack" | "proxy" | "proxyauthmethod" | "vcs" | "serveroption"))
}

/// Whether `key` is a header for one address, which is how actions/checkout passes its token. One
/// for every address would be sent wherever the remote leads.
fn is_scoped_header(key: &str) -> bool {
    key.strip_prefix("http.").and_then(|k| k.strip_suffix(".extraheader")).is_some_and(|url| url.starts_with("https://"))
}

/// Whether a setting of the user is passed on. Files that it includes were read already, and their
/// conditions would not hold in the empty repository.
fn is_kept(key: &str, ours: &str) -> bool {
    let dropped = ["include.", "includeif.", "hook.", "remotes.", "extensions."];
    let other = ["core.hookspath", "core.alternaterefscommand", "core.worktree", "core.bare", "core.repositoryformatversion"];
    if dropped.iter().any(|section| key.starts_with(section)) || other.contains(&key) {
        return false;
    }
    if key.starts_with("remote.") {
        let what = key.strip_prefix(ours).unwrap_or_default();
        return matches!(what, "uploadpack" | "receivepack" | "proxy" | "proxyauthmethod" | "serveroption");
    }
    true
}

/// The settings of all remotes with which a plain `git push` of the user would send the private
/// facts. The names in them can come from the project, so they are for the user and not for a model.
pub fn exposing(repo: &Repo) -> Result<Vec<String>, Error> {
    let mut exposing = exposing_in(&parsed(&String::from_utf8_lossy(&settings_of(repo)?)));
    exposing.extend(exposing_files(repo));
    exposing.extend(repo.leading_to_private()?);
    Ok(exposing)
}

fn exposing_in(settings: &[Setting]) -> Vec<String> {
    let exposes = |s: &&Setting| {
        let value = s.value.as_deref().unwrap_or_default();
        s.key.starts_with("remote.") && (s.key.ends_with(".mirror") && s.is_true() || s.key.ends_with(".push") && sends_private(value))
    };
    let mut exposing: Vec<String> = settings.iter().filter(exposes).map(|s| clean_line(&s.key)).collect();
    exposing.dedup();
    exposing
}

/// Whether a refspec for pushing can take in a private ref. Rather one too many is named.
fn sends_private(refspec: &str) -> bool {
    // Where the file system does not tell letter cases apart, git finds a ref in either.
    let refspec = refspec.to_ascii_lowercase();
    let from = refspec.trim().trim_start_matches('+').split(':').next().unwrap_or_default();
    // Git finds `notes/x` as `refs/notes/x` too.
    let full = |from: &str| if from.is_empty() || from.starts_with('r') { from.to_string() } else { format!("refs/{from}") };
    let private = "refs/notes/chennai/private/";
    match from.split_once('*') {
        Some((before, _)) => [before, &full(before)].iter().any(|b| private.starts_with(*b) || b.starts_with(private)),
        None => from.contains("chennai/private"),
    }
}

/// Old git kept remotes in files of their own, and still reads them.
fn exposing_files(repo: &Repo) -> Vec<String> {
    const MOST: usize = 1000;
    let mut folders = vec!["remotes".to_string(), "branches".to_string()];
    let (mut exposing, mut looked) = (Vec::new(), 0);
    while let Some(folder) = folders.pop() {
        for file in std::fs::read_dir(repo.git_folder().join(&folder)).into_iter().flatten().flatten() {
            let name = format!("{folder}/{}", file.file_name().to_string_lossy());
            looked += 1;
            if looked > MOST {
                return exposing;
            }
            if file.path().is_dir() {
                folders.push(name);
                continue;
            }
            // Through a link too, but never into a pipe.
            let plain = std::fs::metadata(file.path()).is_ok_and(|m| m.is_file() && m.len() <= MAX_ANSWER as u64);
            let text = if plain { std::fs::read(file.path()).unwrap_or_default() } else { Vec::new() };
            let text = String::from_utf8_lossy(&text);
            let mut specs = text.lines().filter_map(|line| line.trim_start().strip_prefix("Push:"));
            if specs.any(sends_private) || text.to_ascii_lowercase().contains("chennai/private") {
                exposing.push(clean_line(&format!(".git/{name}")));
            }
        }
    }
    exposing
}

/// The text of a configuration file with these settings.
fn config_text(settings: &[Setting]) -> String {
    let mut text = String::new();
    for setting in settings {
        let Some((section, rest)) = setting.key.split_once('.') else { continue };
        let name = match rest.rsplit_once('.') {
            // No file can hold such a name.
            Some((sub, _)) if sub.contains('\n') => continue,
            Some((sub, name)) => {
                text.push_str(&format!("[{section} \"{}\"]\n", sub.replace('\\', "\\\\").replace('"', "\\\"")));
                name
            }
            None => {
                text.push_str(&format!("[{section}]\n"));
                rest
            }
        };
        match &setting.value {
            Some(value) => {
                let value = value.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n");
                text.push_str(&format!("\t{name} = \"{value}\"\n"));
            }
            None => text.push_str(&format!("\t{name}\n")),
        }
    }
    text
}

/// Refuse an address that would be read as something else, before git sees it.
fn plain_address(url: &str) -> Result<(), Refusal> {
    let refuse = |why| Err(Refusal::Address { shown: shown(url), why });
    if url.starts_with('-') {
        return refuse("it would be read as an option");
    }
    if url.chars().any(|c| c.is_control() || c.is_whitespace()) || visible(url) != url {
        return refuse("it has characters that cannot be seen");
    }
    if url.split_once("::").is_some_and(|(helper, _)| helper.bytes().all(|b| b.is_ascii_alphanumeric())) {
        return refuse("it starts a program");
    }
    Ok(())
}

/// The address as it is shown, when it is one that may be used. It is put together from the parts that
/// were checked, and what programs could read in two ways is refused.
fn check_address(url: &str, allow_local: bool, repo: &Repo) -> Result<String, Refusal> {
    plain_address(url)?;
    let refuse = |why| Err(Refusal::Address { shown: shown(url), why });
    let (scheme, rest) = url.split_once("://").map_or((None, url), |(scheme, rest)| (Some(scheme), rest));
    if scheme == Some("file") || scheme.is_none() && Path::new(url).is_absolute() {
        if !allow_local {
            return refuse("it is a folder of this machine; --allow-local-remote allows that");
        }
        // Git reads `%68` in such an address as `h`, and not in a plain path.
        if scheme.is_some() && rest.contains('%') {
            return refuse("it has a % in it, which stands for another character");
        }
        if !Path::new(rest).is_absolute() {
            return refuse("it is not a full path");
        }
        // Git starts the hooks of such a repository, and the project would have written them. It also
        // looks for a folder with `.git` at the end of its name.
        let real = [places::resolved(Path::new(rest)), places::resolved(Path::new(&format!("{}.git", rest.trim_end_matches('/'))))];
        let own = repo.folders();
        if real.iter().any(|real| own.iter().any(|own| real.starts_with(own))) {
            return refuse("it is inside of the project");
        }
        return Ok(shown(url));
    }
    if url.contains(['?', '#', '\\']) {
        return refuse("it has a character in it that hides which host is meant");
    }
    let (authority, path) = match scheme {
        Some("https" | "ssh") => rest.split_once('/').unwrap_or((rest, "")),
        Some(_) => return refuse("only https and ssh are used"),
        // `user@host:path`, where the host ends before any slash.
        None => match url.split_once(':').filter(|(host, _)| !host.contains('/')) {
            Some(parts) => parts,
            None => return refuse("it is not a full address"),
        },
    };
    // For ssh, git replaces `%2f` by a slash before it looks for the host.
    if scheme == Some("ssh") && rest.contains('%') {
        return refuse("it has a % in it, which stands for another character");
    }
    let host = authority.split_once('@').map_or(authority, |(_, host)| host);
    let (name, port) = match host.rsplit_once(':') {
        Some((name, port)) if scheme.is_some() && !port.contains(']') => (name, port),
        _ => (host, ""),
    };
    if authority.starts_with('-') || !is_host(name, scheme.is_some()) || !port.bytes().all(|b| b.is_ascii_digit()) {
        return refuse("the name of its host is not a plain one");
    }
    let shown = match scheme {
        Some(scheme) => format!("{scheme}://{host}/{path}"),
        None => format!("{host}:{path}"),
    };
    Ok(shown.chars().take(MAX_ADDRESS).collect())
}

/// Whether `host` is a name or number. Letters that only look like others are refused, because the
/// user decides by what they see.
fn is_host(host: &str, with_brackets: bool) -> bool {
    let inner = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).filter(|_| with_brackets);
    if let Some(number) = inner {
        return !number.is_empty() && number.bytes().all(|b| b.is_ascii_hexdigit() || matches!(b, b':' | b'.'));
    }
    let plain = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_');
    !host.is_empty() && !host.starts_with(['-', '.']) && host.bytes().all(plain)
}

/// An address that was not checked, or is a folder: without its login, and without what follows `?`,
/// where a token can be.
fn shown(url: &str) -> String {
    let url = without_login(&clean_line(url));
    let url = if url.contains("://") && !url.starts_with("file:") { url.split(['?', '#']).next().unwrap_or_default() } else { &url };
    url.chars().take(MAX_ADDRESS).collect()
}

/// `text` without the user and password of the addresses in it.
fn without_login(text: &str) -> String {
    let (mut out, mut rest) = (String::with_capacity(text.len()), text);
    while let Some(at) = rest.find("://") {
        let (before, after) = rest.split_at(at + 3);
        out.push_str(before);
        let end = after.find(|c: char| c.is_whitespace() || matches!(c, '/' | '\'' | '"' | '?' | '#')).unwrap_or(after.len());
        rest = after[..end].rfind('@').map_or(after, |login| &after[login + 1..]);
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests;
