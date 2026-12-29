//! Sending shared facts to a remote and fetching those of others.
//!
//! Git would take programs, proxies and other addresses from the configuration of the repository,
//! which the project may have written. So no command that uses the network runs in the repository.
//! Its configuration is read once and vetted, and the command runs in an empty repository in the
//! temp folder of this run, which gets the address, the settings of the user and nothing else of
//! the project. Only the objects are shared with the real repository.

use super::repo::{Error, Oid, REPOSITORY_VARS, RefName, Repo, complaint, failed, is_key, is_remote_name};
use crate::agent::markdown::visible;
use crate::agent::shell::{NULL_DEVICE, set_through_env, without_other_history};
use crate::shared::run::{self, Launch, Tool};
use crate::shared::sandbox;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::Duration;

/// Where the shared facts of all authors lie, here and at the remote.
const SHARED: &str = "refs/notes/chennai/shared/";
/// The most authors of a remote that are looked at.
pub const MAX_AUTHORS: usize = 1000;
/// The most that a remote may answer when it is asked for its refs.
const MAX_ANSWER: usize = 4 * 1024 * 1024;
const ASK_LIMIT: Duration = Duration::from_secs(60);
const TRANSFER_LIMIT: Duration = Duration::from_secs(300);
const SETTINGS_LIMIT: Duration = Duration::from_secs(30);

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

/// What fetching the facts of one author came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fetched {
    UpToDate(Oid),
    New(Oid),
    Updated { from: Oid, to: Oid },
    /// Refused: what is at the remote does not continue what was fetched before.
    Rewritten { from: Oid, to: Oid },
    /// The same, taken because the user asked for it.
    Replaced { from: Oid, to: Oid },
    /// The remote has nothing of this author.
    Missing,
    Failed(Error),
}

/// What sending came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pushed {
    UpToDate,
    Sent { from: Option<Oid>, to: Oid },
    /// Refused: the remote has something at this commit that is not in what would be sent.
    Rewritten { seen: Oid },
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
}

impl Clean {
    fn git_dir(&self) -> PathBuf {
        self.dir.path().join("git")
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
        let mut remote = vet(settings_of(repo)?, name, allow_local)?;
        let clean = remote.clean(repo, Way::Fetch)?;
        let address = |args: &[&str]| -> Result<String, Refusal> {
            let output = remote.run(repo, &clean, args, SETTINGS_LIMIT)?;
            if !output.status.success() {
                return Err(Error::Git(remote.said(&output)).into());
            }
            Ok(String::from_utf8_lossy(&output.stdout).trim_end_matches(['\r', '\n']).to_string())
        };
        // The settings of the user may write another address, so what git makes of it counts.
        let url = address(&["ls-remote", "--get-url", name])?;
        let push_url = address(&["remote", "get-url", "--push", name])?;
        let (destination, push_destination) =
            (check_address(&url, allow_local, repo)?, check_address(&push_url, allow_local, repo)?);
        (remote.destination, remote.push_destination) = (destination, push_destination);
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
        let said = self.refs_there(repo, &clean, &format!("{SHARED}*"))?;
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

    fn refs_there(&self, repo: &Repo, clean: &Clean, pattern: &str) -> Result<Vec<(String, Oid)>, Error> {
        let output = self.run(repo, clean, &["ls-remote", "--refs", "--", &self.name, pattern], ASK_LIMIT)?;
        if !output.status.success() {
            return Err(Error::Git(self.said(&output)));
        }
        let said = String::from_utf8_lossy(&output.stdout).into_owned();
        let refs = said.lines().filter_map(|line| line.split_once('\t'));
        Ok(refs.filter_map(|(oid, name)| Some((name.to_string(), Oid::parse(oid)?))).collect())
    }

    /// Fetch the facts of `keys`, those that `authors` names, into the refs of this remote. The ref
    /// of an author who rewrote theirs is left as it is, unless their key is in `accept`.
    pub fn fetch(
        &self,
        repo: &Repo,
        authors: &Authors,
        keys: &BTreeSet<String>,
        accept: &BTreeSet<String>,
    ) -> Vec<(String, Fetched)> {
        let mut results = Vec::new();
        let mut wanted: Vec<(&String, RefName)> = Vec::new();
        for key in keys {
            let there = authors.found.iter().find(|(k, _)| k == key);
            let step = RefName::remote(&self.name, key).and_then(|name| Ok((repo.tip(&name)?, name)));
            match (there, step) {
                (_, Err(why)) => results.push((key.clone(), Fetched::Failed(why))),
                (None, _) => results.push((key.clone(), Fetched::Missing)),
                (Some((_, there)), Ok((Some(here), _))) if *there == here => {
                    results.push((key.clone(), Fetched::UpToDate(here)));
                }
                (Some(_), Ok((_, name))) => wanted.push((key, name)),
            }
        }
        // One connection for all. When that fails, one for each, so that what is wrong with the facts
        // of one author keeps nobody else's away.
        let together = if wanted.len() > 1 { self.transfer(repo, &wanted).ok() } else { None };
        for (index, one) in wanted.iter().enumerate() {
            let tip = match &together {
                Some(tips) => tips.get(index).cloned().ok_or(Error::TooLarge),
                None => self.transfer(repo, std::slice::from_ref(one)).and_then(|tips| tips.into_iter().next().ok_or(Error::TooLarge)),
            };
            let (key, name) = one;
            let accepted = accept.contains(*key);
            let fetched = tip.and_then(|to| {
                Ok(match repo.adopt(name, &to, accepted)? {
                    (None, _) => Fetched::New(to),
                    (Some(from), false) if from == to => Fetched::UpToDate(to),
                    (Some(from), false) => Fetched::Rewritten { from, to },
                    (Some(from), true) if accepted && !repo.is_ancestor(&from, &to)? => Fetched::Replaced { from, to },
                    (Some(from), true) => Fetched::Updated { from, to },
                })
            });
            results.push(((*key).clone(), fetched.unwrap_or_else(Fetched::Failed)));
        }
        results.sort_by(|a, b| a.0.cmp(&b.0));
        results
    }

    /// Get the objects of these authors and return the commit of each. No ref of the repository is
    /// changed yet.
    fn transfer(&self, repo: &Repo, wanted: &[(&String, RefName)]) -> Result<Vec<Oid>, Error> {
        let clean = self.clean(repo, Way::Fetch)?;
        // What is here already from this remote, so that it is not sent again. The remote is told
        // these ids, so none of another ref is among them.
        for (key, name) in wanted {
            if let Some(tip) = repo.tip(name)? {
                self.note_known(&clean, key, &tip)?;
            }
        }
        let refspecs: Vec<String> = wanted.iter().map(|(key, _)| format!("{SHARED}{key}:refs/new/{key}")).collect();
        let mut args = vec![
            "fetch",
            "--quiet",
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
        let output = self.run(repo, &clean, &args, TRANSFER_LIMIT)?;
        if !output.status.success() {
            return Err(Error::Git(self.said(&output)));
        }
        let mut tips = Vec::new();
        for (key, name) in wanted {
            let output = self.run(repo, &clean, &["rev-parse", "--verify", &format!("refs/new/{key}")], SETTINGS_LIMIT)?;
            let tip = Oid::parse(String::from_utf8_lossy(&output.stdout).trim());
            tips.push(tip.ok_or_else(|| Error::NotACommit(name.to_string()))?);
        }
        Ok(tips)
    }

    /// Let the empty repository have a ref to an object that is here.
    fn note_known(&self, clean: &Clean, key: &str, tip: &Oid) -> Result<(), Error> {
        let folder = clean.git_dir().join("refs").join("known");
        let write = std::fs::create_dir_all(&folder).and_then(|()| std::fs::write(folder.join(key), format!("{tip}\n")));
        write.map_err(|e| Error::Git(e.to_string()))
    }

    /// The commit of the shared facts of `key` where [`Remote::push`] sends to.
    pub fn seen(&self, repo: &Repo, key: &str) -> Result<Option<Oid>, Error> {
        let name = RefName::shared(key)?.to_string();
        let clean = self.clean(repo, Way::Push)?;
        let found = self.refs_there(repo, &clean, &name)?;
        Ok(found.into_iter().find(|(there, _)| *there == name).map(|(_, oid)| oid))
    }

    /// Send the shared facts of `key`, as they were in the commit `tip` that the user was shown, and
    /// no other ref. The remote is changed only when that continues what it has.
    pub fn push(&self, repo: &Repo, key: &str, tip: &Oid) -> Result<Pushed, Error> {
        let seen = self.seen(repo, key)?;
        match &seen {
            Some(seen) if seen == tip => return Ok(Pushed::UpToDate),
            // One that is not here was sent from another machine. Asking about it would be an error.
            Some(seen) if !repo.is_ancestor(seen, tip).unwrap_or(false) => {
                return Ok(Pushed::Rewritten { seen: seen.clone() });
            }
            _ => {}
        }
        self.send(repo, key, tip, seen, false)
    }

    /// [`Remote::push`] in place of what the remote has, when that is still the commit `seen` that the
    /// user was told of. `None` stands for a remote that had nothing.
    pub fn replace(&self, repo: &Repo, key: &str, tip: &Oid, seen: Option<&Oid>) -> Result<Pushed, Error> {
        if seen == Some(tip) {
            return Ok(Pushed::UpToDate);
        }
        self.send(repo, key, tip, seen.cloned(), true)
    }

    fn send(&self, repo: &Repo, key: &str, tip: &Oid, seen: Option<Oid>, replace: bool) -> Result<Pushed, Error> {
        let name = RefName::shared(key)?;
        // What the remote has already is left out only where it is known to be a part of this.
        repo.check_history(&name, tip, seen.as_ref().filter(|_| !replace))?;
        let clean = self.clean(repo, Way::Push)?;
        let full = name.to_string();
        let refspec = format!("{tip}:{full}");
        let lease = format!("--force-with-lease={full}:{}", seen.as_ref().map_or("", Oid::as_str));
        let mut args = vec![
            "push",
            "--porcelain",
            "--no-verify",
            "--no-follow-tags",
            "--no-signed",
            "--recurse-submodules=no",
        ];
        if replace {
            args.push(&lease);
        }
        args.extend(["--", &self.name, &refspec]);
        let output = self.run(repo, &clean, &args, TRANSFER_LIMIT)?;
        let said = String::from_utf8_lossy(&output.stdout).into_owned();
        // `<flag>\t<from>:<to>\t<summary> (<reason>)`
        let line = said.lines().find(|line| line.split('\t').nth(1) == Some(refspec.as_str()));
        let refused = line.filter(|line| line.starts_with('!')).and_then(|line| line.split('\t').nth(2));
        match refused {
            Some(why) if why.starts_with("[rejected]") => Ok(Pushed::Moved),
            Some(why) => Ok(Pushed::Rejected(format!("{}\n{}", self.hide(why), self.said(&output)))),
            None if output.status.success() && line.is_some() => Ok(Pushed::Sent { from: seen, to: tip.clone() }),
            None => Err(Error::Git(self.said(&output))),
        }
    }

    // -----------------------------------------------------------------------
    // The empty repository
    // -----------------------------------------------------------------------

    fn clean(&self, repo: &Repo, way: Way) -> Result<Clean, Error> {
        let make = || -> std::io::Result<Clean> {
            let clean = Clean { dir: run::temp_dir("memory")? };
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
            own.extend(sent_to.map(|url| Setting::new(format!("remote.{}.pushurl", self.name), url)));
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

    fn run(&self, repo: &Repo, clean: &Clean, args: &[&str], limit: Duration) -> Result<Output, Error> {
        let mut command = Launch::new(Tool::Git, Path::new("git"));
        for (name, value) in &repo.env {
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
                // A remote is told what is in repositories whose objects this one borrows, unless none
                // of their refs is looked at.
                set("core.alternateRefsPrefixes", "refs/none/"),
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
            .current_dir(clean.dir.path())
            .env("GIT_DIR", clean.git_dir())
            .env("GIT_OBJECT_DIRECTORY", repo.git_folder().join("objects"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", clean.dir.path().join("user.config"))
            .env("GIT_ALLOW_PROTOCOL", if self.allow_local { "https:ssh:file" } else { "https:ssh" })
            .env("LC_ALL", "C")
            // The command is in a process group of its own, where reading from the terminal would stop
            // it. A login comes from the helper or the agent of the user.
            .env("GIT_TERMINAL_PROMPT", "0")
            .args(args);
        if crate::shared::environment::var_os("SSH_ASKPASS_REQUIRE").is_none() {
            command.env("SSH_ASKPASS_REQUIRE", "force");
        }
        command.output_within(None, limit, MAX_ANSWER).map_err(|e| failed(&e, limit))
    }

    /// What git complained about, without passwords.
    fn said(&self, output: &Output) -> String {
        self.hide(&complaint(output))
    }

    fn hide(&self, text: &str) -> String {
        let secrets = self.headers.iter().chain(&self.settings).filter(|s| s.key.ends_with(".extraheader"));
        let secrets = secrets.filter_map(|s| s.value.as_deref()).filter(|v| !v.is_empty());
        secrets.fold(without_login(&visible(text)), |text, secret| text.replace(secret, "***"))
    }
}

/// Everything that git reads as configuration in the repository, in the order in which it counts.
fn settings_of(repo: &Repo) -> Result<Vec<Setting>, Error> {
    let mut command = Launch::new(Tool::Git, Path::new("git"));
    for (name, value) in &repo.env {
        command.env(name, value);
    }
    for name in &REPOSITORY_VARS {
        command.env_remove(name);
    }
    command.current_dir(repo.root()).args(["config", "--list", "--show-scope", "-z"]);
    let output = command.output_within(None, SETTINGS_LIMIT, MAX_ANSWER).map_err(|e| failed(&e, SETTINGS_LIMIT))?;
    if !output.status.success() {
        return Err(Error::Git(without_login(&complaint(&output))));
    }
    // A value that is not Unicode could not be passed on as it is.
    let said = String::from_utf8(output.stdout).map_err(|_| Error::Git("the configuration is not UTF-8".into()))?;
    let fields: Vec<&str> = said.split('\0').collect();
    let settings = fields.as_chunks::<2>().0.iter().map(|[scope, setting]| {
        let (key, value) = setting.split_once('\n').map_or((*setting, None), |(key, value)| (key, Some(value.to_string())));
        Setting { theirs: !matches!(*scope, "system" | "global" | "command"), key: key.to_string(), value }
    });
    Ok(settings.collect())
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
    Ok(exposing_in(&settings_of(repo)?))
}

fn exposing_in(settings: &[Setting]) -> Vec<String> {
    let mut exposing: Vec<String> = settings.iter().filter(|s| exposes(s)).map(|s| visible(&s.key)).collect();
    exposing.dedup();
    exposing
}

/// Whether a plain `git push` would send private facts because of this setting.
fn exposes(setting: &Setting) -> bool {
    if !setting.key.starts_with("remote.") {
        return false;
    }
    if setting.key.ends_with(".mirror") {
        return setting.is_true();
    }
    let from = setting.value.as_deref().unwrap_or_default().trim_start_matches('+').split(':').next().unwrap_or_default();
    let private = "refs/notes/chennai/private/";
    setting.key.ends_with(".push") && from.split_once('*').is_some_and(|(before, _)| {
        !before.is_empty() && (private.starts_with(before) || before.starts_with(private))
    })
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

/// The address as it is shown, when it is one that may be used.
fn check_address(url: &str, allow_local: bool, repo: &Repo) -> Result<String, Refusal> {
    plain_address(url)?;
    let refuse = |why| Err(Refusal::Address { shown: shown(url), why });
    let local = match url.split_once("://") {
        Some(("https" | "ssh", rest)) => {
            let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
            let host = host.rsplit_once('@').map_or(host, |(_, host)| host);
            return if is_host(host) { Ok(shown(url)) } else { refuse("the name of its host is not a plain one") };
        }
        Some(("file", path)) => Some(PathBuf::from(path)),
        Some(_) => return refuse("only https and ssh are used"),
        None => Some(PathBuf::from(url)).filter(|path| path.is_absolute()),
    };
    if let Some(path) = local {
        if !allow_local {
            return refuse("it is a folder of this machine; --allow-local-remote allows that");
        }
        // Git starts the hooks of such a repository, and the project would have written them.
        let real = crate::shared::places::resolved(&path);
        let project = crate::shared::places::resolved(repo.root());
        if !path.is_absolute() || real.starts_with(&project) || real.starts_with(repo.git_folder()) {
            return refuse("it is inside of the project, or not a full path");
        }
        return Ok(shown(url));
    }
    // `user@host:path`, where the host ends before any slash.
    let Some((host, _)) = url.split_once(':').filter(|(host, _)| !host.contains('/')) else {
        return refuse("it is not a full address");
    };
    let host = host.rsplit_once('@').map_or(host, |(_, host)| host);
    if is_host(host) { Ok(shown(url)) } else { refuse("the name of its host is not a plain one") }
}

/// Whether `host` is a name or number with an optional port. Letters that only look like others are
/// refused, because the user decides by what they see.
fn is_host(host: &str) -> bool {
    !host.is_empty()
        && !host.starts_with(['-', '.'])
        && host.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':' | b'[' | b']'))
}

/// An address without its login, and without what follows `?`, where a token can be.
fn shown(url: &str) -> String {
    let url = without_login(&visible(url));
    let url = url.split(['?', '#']).next().unwrap_or_default();
    // `user@host:path`: the user is nearly always `git`, and could be made to look like a host.
    let url = match url.split_once(':') {
        Some((login, _)) if !url.contains("://") && !login.contains('/') => login.rfind('@').map_or(url, |at| &url[at + 1..]),
        _ => url,
    };
    url.chars().take(300).collect()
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
