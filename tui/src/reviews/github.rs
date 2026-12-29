//! What is asked of GitHub, through its own program `gh`, which has the login of the user.

use super::patch::Side;
use crate::agent::markdown::visible;
use crate::shared::programs;
use crate::shared::run::{Errors, Launch, Tool};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;

/// The most characters of an earlier comment that the model is shown.
const MAX_THREAD_TEXT: usize = 600;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Repo {
    pub host: String,
    pub owner: String,
    pub name: String,
}

impl Repo {
    /// The parts become a part of addresses, so only what GitHub allows in them is taken.
    pub fn new(host: &str, owner: &str, name: &str) -> Option<Repo> {
        let name = name.strip_suffix(".git").unwrap_or(name);
        let plain = |part: &str| {
            !part.is_empty()
                && !part.starts_with(['.', '-'])
                && part.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        };
        // A repository can be called `.github`.
        let named = plain(name) || name.strip_prefix('.').is_some_and(plain);
        (plain(host) && plain(owner) && named)
            .then(|| Repo { host: host.to_ascii_lowercase(), owner: owner.into(), name: name.into() })
    }

    /// The repository that the address of a git remote names.
    pub fn of_remote(address: &str) -> Option<Repo> {
        let address = address.trim();
        let rest = match address.split_once("://") {
            Some((_, rest)) => rest.to_string(),
            // git@github.com:owner/name
            None => address.replacen(':', "/", 1),
        };
        let rest = rest.split_once('@').map_or(rest.as_str(), |(_, after)| after);
        let mut parts = rest.trim_end_matches('/').split('/');
        let host = parts.next()?.split(':').next()?;
        let host = if host == "ssh.github.com" { "github.com" } else { host };
        let repo = Repo::new(host, parts.next()?, parts.next()?)?;
        parts.next().is_none().then_some(repo)
    }

    pub fn words(&self) -> String {
        format!("{}/{}", self.owner, self.name)
    }

    pub fn clone_address(&self) -> String {
        format!("https://{}/{}/{}.git", self.host, self.owner, self.name)
    }

    fn api(&self, rest: &str) -> String {
        format!("repos/{}/{}/{rest}", self.owner, self.name)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pull {
    pub title: String,
    pub body: String,
    pub url: String,
    pub base: String,
    pub head: String,
}

/// A comment that is already on a line of a pull request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Said {
    pub author: String,
    /// Whether the account that chennai would post with wrote it.
    pub own: bool,
    pub file: String,
    pub side: Side,
    /// Nothing for one that is about lines that have changed since.
    pub line: Option<u32>,
    pub body: String,
}

/// An open pull request, as it is listed to choose from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Open {
    pub number: u64,
    pub title: String,
    pub author: String,
    pub draft: bool,
}

/// The program `gh`.
pub fn program() -> Result<PathBuf, String> {
    programs::on_path("gh").ok_or_else(|| {
        "the GitHub program gh was not found. Install it from https://cli.github.com and run `gh auth login`".into()
    })
}

fn text(value: &Value) -> String {
    value.as_str().unwrap_or_default().to_string()
}

/// What went wrong, in the words of GitHub.
fn complaint(answer: &Value, errors: &str) -> String {
    let mut said = text(&answer["message"]);
    for error in answer["errors"].as_array().into_iter().flatten() {
        let error = error.as_str().map(String::from).unwrap_or_else(|| text(&error["message"]));
        if !error.is_empty() {
            said.push_str(&format!("; {error}"));
        }
    }
    if said.is_empty() {
        // gh prints hints for agents below its own message.
        said = errors.lines().find(|l| !l.trim().is_empty()).unwrap_or("it gave no reason").to_string();
    }
    visible(said.trim_start_matches("; "))
}

/// The document that `gh` printed. An older one prints each page as a document of its own, which are
/// put into a list here.
fn answered(printed: &[u8]) -> Value {
    let mut pages: Vec<Value> = serde_json::Deserializer::from_slice(printed).into_iter().map_while(Result::ok).collect();
    if pages.len() > 1 { Value::Array(pages) } else { pages.pop().unwrap_or(Value::Null) }
}

/// The items of a list that can be a list of pages.
fn items(answer: Value) -> Vec<Value> {
    let Value::Array(found) = answer else { return Vec::new() };
    found.into_iter().flat_map(|item| if let Value::Array(page) = item { page } else { vec![item] }).collect()
}

/// Ask the API at `host`. With `input` it is sent as JSON.
fn api(host: &str, args: &[&str], input: Option<&Value>) -> Result<Value, String> {
    let mut launch = Launch::new(Tool::GitHub, &program()?);
    launch.args(["api", "--hostname", host]).args(args).env("GH_PROMPT_DISABLED", "1").env("NO_COLOR", "1");
    launch.stdout(Stdio::piped()).stderr(Errors::Piped);
    if input.is_some() {
        launch.args(["--input", "-"]).stdin(Stdio::piped());
    }
    let mut running = launch.spawn().map_err(|e| format!("gh could not be started: {e}"))?;
    if let (Some(input), Some(mut stdin)) = (input, running.take_stdin()) {
        // A gh that ended before it read this says why below.
        let _ = stdin.write_all(input.to_string().as_bytes());
    }
    let output = running.wait_with_output().map_err(|e| format!("gh: {e}"))?;
    let answer = answered(&output.stdout);
    if !output.status.success() {
        return Err(format!("GitHub: {}", complaint(&answer, &String::from_utf8_lossy(&output.stderr))));
    }
    Ok(answer)
}

pub fn pull(repo: &Repo, number: u64) -> Result<Pull, String> {
    let found = api(&repo.host, &[&repo.api(&format!("pulls/{number}"))], None)?;
    let pull = Pull {
        title: text(&found["title"]),
        body: text(&found["body"]),
        url: text(&found["html_url"]),
        base: text(&found["base"]["sha"]),
        head: text(&found["head"]["sha"]),
    };
    if pull.base.is_empty() || pull.head.is_empty() {
        return Err(format!("GitHub does not say what pull request {number} of {} changes", repo.words()));
    }
    Ok(pull)
}

/// The commit where `head` left `base`, from which the changes of a pull request are counted.
pub fn merge_base(repo: &Repo, base: &str, head: &str) -> Result<String, String> {
    let found = api(&repo.host, &[&repo.api(&format!("compare/{base}...{head}?per_page=1"))], None)?;
    let sha = text(&found["merge_base_commit"]["sha"]);
    if sha.is_empty() { Err("the pull request has no commit in common with its base".into()) } else { Ok(sha) }
}

/// The full hash of a commit, that of its first parent, its message and its address.
pub fn commit(repo: &Repo, sha: &str) -> Result<(String, Option<String>, String, String), String> {
    let found = api(&repo.host, &[&repo.api(&format!("commits/{sha}?per_page=1"))], None)?;
    let parent = found["parents"][0]["sha"].as_str().map(String::from);
    Ok((text(&found["sha"]), parent, text(&found["commit"]["message"]), text(&found["html_url"])))
}

pub fn pull_of_branch(repo: &Repo, branch: &str, remote_owner: &str) -> Result<u64, String> {
    let head = format!("head={remote_owner}:{branch}");
    let args = ["--method", "GET", &repo.api("pulls"), "-f", &head, "-f", "state=open"];
    let found = api(&repo.host, &args, None)?;
    found[0]["number"].as_u64().ok_or_else(|| format!("there is no open pull request for the branch {branch} of {remote_owner}"))
}

pub fn open_pulls(repo: &Repo) -> Result<Vec<Open>, String> {
    let found = api(&repo.host, &[&repo.api("pulls?state=open&per_page=50")], None)?;
    let open = |pull: &Value| {
        Some(Open {
            number: pull["number"].as_u64()?,
            title: crate::views::one_line(&text(&pull["title"])),
            author: text(&pull["user"]["login"]),
            draft: pull["draft"] == true,
        })
    };
    Ok(found.as_array().into_iter().flatten().filter_map(open).collect())
}

/// The name of an account without the mark of an app, which one of the two interfaces adds.
fn login(name: &str) -> &str {
    name.strip_suffix("[bot]").unwrap_or(name)
}

/// All comments at `path`, with those of this account told apart: anyone can write the mark that
/// chennai puts into its comments, so it counts only in its own.
fn comments(repo: &Repo, path: &str) -> Result<Vec<Said>, String> {
    let comments = items(api(&repo.host, &["--paginate", &repo.api(&format!("{path}?per_page=100"))], None)?);
    if comments.is_empty() {
        return Ok(Vec::new());
    }
    let viewer = api(&repo.host, &["graphql", "-f", "query={viewer{login}}"], None)?;
    let viewer = text(&viewer["data"]["viewer"]["login"]);
    Ok(comments.iter().map(|c| said_of(c, &viewer)).collect())
}

/// The comments on the lines of a pull request.
pub fn said(repo: &Repo, number: u64) -> Result<Vec<Said>, String> {
    comments(repo, &format!("pulls/{number}/comments"))
}

/// The comments on a commit.
pub fn said_on_commit(repo: &Repo, sha: &str) -> Result<Vec<Said>, String> {
    comments(repo, &format!("commits/{sha}/comments"))
}

fn said_of(comment: &Value, viewer: &str) -> Said {
    let author = text(&comment["user"]["login"]);
    Said {
        own: !viewer.is_empty() && login(&author) == login(viewer),
        author,
        file: text(&comment["path"]),
        side: if comment["side"] == "LEFT" { Side::Old } else { Side::New },
        line: comment["line"].as_u64().and_then(|l| u32::try_from(l).ok()),
        body: text(&comment["body"]),
    }
}

impl Said {
    /// The start of what it says, on one line.
    pub fn brief(&self) -> String {
        crate::agent::markdown::clip(&crate::views::one_line(&self.body), MAX_THREAD_TEXT)
    }
}

/// Post one review with all `comments`, which sends one message to those who follow the pull
/// request. Returns its address.
pub fn post_review(repo: &Repo, number: u64, head: &str, body: &str, comments: &[Value]) -> Result<String, String> {
    let review = json!({ "commit_id": head, "event": "COMMENT", "body": body, "comments": comments });
    let made = api(&repo.host, &["--method", "POST", &repo.api(&format!("pulls/{number}/reviews"))], Some(&review))?;
    Ok(text(&made["html_url"]))
}

/// Post one comment on a commit. Returns its address.
pub fn post_on_commit(repo: &Repo, sha: &str, body: &str) -> Result<String, String> {
    let made = api(&repo.host, &["--method", "POST", &repo.api(&format!("commits/{sha}/comments"))], Some(&json!({ "body": body })))?;
    Ok(text(&made["html_url"]))
}

/// The option of git that asks `gh` for the login, instead of what else is set up for it.
pub fn credentials(gh: &Path) -> [String; 2] {
    let quoted = gh.display().to_string().replace('\'', r"'\''");
    ["credential.helper=".into(), format!("credential.helper=!'{quoted}' auth git-credential")]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_remote_names_its_repository() {
        let repo = Repo::new("github.com", "AppThreat", "chennai");
        for address in [
            "git@github.com:AppThreat/chennai.git",
            "https://github.com/AppThreat/chennai",
            "https://user:secret@github.com/AppThreat/chennai.git",
            "ssh://git@github.com:22/AppThreat/chennai.git",
            "ssh://git@ssh.github.com:443/AppThreat/chennai.git",
        ] {
            assert_eq!(Repo::of_remote(address), repo, "{address}");
        }
        for address in ["/srv/git/chennai.git", "../chennai", "https://github.com/a/b/c", "git@github.com:a/b;x"] {
            assert_eq!(Repo::of_remote(address), None, "{address}");
        }
        assert!(Repo::new("github.com", "AppThreat", ".github").is_some());
    }

    #[test]
    fn a_comment_of_another_account_is_not_own() {
        let comment = json!({ "user": { "login": "chennai[bot]" }, "path": "a.py", "line": 3, "side": "LEFT", "body": "x" });
        assert!(said_of(&comment, "chennai").own && said_of(&comment, "chennai[bot]").own);
        assert!(!said_of(&comment, "someone").own && !said_of(&comment, "").own);
        assert_eq!(said_of(&comment, "x").side, Side::Old);
    }

    #[test]
    fn every_page_of_an_answer_counts() {
        for printed in ["[1,2,3]", "[1,2][3]", "[[1,2],[3]]"] {
            assert_eq!(items(answered(printed.as_bytes())), [json!(1), json!(2), json!(3)], "{printed}");
        }
        assert_eq!(answered(b"no json"), Value::Null);
    }

    #[test]
    fn a_refusal_is_told_in_the_words_of_github() {
        let answer = json!({ "message": "Unprocessable Entity", "errors": ["Line could not be resolved"] });
        assert_eq!(complaint(&answer, ""), "Unprocessable Entity; Line could not be resolved");
        assert_eq!(complaint(&Value::Null, "\ngh: Not Found (HTTP 404)\nhint: x"), "gh: Not Found (HTTP 404)");
    }
}
