//! What is to be reviewed, as it is named on the command line and in the interfaces.

use super::github::Repo;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// What differs from the branch that this one will be merged into, with what is not committed.
    Changes { base: Option<String> },
    Commit(String),
    /// From the first revision to the second. `merge` starts where the second left the first.
    Range { from: String, to: String, merge: bool },
    /// Without a repository, that of the checkout.
    Pull { repo: Option<Repo>, number: u64 },
    /// The pull request of the branch that is checked out.
    BranchPull,
    RemoteCommit { repo: Repo, sha: String },
    /// Everything, not a change.
    Project,
}

pub const FORMS: &str = "a pull request (26, or its address), pr for the one of this branch, a commit, a range such as \
                         main...feature, repo for all of the code, or nothing for your changes since the default branch";

fn revision(text: &str) -> Result<String, String> {
    if text.is_empty() || text.starts_with('-') || text.contains(|c: char| c.is_whitespace() || c.is_control()) {
        return Err(format!("'{text}' is not something to review. Name {FORMS}"));
    }
    Ok(text.to_string())
}

impl Target {
    pub fn parse(text: &str) -> Result<Target, String> {
        let text = text.trim();
        if text.is_empty() {
            return Ok(Target::Changes { base: None });
        }
        if let Some(rest) = text.strip_prefix("https://") {
            return address(rest).ok_or_else(|| format!("{text} is not the address of a pull request or a commit"));
        }
        match text {
            "pr" => return Ok(Target::BranchPull),
            "repo" => return Ok(Target::Project),
            _ => {}
        }
        let digits = text.strip_prefix('#').unwrap_or(text);
        // A short hash has at least seven characters, and can be all digits.
        if !digits.is_empty() && digits.len() < 7 && digits.bytes().all(|b| b.is_ascii_digit()) {
            return Ok(Target::Pull { repo: None, number: digits.parse().map_err(|_| "not a number")? });
        }
        for (dots, merge) in [("...", true), ("..", false)] {
            if let Some((from, to)) = text.split_once(dots) {
                let end = |rev: &str| if rev.is_empty() { Ok("HEAD".into()) } else { revision(rev) };
                return Ok(Target::Range { from: end(from)?, to: end(to)?, merge });
            }
        }
        Ok(Target::Commit(revision(text)?))
    }
}

/// `host/owner/name/pull/26` or `host/owner/name/commit/<sha>`, with whatever GitHub adds after it.
fn address(text: &str) -> Option<Target> {
    let mut parts = text.split(['/', '?', '#']);
    let repo = Repo::new(parts.next()?, parts.next()?, parts.next()?)?;
    match (parts.next()?, parts.next()?) {
        ("pull", number) => Some(Target::Pull { repo: Some(repo), number: number.parse().ok()? }),
        ("commit", sha) if sha.len() >= 7 && sha.bytes().all(|b| b.is_ascii_hexdigit()) => {
            Some(Target::RemoteCommit { repo, sha: sha.into() })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_form_is_told_apart() {
        let repo = Repo::new("github.com", "AppThreat", "chennai").unwrap();
        let pull = |repo, number| Target::Pull { repo, number };
        let range = |from: &str, to: &str, merge| Target::Range { from: from.into(), to: to.into(), merge };
        for (text, target) in [
            ("", Target::Changes { base: None }),
            ("26", pull(None, 26)),
            ("#26", pull(None, 26)),
            ("https://github.com/AppThreat/chennai/pull/26/files#diff-1", pull(Some(repo.clone()), 26)),
            ("https://github.com/AppThreat/chennai/commit/2771f12", Target::RemoteCommit { repo, sha: "2771f12".into() }),
            ("pr", Target::BranchPull),
            ("repo", Target::Project),
            ("2771120", Target::Commit("2771120".into())),
            ("HEAD~1", Target::Commit("HEAD~1".into())),
            ("main..x", range("main", "x", false)),
            ("main...", range("main", "HEAD", true)),
        ] {
            assert_eq!(Target::parse(text), Ok(target), "{text}");
        }
        for text in ["--output=x", "a b", "main..-x", "https://github.com/AppThreat/chennai", "https://x/../y/pull/1"] {
            assert!(Target::parse(text).is_err(), "{text}");
        }
    }
}
