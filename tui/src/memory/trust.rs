//! Whose facts the user wants to see, kept in the folder of the user and never in a project.
//!
//! A person is trusted by the full public key only. A short form of it would be useless, because
//! anyone can make keys until one starts the same way.

use super::record::{clean_line, is_key, is_oid, is_time, now};
use crate::agent::report::write_file;
use crate::agent::seal;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// The longest name, in characters.
pub const MAX_NAME: usize = 60;

/// Someone whose facts are read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Trusted {
    /// The public key in hex.
    pub key: String,
    /// What the user calls this person.
    pub name: String,
    /// The projects in which this person is trusted, each by all of its root commits, or `None` for
    /// every project. A project that took in the history of another one has the root commits of both,
    /// so one of them alone does not tell the two apart. A file without this field is damaged, and
    /// does not mean every project.
    #[serde(deserialize_with = "Option::deserialize")]
    pub roots: Option<Vec<Vec<String>>>,
    pub added: String,
}

/// The list as it was read.
#[derive(Debug, Clone, Default)]
pub struct Trust(Vec<Trusted>);

impl Trust {
    pub fn list(&self) -> &[Trusted] {
        &self.0
    }

    /// The name of the person with `key`, when trusted in a project whose history has `roots`. The
    /// own key of the user is not in the list.
    pub fn is_trusted(&self, key: &str, roots: &[String]) -> Option<&str> {
        let person = self.0.iter().find(|t| t.key == key)?;
        let here = person.roots.as_ref().is_none_or(|projects| projects.iter().any(|own| is_project(own, roots)));
        here.then_some(person.name.as_str())
    }
}

/// Whether something said for the project with the root commits `own` holds in the one with `roots`,
/// which has to go back to every one of them.
pub fn is_project(own: &[String], roots: &[String]) -> bool {
    !own.is_empty() && own.iter().all(|root| roots.contains(root))
}

/// The file that the list is kept in.
pub struct TrustFile(PathBuf);

impl TrustFile {
    /// `None` when the user has no folder for it.
    pub fn of_user() -> Option<Self> {
        seal::user_folder("memory-trust.json").map(TrustFile)
    }

    pub fn at(path: PathBuf) -> Self {
        TrustFile(path)
    }

    /// The list. After an error nobody is trusted, and the file stays as it is until the user has
    /// looked at it.
    pub fn load(&self) -> Result<Trust, String> {
        let text = match seal::read_plain(&self.0) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Trust::default()),
            Err(e) => return Err(self.damaged(&e.to_string())),
        };
        let people: Vec<Trusted> = serde_json::from_str(&text).map_err(|e| self.damaged(&e.to_string()))?;
        for (at, person) in people.iter().enumerate() {
            let before = &people[..at];
            let project = |r: &Vec<String>| !r.is_empty() && r.iter().all(|r| is_oid(r));
            let roots = person.roots.as_ref().is_none_or(|all| !all.is_empty() && all.iter().all(project));
            if !is_key(&person.key) || !roots || !is_time(&person.added) || before.iter().any(|b| b.key == person.key) {
                return Err(self.damaged(&format!("entry {} is not valid", at + 1)));
            }
            let named = check_name(&person.name, before.iter());
            if named.as_ref() != Ok(&person.name) {
                return Err(self.damaged(&format!("the name in entry {} is not valid", at + 1)));
            }
        }
        Ok(Trust(people))
    }

    /// Trust `key` under `name` in the project with `roots`, or in every project without. Someone who
    /// is in the list already gets the new name and is trusted in this project too. To trust someone
    /// in fewer projects, use [`Self::distrust`] first. Returns the entry as it is now.
    pub fn trust(&self, key: &str, name: &str, roots: Option<&[String]>) -> Result<Trusted, String> {
        full_key(key)?;
        if roots.is_some_and(|r| r.is_empty() || !r.iter().all(|r| is_oid(r))) {
            return Err("the first commit of this project is not known, so nobody can be trusted for it alone".into());
        }
        self.change(|people| {
            let name = check_name(name, people.iter().filter(|p| p.key != key))?;
            let old = people.iter().position(|p| p.key == key).map(|at| people.remove(at));
            let (before, added) = old.map_or((Some(Vec::new()), now()), |p| (p.roots, p.added));
            let roots = before.zip(roots).map(|(mut all, new)| {
                if !all.iter().any(|own| is_project(own, new)) {
                    all.push(new.to_vec());
                }
                all
            });
            let person = Trusted { key: key.into(), name, roots, added };
            people.push(person.clone());
            Ok(person)
        })
    }

    /// Trust `key` nowhere any more. Returns whether it was in the list.
    pub fn distrust(&self, key: &str) -> Result<bool, String> {
        full_key(key)?;
        self.change(|people| {
            let before = people.len();
            people.retain(|p| p.key != key);
            Ok(people.len() < before)
        })
    }

    fn change<T>(&self, change: impl FnOnce(&mut Vec<Trusted>) -> Result<T, String>) -> Result<T, String> {
        let failed = |e: String| format!("{}: {e}", self.0.display());
        // The lock file is named after the folder, which must be there first.
        if let Some(folder) = self.0.parent() {
            std::fs::create_dir_all(folder).map_err(|e| failed(e.to_string()))?;
        }
        // Without it another process could bring back someone who was just taken out.
        let _one_change = seal::lock(&self.0).ok_or_else(|| failed("it cannot be locked".into()))?;
        let mut people = self.load()?.0;
        let before = people.clone();
        let done = change(&mut people)?;
        if people != before {
            let text = serde_json::to_string_pretty(&people).map_err(|e| failed(e.to_string()))?;
            write_file(&self.0, &format!("{text}\n")).map_err(|e| failed(e.to_string()))?;
        }
        Ok(done)
    }

    fn damaged(&self, why: &str) -> String {
        format!("{} cannot be read, so nobody is trusted: {why}. Correct it or delete it", self.0.display())
    }
}

fn full_key(key: &str) -> Result<(), String> {
    if is_key(key) { Ok(()) } else { Err("a key is 64 lower-case hex digits, in full, as its owner gives it".into()) }
}

/// `name` without hidden characters, when it can be told from a key and from the names of `others`.
fn check_name<'a>(name: &str, mut others: impl Iterator<Item = &'a Trusted>) -> Result<String, String> {
    let name = clean_line(name);
    if name.is_empty() || name.chars().nth(MAX_NAME).is_some() {
        return Err(format!("a name has 1 to {MAX_NAME} characters"));
    }
    let letters: String = name.chars().filter(|c| c.is_alphanumeric()).collect();
    // Short names such as Ada have only hex digits too.
    if letters.is_empty() || letters.len() >= 8 && letters.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("'{name}' looks like a key and not like a name"));
    }
    if others.any(|p| p.name.to_lowercase() == name.to_lowercase()) {
        return Err(format!("'{name}' is the name of someone else in the list"));
    }
    Ok(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::record::Signer;

    fn file() -> (TrustFile, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        (TrustFile::at(dir.path().join("sub").join("memory-trust.json")), dir)
    }

    fn root(c: char) -> Vec<String> {
        vec![c.to_string().repeat(40)]
    }

    fn keys() -> [String; 2] {
        [1, 2].map(|n| Signer::for_test(n).key())
    }

    #[test]
    fn someone_is_trusted_in_the_named_projects_or_everywhere() {
        let (file, _dir) = file();
        let [ada, bob] = keys();
        assert!(file.load().unwrap().list().is_empty());
        file.trust(&ada, "Ada", Some(&root('a'))).unwrap();
        file.trust(&bob, " Bob\u{202e}\n B. ", None).unwrap();

        let trust = file.load().unwrap();
        assert_eq!(trust.is_trusted(&ada, &root('a')), Some("Ada"));
        assert_eq!(trust.is_trusted(&ada, &root('b')), None);
        assert_eq!(trust.is_trusted(&ada, &[]), None);
        assert_eq!(trust.is_trusted(&bob, &root('b')), Some("Bob B."));
        assert_eq!(trust.is_trusted(&bob[..12], &root('b')), None);

        // One root commit of several that a project has is not enough.
        file.trust(&ada, "Ada", Some(&[root('d'), root('e')].concat())).unwrap();
        let trust = file.load().unwrap();
        assert_eq!(trust.is_trusted(&ada, &root('d')), None);
        assert_eq!(trust.is_trusted(&ada, &[root('e'), root('c'), root('d')].concat()), Some("Ada"));

        file.trust(&ada, "Ada L.", Some(&root('b'))).unwrap();
        let trust = file.load().unwrap();
        assert_eq!(trust.is_trusted(&ada, &root('a')), Some("Ada L."));
        assert_eq!(trust.is_trusted(&ada, &root('b')), Some("Ada L."));
        assert_eq!(trust.list().len(), 2);

        assert_eq!(file.trust(&ada, "Ada", None).unwrap().roots, None);
        assert_eq!(file.trust(&ada, "Ada", Some(&root('c'))).unwrap().roots, None, "still trusted everywhere");
        assert!(file.distrust(&ada).unwrap());
        assert!(!file.distrust(&ada).unwrap());
        assert_eq!(file.load().unwrap().is_trusted(&ada, &root('a')), None);
    }

    #[test]
    fn only_a_full_key_that_can_sign_is_taken() {
        let (file, _dir) = file();
        let [ada, _] = keys();
        let weak = format!("01{}", "0".repeat(62));
        let no_point = (2..=255u8).map(|n| format!("{n:02x}{}", "0".repeat(62))).find(|k| !is_key(k)).unwrap();
        let wide = "é".repeat(32);
        for key in ["", &ada[..12], &ada[..63], &format!("{ada}0"), &ada.to_uppercase(), &format!(" {ada}"), &weak, &no_point, &wide] {
            assert!(file.trust(key, "Ada", None).is_err(), "{key}");
            assert!(file.distrust(key).is_err(), "{key}");
        }
        assert!(file.trust(&ada, "Ada", Some(&[])).is_err());
        assert!(file.trust(&ada, "Ada", Some(&["abc".into()])).is_err());
        assert!(file.load().unwrap().list().is_empty());
    }

    #[test]
    fn a_name_is_clean_unique_and_not_like_a_key() {
        let (file, _dir) = file();
        let [ada, bob] = keys();
        file.trust(&ada, "Ada", None).unwrap();
        let long = "n".repeat(MAX_NAME + 1);
        for name in ["", " \u{200b}\n", "--", "ada", "A\u{200b}da", &ada, &bob[..12], "DEADBEEF", "dead beef 1234", &long] {
            assert!(file.trust(&bob, name, None).is_err(), "{name:?}");
        }
        file.trust(&bob, &long[1..], None).unwrap();
        file.trust(&ada, "ADA", None).unwrap();
        assert_eq!(file.load().unwrap().list().len(), 2);
    }

    #[test]
    fn a_damaged_file_trusts_nobody_and_is_not_overwritten() {
        let (file, _dir) = file();
        let [ada, bob] = keys();
        file.trust(&ada, "Ada", Some(&root('a'))).unwrap();
        file.trust(&bob, "Bob", None).unwrap();
        let good = std::fs::read_to_string(&file.0).unwrap();
        let without_roots = good.replace("\"roots\": null,", "");
        assert_ne!(without_roots, good);
        for bad in [
            String::new(),
            "{}".into(),
            good[..good.len() / 2].into(),
            without_roots,
            good.replace("Bob", "ada"),
            good.replace("Bob", "Bob\u{202e}"),
            good.replace(&bob, &ada),
            good.replace(&bob, &bob[..12]),
            good.replace(&root('a')[0], "a"),
            good.replace(&format!("\"{}\"", root('a')[0]), ""),
            good.replace("\"added\"", "\"since\""),
        ] {
            std::fs::write(&file.0, &bad).unwrap();
            assert!(file.load().unwrap_err().contains("nobody is trusted"), "{bad}");
            assert!(file.trust(&ada, "Ada", None).is_err());
            assert!(file.distrust(&ada).is_err());
            assert_eq!(std::fs::read_to_string(&file.0).unwrap(), bad);
        }
        std::fs::write(&file.0, [0xff, 0xfe]).unwrap();
        assert!(file.load().is_err());
        std::fs::write(&file.0, good).unwrap();
        assert_eq!(file.load().unwrap().list().len(), 2);
    }

    #[test]
    fn people_added_at_the_same_time_are_all_kept() {
        let (file, _dir) = file();
        std::thread::scope(|threads| {
            for n in 1..=8 {
                let file = &file;
                threads.spawn(move || file.trust(&Signer::for_test(n).key(), &format!("Person {n}"), None).unwrap());
            }
        });
        assert_eq!(file.load().unwrap().list().len(), 8);
    }
}
