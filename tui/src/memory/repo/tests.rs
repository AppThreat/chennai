use super::*;
use crate::shared::context::ProjectContext;
use std::process::{Command, Stdio};

pub(crate) const KEY: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
pub(crate) const OTHER: &str = "f123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// Repositories in a temp folder, with a configuration of the user that is a file in it.
pub(crate) struct World {
    dir: tempfile::TempDir,
    pub project: PathBuf,
}

impl World {
    pub fn new() -> World {
        World::with(&[])
    }

    pub fn with(init: &[&str]) -> World {
        let dir = tempfile::tempdir().unwrap();
        let real = places::resolved(dir.path());
        std::fs::create_dir_all(real.join("home")).unwrap();
        let world = World { dir, project: real.join("project") };
        std::fs::write(world.at("home/user.config"), "[user]\n\tname = A User\n\temail = user@example.org\n").unwrap();
        world.init(&world.project, init);
        world.commit("first");
        world
    }

    pub fn at(&self, path: &str) -> PathBuf {
        places::resolved(self.dir.path()).join(path)
    }

    pub fn init(&self, folder: &Path, args: &[&str]) {
        std::fs::create_dir_all(folder).unwrap();
        self.git_in(folder, &[&["init", "-q", "-b", "main", "--template="], args].concat());
    }

    /// What keeps the configuration of whoever runs the tests out of them.
    pub fn env(&self) -> Vec<(String, OsString)> {
        vec![
            ("HOME".into(), self.at("home").into()),
            ("XDG_CONFIG_HOME".into(), self.at("home").into()),
            ("GIT_CONFIG_GLOBAL".into(), self.at("home/user.config").into()),
            ("GIT_CONFIG_NOSYSTEM".into(), "1".into()),
            ("GIT_CONFIG_COUNT".into(), "0".into()),
        ]
    }

    /// The git of the user, not of chennai.
    pub fn command(&self, folder: &Path, args: &[&str]) -> Command {
        let mut command = Command::new("git");
        for (name, _) in std::env::vars_os().filter(|(name, _)| name.to_string_lossy().starts_with("GIT_")) {
            command.env_remove(name);
        }
        command.envs(self.env()).current_dir(folder).args(args).stdin(Stdio::null());
        command
    }

    pub fn git_in(&self, folder: &Path, args: &[&str]) -> String {
        let output = self.command(folder, args).output().unwrap();
        assert!(output.status.success(), "{args:?}: {}", String::from_utf8_lossy(&output.stderr));
        String::from_utf8_lossy(&output.stdout).trim().to_string()
    }

    pub fn git(&self, args: &[&str]) -> String {
        self.git_in(&self.project, args)
    }

    pub fn commit(&self, message: &str) -> Oid {
        self.git(&["commit", "-q", "--allow-empty", "-m", message]);
        Oid::parse(&self.git(&["rev-parse", "HEAD"])).unwrap()
    }

    pub fn open(&self) -> Repo {
        self.open_at(&self.project).unwrap()
    }

    pub fn open_at(&self, folder: &Path) -> Result<Repo, Unusable> {
        Repo::open_with(folder, self.env())
    }

    /// A program that leaves a file when it runs, and a line for the shell that starts it.
    pub fn marker(&self) -> (PathBuf, String) {
        let ran = self.at("ran");
        let line = format!("echo x > '{}'", ran.display().to_string().replace('\\', "/"));
        (ran, line)
    }

    /// Put a program at every hook of `folder`.
    pub fn plant_hooks(&self, folder: &Path) {
        std::fs::create_dir_all(folder).unwrap();
        let (_, line) = self.marker();
        for name in ["reference-transaction", "pre-push", "post-index-change", "pre-receive", "update", "post-receive", "post-update"] {
            let file = folder.join(name);
            write_program(&file, &format!("#!/bin/sh\n{line}\n"));
        }
    }
}

/// A script that git can start. Windows asks for no permission.
pub(crate) fn write_program(file: &Path, text: &str) {
    #[cfg(unix)]
    crate::test_program::write(file, text);
    #[cfg(not(unix))]
    std::fs::write(file, text).unwrap();
}

pub(crate) fn private() -> RefName {
    RefName::private(KEY).unwrap()
}

pub(crate) fn set(repo: &Repo, name: &RefName, object: &Oid, text: &str) -> Written {
    let change = |old: &Notes| {
        let mut new = old.notes.clone();
        new.insert(object.clone(), text.into());
        Ok(new)
    };
    repo.update(name, change).unwrap()
}

pub(crate) fn read_notes(repo: &Repo, name: &RefName) -> Result<Notes, Error> {
    repo.tip(name)?.map_or(Ok(Notes::default()), |tip| repo.read_commit(&tip))
}

#[test]
fn only_checked_parts_make_a_ref() {
    assert_eq!(private().to_string(), format!("refs/notes/chennai/private/{KEY}"));
    let remote = RefName::remote("my-fork.2", KEY).unwrap();
    assert_eq!(RefName::parse(&remote.to_string()), Some(remote));
    for key in ["", "ab", &KEY.to_uppercase(), &format!("{KEY}0"), &format!("../{}", &KEY[3..])] {
        assert!(RefName::private(key).is_err(), "{key}");
    }
    for name in ["", "-x", ".x", "a/b", "a..b", "a.lock", "a.LOCK", "a b", "a.", "ext::sh", "a\n"] {
        assert!(RefName::remote(name, KEY).is_err(), "{name}");
    }
    assert!(Oid::parse("--all").is_none() && Oid::parse(&KEY[..39]).is_none() && Oid::parse(KEY).is_some());
}

#[test]
fn git_reads_what_chennai_writes_and_the_other_way_round() {
    for init in [&[][..], &["--object-format=sha256"]] {
        let world = World::with(init);
        let (repo, name) = (world.open(), private());
        let head = repo.checked_out().clone();
        assert_eq!(repo.empty_tree().to_string(), world.git(&["hash-object", "-t", "tree", "--stdin"]));
        assert_eq!(read_notes(&repo, &name).unwrap(), Notes::default());
        set(&repo, &name, &head, "of the commit\n");
        set(&repo, &name, &repo.empty_tree(), "of the project\n");
        let show = |object: &Oid| world.git(&["notes", "--ref", &name.to_string(), "show", object.as_str()]);
        assert_eq!((show(&head), show(&repo.empty_tree())), ("of the commit".into(), "of the project".into()));

        world.git(&["notes", "--ref", &name.to_string(), "append", "-m", "by git", head.as_str()]);
        let read = read_notes(&repo, &name).unwrap();
        assert_eq!(read.notes[&head], b"of the commit\n\nby git\n");
        assert_eq!((read.notes.len(), read.skipped), (2, Skipped::default()));
        // Nothing is written when nothing changes.
        let same = repo.update(&name, |old| Ok(old.notes.clone())).unwrap();
        assert_eq!((same.changed, same.tip), (false, read.tip));
    }
}

#[test]
fn a_commit_of_the_memory_says_nothing_about_the_user() {
    let world = World::new();
    let repo = world.open();
    let tip = set(&repo, &private(), &repo.empty_tree(), "x").tip.unwrap();
    let said = world.git(&["cat-file", "commit", tip.as_str()]);
    assert!(!said.contains("A User") && !said.contains("example.org"), "{said}");
    assert!(said.lines().filter(|l| l.ends_with(" +0000") && l.contains("chennai <chennai@localhost>")).count() == 2, "{said}");
}

#[test]
fn notes_that_git_spread_over_folders_are_read_and_kept() {
    let world = World::new();
    let (repo, name) = (world.open(), private());
    let head = repo.checked_out().clone();
    // Notes on objects that do not exist make git spread them.
    let mut import = format!("commit {name}\ncommitter c <c@c> 1 +0000\ndata 0\n");
    for n in 0..600 {
        let hash = format!("{:040x}", (n as u128 + 1) * 0x0123_4567_89ab_cdef_0123_4567_89ab);
        import.push_str(&format!("M 100644 inline {}/{}\ndata 2\n{}\n", &hash[..2], &hash[2..], n % 10));
    }
    let file = world.at("import");
    std::fs::write(&file, import).unwrap();
    let mut command = world.command(&world.project, &["fast-import", "--quiet"]);
    assert!(command.stdin(std::fs::File::open(file).unwrap()).status().unwrap().success());
    assert_eq!(read_notes(&repo, &name).unwrap().notes.len(), 600);
    set(&repo, &name, &head, "one more");
    let read = read_notes(&repo, &name).unwrap();
    assert_eq!((read.notes.len(), read.skipped), (601, Skipped::default()));
    assert_eq!(world.git(&["notes", "--ref", &name.to_string(), "show", head.as_str()]), "one more");
}

/// Twenty writers of chennai add a line each to the note of `object`.
fn write_from_everywhere<'a>(scope: &'a std::thread::Scope<'a, '_>, world: &'a World, name: &'a RefName, object: &'a Oid) {
    for n in 0..20 {
        scope.spawn(move || {
            ProjectContext::user().run(|| {
                let done = world.open().update(name, |old| {
                    let mut new = old.notes.clone();
                    new.entry(object.clone()).or_default().extend(format!("fact {n}\n").bytes());
                    Ok(new)
                });
                assert!(done.unwrap().changed);
            });
        });
    }
}

#[test]
fn many_writers_lose_nothing() {
    let world = World::new();
    let (name, empty) = (private(), world.open().empty_tree());
    std::thread::scope(|scope| write_from_everywhere(scope, &world, &name, &empty));
    let read = read_notes(&world.open(), &name).unwrap();
    let text = String::from_utf8(read.notes[&empty].clone()).unwrap();
    for n in 0..20 {
        assert_eq!(text.lines().filter(|l| *l == format!("fact {n}")).count(), 1, "{text}");
    }
    assert_eq!(read.notes.len(), 1);
}

/// `git notes` knows nothing of the lock of chennai, and writes over what was changed since it read the notes.
/// So a fact can be lost to it, but chennai loses none of its notes and leaves notes that can be read.
#[test]
fn what_git_adds_meanwhile_is_kept() {
    let world = World::new();
    let (name, empty) = (private(), world.open().empty_tree());
    std::thread::scope(|scope| {
        write_from_everywhere(scope, &world, &name, &empty);
        for n in 0..5 {
            let commit = world.git(&["commit-tree", "-m", &format!("c{n}"), empty.as_str()]);
            let full = name.to_string();
            let add = ["notes", "--ref", &full, "add", "-m", "by git", &commit];
            let added = (0..200).any(|_| world.command(&world.project, &add).output().unwrap().status.success());
            assert!(added);
        }
    });
    let read = read_notes(&world.open(), &name).unwrap();
    assert_eq!(read.notes.values().filter(|note| *note == b"by git\n").count(), 5);
    let text = String::from_utf8(read.notes.get(&empty).cloned().unwrap_or_default()).unwrap();
    for n in 0..20 {
        assert!(text.lines().filter(|l| *l == format!("fact {n}")).count() <= 1, "{text}");
    }
}

#[test]
fn a_change_between_reading_and_writing_is_seen() {
    let world = World::new();
    let (repo, name) = (world.open(), private());
    let head = repo.checked_out().clone();
    let mut asked = 0;
    repo.update(&name, |old| {
        asked += 1;
        if asked == 1 {
            world.git(&["notes", "--ref", &name.to_string(), "add", "-m", "between", head.as_str()]);
        }
        let mut new = old.notes.clone();
        new.insert(repo.empty_tree(), b"mine".to_vec());
        Ok(new)
    })
    .unwrap();
    assert_eq!(asked, 2);
    assert_eq!(read_notes(&repo, &name).unwrap().notes.len(), 2);
    assert_eq!(repo.update(&name, |_| Err("no".into())), Err(Error::Stopped("no".into())));
}

#[test]
fn no_hook_runs_when_notes_are_read_or_written() {
    let world = World::new();
    let hooks = world.project.join(".git/hooks");
    world.plant_hooks(&hooks);
    world.plant_hooks(&world.at("more-hooks"));
    let (ran, line) = world.marker();
    let work = || {
        let repo = world.open();
        let name = private();
        set(&repo, &name, &repo.empty_tree(), &format!("{:?}", SystemTime::now()));
        read_notes(&repo, &name).unwrap();
        repo.purge(&name, |old| Ok(old.notes.clone())).unwrap();
        let fetched = RefName::remote("origin", KEY).unwrap();
        repo.keep(&fetched, repo.tip(&fetched).unwrap().as_ref(), &NoteMap::new()).unwrap();
        crate::agent::shell::git_text(&world.project, &["status"]).unwrap();
        ran.exists()
    };
    // The hooks do run for others, so that the test shows something.
    world.git(&["update-ref", "refs/x/1", "HEAD"]);
    assert!(ran.exists());
    std::fs::remove_file(&ran).unwrap();
    assert!(!work(), "a hook of the repository");
    world.git(&["config", "core.hooksPath", world.at("more-hooks").to_str().unwrap()]);
    std::fs::remove_file(&ran).ok();
    assert!(!work(), "a hook in core.hooksPath");
    world.git(&["config", "hook.a b.event", "reference-transaction"]);
    world.git(&["config", "hook.a b.command", &format!("{line} #")]);
    std::fs::remove_file(&ran).ok();
    assert!(!work(), "a hook that the configuration names");
}

#[test]
fn a_hook_of_the_project_is_seen_when_a_variable_names_another_repository() {
    let world = World::new();
    let (ran, line) = world.marker();
    world.init(&world.at("other"), &[]);
    world.git(&["config", "hook.a.event", "reference-transaction"]);
    world.git(&["config", "hook.a.command", &format!("{line} #")]);
    let mut env = world.env();
    env.push(("GIT_DIR".into(), world.at("other/.git").into()));
    std::fs::remove_file(&ran).ok();
    let repo = Repo::open_with(&world.project, env).unwrap();
    set(&repo, &private(), &repo.empty_tree(), "x");
    assert!(!ran.exists());
}

#[test]
fn replace_refs_and_grafts_change_no_history() {
    let world = World::new();
    let first = world.open().checked_out().clone();
    let empty = world.open().empty_tree();
    let second = world.commit("second");
    let stranger = Oid::parse(&world.git(&["commit-tree", "-m", "stranger", empty.as_str()])).unwrap();
    let forged = world.git(&["commit-tree", "-m", "second", "-p", stranger.as_str(), empty.as_str()]);
    world.git(&["replace", second.as_str(), &forged]);
    assert_eq!(world.git(&["rev-list", "--max-parents=0", "HEAD"]), stranger.as_str());
    let check = || {
        let repo = world.open();
        assert_eq!(repo.root_commits().unwrap(), Some(vec![first.clone()]));
        let asked = BTreeSet::from([first.clone(), second.clone(), stranger.clone()]);
        assert_eq!(repo.ancestors_of_head(&asked).unwrap(), BTreeSet::from([first.clone(), second.clone()]));
    };
    check();
    world.git(&["replace", "-d", second.as_str()]);
    std::fs::create_dir_all(world.project.join(".git/info")).unwrap();
    std::fs::write(world.project.join(".git/info/grafts"), format!("{second} {stranger}\n")).unwrap();
    assert_eq!(world.git(&["rev-list", "--max-parents=0", "HEAD"]), stranger.as_str());
    check();
}

#[test]
fn commits_branches_and_tags_are_found_by_their_exact_names() {
    let world = World::new();
    let first = world.open().checked_out().clone();
    world.git(&["tag", "light"]);
    world.git(&["tag", "-a", "v1", "-m", "one"]);
    world.git(&["tag", "-a", "tree", "-m", "a tree", "HEAD^{tree}"]);
    world.git(&["branch", "side"]);
    let second = world.commit("second");
    world.git(&["checkout", "-q", "side"]);
    let beside = world.commit("beside");
    world.git(&["tag", "-a", "v2", "-m", "two"]);
    world.git(&["checkout", "-q", "main"]);
    let repo = world.open();
    assert_eq!(repo.resolve_commit("HEAD~1").unwrap().unwrap().commit, first);
    assert_eq!(repo.resolve_commit("nothing").unwrap(), None);
    assert_eq!(repo.resolve_branch("side").unwrap().unwrap().object, beside);
    assert_eq!(repo.resolve_branch("v1").unwrap(), None);
    let light = repo.resolve_tag("light").unwrap().unwrap();
    assert_eq!((&light.object, &light.commit), (&first, &first));
    let (one, two) = (repo.resolve_tag("v1").unwrap().unwrap(), repo.resolve_tag("v2").unwrap().unwrap());
    assert_eq!(one.object.as_str(), world.git(&["rev-parse", "refs/tags/v1"]));
    assert_eq!(one.commit, first);
    assert_eq!(repo.resolve_tag("tree").unwrap(), None);
    for name in ["-d", "", "main~1", "main^{/x}", "a..b", "@{-1}", "a b", "x.lock", "a//b", "a\nb"] {
        assert!(repo.resolve_branch(name).is_err() && repo.resolve_tag(name).is_err(), "{name:?}");
    }
    assert!(repo.resolve_commit("--all").is_err() && repo.resolve_commit("^HEAD").unwrap().is_none());

    let missing = Oid::parse(&"1".repeat(40)).unwrap();
    let asked = BTreeSet::from([one.object.clone(), two.object, second.clone(), beside, missing, repo.empty_tree()]);
    assert_eq!(repo.ancestors_of_head(&asked).unwrap(), BTreeSet::from([one.object, second]));
}

/// Make a ref of these files, `(mode, path, content)`.
fn plant(world: &World, name: &RefName, files: &[(&str, &str, Vec<u8>)]) {
    let mut import = format!("commit {name}\ncommitter c <c@c> 1 +0000\ndata 0\n").into_bytes();
    for (mode, path, content) in files {
        import.extend(format!("M {mode} inline {path}\ndata {}\n", content.len()).bytes());
        import.extend(content);
        import.push(b'\n');
    }
    let file = world.at("import");
    std::fs::write(&file, import).unwrap();
    let mut command = world.command(&world.project, &["fast-import", "--quiet", "--force"]);
    assert!(command.stdin(std::fs::File::open(file).unwrap()).status().unwrap().success());
}

#[test]
fn planted_notes_over_a_limit_or_without_sense_are_counted_and_left_out() {
    let world = World::new();
    let (repo, name) = (world.open(), private());
    let hash = |n: usize| format!("{n:040x}");
    let split = format!("0/{}", &hash(7)[1..]);
    plant(&world, &name, &[
        ("100644", &hash(1), b"\xff\x00 good\n".to_vec()),
        ("100644", &hash(2), vec![b'x'; MAX_NOTE + 1]),
        ("100644", "README", b"text".to_vec()),
        ("120000", &hash(3), b"/etc/passwd".to_vec()),
        ("100644", &split, b"text".to_vec()),
        ("100644", &format!("{}/{}", &hash(1)[..2], &hash(1)[2..]), b"again".to_vec()),
    ]);
    let read = read_notes(&repo, &name).unwrap();
    assert_eq!(read.skipped, Skipped { malformed: 3, large: 1, beyond: 0 });
    assert_eq!(read.notes, NoteMap::from([(Oid::parse(&hash(1)).unwrap(), b"\xff\x00 good\nagain".to_vec())]));
    // The large one is still there after a change of another.
    set(&repo, &name, &repo.empty_tree(), "x");
    assert_eq!(read_notes(&repo, &name).unwrap().skipped, Skipped { large: 1, ..Skipped::default() });

    let files: Vec<(&str, String, Vec<u8>)> = (0..MAX_NOTES + 5).map(|n| ("100644", hash(n), b"x".to_vec())).collect();
    let files: Vec<_> = files.iter().map(|(mode, path, text)| (*mode, path.as_str(), text.clone())).collect();
    plant(&world, &name, &files);
    let read = read_notes(&repo, &name).unwrap();
    assert_eq!((read.notes.len(), read.skipped.beyond), (MAX_NOTES, 5));
    let more = repo.update(&name, |old| Ok(old.notes.clone().into_iter().chain([(repo.empty_tree(), vec![1])]).collect()));
    assert!(matches!(more, Err(Error::Limit(_))), "{more:?}");

    let big: Vec<_> = files.iter().take(20).map(|(mode, path, _)| (*mode, *path, vec![b'x'; MAX_NOTE])).collect();
    plant(&world, &name, &big);
    let read = read_notes(&repo, &name).unwrap();
    assert_eq!((read.notes.len(), read.skipped.beyond), (16, 4));
    let large = repo.update(&name, |_| Ok(NoteMap::from([(repo.empty_tree(), vec![0; MAX_NOTE + 1])])));
    assert!(matches!(large, Err(Error::Limit(_))));
}

#[test]
fn a_ref_that_is_no_commit_or_stands_for_another_is_refused() {
    let world = World::new();
    let (repo, name) = (world.open(), private());
    let shared = RefName::shared(KEY).unwrap();
    set(&repo, &name, &repo.empty_tree(), "secret");
    world.git(&["symbolic-ref", &shared.to_string(), &name.to_string()]);
    assert_eq!(read_notes(&repo, &shared), Err(Error::Symbolic(shared.to_string())));
    assert!(matches!(repo.update(&shared, |old| Ok(old.notes.clone())), Err(Error::Symbolic(_))));
    world.git(&["symbolic-ref", "--delete", &shared.to_string()]);
    assert_eq!(repo.tip(&shared), Ok(None));

    let blob = world.git(&["hash-object", "-w", "--stdin"]);
    world.git(&["update-ref", &shared.to_string(), &blob]);
    assert_eq!(read_notes(&repo, &shared), Err(Error::NotACommit(shared.to_string())));
    let remote = RefName::remote("origin", KEY).unwrap();
    assert!(repo.update(&remote, |old| Ok(old.notes.clone())).is_err(), "one writer for each ref");
}

#[cfg(unix)]
#[test]
fn a_link_in_the_folder_of_git_is_not_written_through() {
    use std::os::unix::fs::symlink;
    let world = World::new();
    let git = world.project.join(".git");
    let outside = world.at("outside");
    std::fs::create_dir_all(&outside).unwrap();
    let repo = world.open();
    let refused = || {
        let done = repo.update(&private(), |_| Ok(NoteMap::from([(repo.empty_tree(), b"x".to_vec())])));
        assert!(matches!(done, Err(Error::Link(_))), "{done:?}");
        assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0);
    };
    let free = (0..=255).map(|n| format!("objects/{n:02x}")).find(|p| !git.join(p).exists()).unwrap();
    for path in ["refs/notes", "refs/notes/chennai/private", "logs/refs/notes", &free, "packed-refs"] {
        let link = git.join(path);
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        symlink(&outside, &link).unwrap();
        refused();
        std::fs::remove_file(&link).unwrap();
    }
    // Two names of one file, of which one is outside.
    let log = git.join(format!("logs/{}", private()));
    std::fs::create_dir_all(log.parent().unwrap()).unwrap();
    std::fs::write(world.at("bashrc"), "").unwrap();
    std::fs::hard_link(world.at("bashrc"), &log).unwrap();
    refused();
    std::fs::remove_file(&log).unwrap();
    // The private facts under the name of the shared ones.
    set(&repo, &private(), &repo.empty_tree(), "secret");
    symlink("private", git.join("refs/notes/chennai/shared")).unwrap();
    assert!(matches!(repo.tip(&RefName::shared(KEY).unwrap()), Err(Error::Link(_))));

    symlink(&outside, git.join("logs/x")).unwrap();
    std::fs::rename(git.join("objects/pack"), world.at("pack")).unwrap();
    symlink(world.at("pack"), git.join("objects/pack")).unwrap();
    assert!(matches!(world.open_at(&world.project), Err(Unusable::Link(_))));
}

#[test]
fn a_linked_worktree_shares_the_notes() {
    let world = World::new();
    let other = world.at("other");
    world.git(&["worktree", "add", "-q", "-b", "wt", other.to_str().unwrap()]);
    let (here, there) = (world.open(), world.open_at(&other).unwrap());
    assert_eq!(here.git_folder(), there.git_folder());
    set(&there, &private(), &there.empty_tree(), "from there");
    assert_eq!(read_notes(&here, &private()).unwrap().notes[&here.empty_tree()], b"from there");
    std::fs::create_dir(other.join("sub")).unwrap();
    assert!(world.open_at(&other.join("sub")).is_ok());
    // It gives the folder of git to a sandbox for its writes, and only for those.
    assert_eq!(there.writing(&["mktree"]).parts().3, [here.git_folder()]);
    assert!(there.git(&["ls-tree"]).parts().3.is_empty());
}

#[test]
fn a_project_cannot_have_another_repository_written() {
    let world = World::new();
    let victim = world.at("victim");
    world.init(&victim, &[]);
    world.git_in(&victim, &["commit", "-q", "--allow-empty", "-m", "x"]);
    let hostile = world.at("hostile");
    std::fs::create_dir(&hostile).unwrap();
    let refused = || {
        let opened = world.open_at(&hostile);
        assert!(matches!(opened, Err(Unusable::Foreign(_))), "{opened:?}");
    };
    std::fs::write(hostile.join(".git"), "gitdir: ../victim/.git\n").unwrap();
    refused();
    // A folder of a worktree that lies in the project, or beside it.
    for fake in ["hostile/fake", "beside", "beside2/worktrees/w"] {
        let folder = world.at(fake);
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(folder.join("commondir"), victim.join(".git").to_str().unwrap()).unwrap();
        std::fs::write(folder.join("gitdir"), hostile.join(".git").to_str().unwrap()).unwrap();
        std::fs::write(hostile.join(".git"), format!("gitdir: {}\n", folder.display())).unwrap();
        refused();
    }
    std::fs::remove_file(hostile.join(".git")).unwrap();
    world.init(&hostile, &[]);
    std::fs::write(hostile.join(".git/commondir"), victim.join(".git").to_str().unwrap()).unwrap();
    refused();
    #[cfg(unix)]
    {
        std::fs::remove_dir_all(hostile.join(".git")).unwrap();
        std::os::unix::fs::symlink(victim.join(".git"), hostile.join(".git")).unwrap();
        refused();
    }
}

#[test]
fn refs_in_another_folder_are_refused() {
    let world = World::new();
    world.git(&["config", "core.repositoryFormatVersion", "1"]);
    world.git(&["config", "extensions.refStorage", &format!("files://{}", world.at("elsewhere").display())]);
    // A git that knows the setting finds no commit there, and one that does not refuses it.
    assert!(world.open_at(&world.project).is_err());
}

#[test]
fn a_shallow_clone_does_not_know_its_roots() {
    let world = World::new();
    let first = world.open().checked_out().clone();
    let second = world.commit("second");
    let url = format!("file://{}", world.project.display());
    let clone = world.at("clone");
    world.git(&["clone", "-q", "--template=", "--depth=1", &url, clone.to_str().unwrap()]);
    let repo = world.open_at(&clone).unwrap();
    assert!(repo.is_shallow() && !world.open().is_shallow());
    assert_eq!(repo.root_commits().unwrap(), None);
    assert_eq!(repo.ancestors_of_head(&BTreeSet::from([first, second.clone()])).unwrap(), BTreeSet::from([second]));
    set(&repo, &private(), &repo.empty_tree(), "x");
}

#[test]
fn a_purge_leaves_one_commit_and_no_log() {
    let world = World::new();
    let (repo, name) = (world.open(), private());
    for text in ["one", "two", "three"] {
        set(&repo, &name, &repo.empty_tree(), text);
    }
    let full = name.to_string();
    let log = world.project.join(".git/logs").join(&full);
    assert_eq!(world.git(&["rev-list", "--count", &full]), "3");
    assert_eq!(std::fs::read_to_string(&log).unwrap().lines().count(), 3);
    let head = repo.checked_out().clone();
    let done = repo.purge(&name, |old| {
        assert_eq!(old.notes.len(), 1);
        Ok(NoteMap::from([(head.clone(), b"kept".to_vec())]))
    });
    assert!(done.unwrap().changed);
    assert_eq!(world.git(&["rev-list", "--count", &full]), "1");
    assert_eq!(world.git(&["reflog", "show", &full]), "");
    assert_eq!(std::fs::read_to_string(&log).unwrap(), "");
    assert_eq!(read_notes(&repo, &name).unwrap().notes, NoteMap::from([(head, b"kept".to_vec())]));
    let missing = RefName::private(OTHER).unwrap();
    assert_eq!(repo.purge(&missing, |_| Ok(NoteMap::new())), Ok(Written { tip: None, changed: false }));
}

#[test]
fn why_notes_cannot_be_used_is_told() {
    let world = World::new();
    std::fs::create_dir(world.at("plain")).unwrap();
    assert_eq!(world.open_at(&world.at("plain")).unwrap_err(), Unusable::NoRepository);
    world.init(&world.at("new"), &[]);
    assert_eq!(world.open_at(&world.at("new")).unwrap_err(), Unusable::NoCommit);
    std::fs::create_dir_all(world.at("broken/.git")).unwrap();
    assert!(matches!(world.open_at(&world.at("broken")).unwrap_err(), Unusable::Git(_)));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let refs = world.project.join(".git/refs");
        std::fs::set_permissions(&refs, PermissionsExt::from_mode(0o555)).unwrap();
        // Root can write everywhere.
        if !places::can_write(&refs) {
            assert_eq!(world.open_at(&world.project).unwrap_err(), Unusable::NotWritable(refs.clone()));
        }
        std::fs::set_permissions(&refs, PermissionsExt::from_mode(0o755)).unwrap();
    }
}

/// Two folders, each of which is in the next one 256 times, are few objects and a tree without end.
fn endless(world: &World, name: &RefName) {
    let blob = world.git(&["hash-object", "-w", "--stdin"]);
    let mktree = |text: String| {
        std::fs::write(world.at("tree"), text).unwrap();
        let mut command = world.command(&world.project, &["mktree"]);
        let output = command.stdin(std::fs::File::open(world.at("tree")).unwrap()).output().unwrap();
        String::from_utf8(output.stdout).unwrap().trim().to_string()
    };
    let mut tree = mktree(format!("100644 blob {blob}\t{}\n", "0".repeat(2)));
    for _ in 0..19 {
        tree = mktree((0..256).map(|n| format!("040000 tree {tree}\t{n:02x}\n")).collect());
    }
    let commit = world.git(&["commit-tree", "-m", "x", &tree]);
    world.git(&["update-ref", &name.to_string(), &commit]);
}

#[test]
fn a_tree_without_end_is_given_up_at_once() {
    let world = World::new();
    let (repo, name) = (world.open(), private());
    endless(&world, &name);
    let start = Instant::now();
    assert!(matches!(read_notes(&repo, &name), Err(Error::Limit(_))));
    assert!(start.elapsed() < Duration::from_secs(5), "{:?}", start.elapsed());

    // Folders that are no part of an id are not looked into.
    let outer = world.git(&["rev-parse", &format!("{name}^{{tree}}")]);
    std::fs::write(world.at("tree"), format!("040000 tree {outer}\tabc\n040000 tree {outer}\tzz\n")).unwrap();
    let mut command = world.command(&world.project, &["mktree"]);
    let output = command.stdin(std::fs::File::open(world.at("tree")).unwrap()).output().unwrap();
    let commit = world.git(&["commit-tree", "-m", "x", String::from_utf8(output.stdout).unwrap().trim()]);
    let read = repo.read_commit(&Oid::parse(&commit).unwrap()).unwrap();
    assert_eq!((read.notes.len(), read.skipped.malformed), (0, 2));
}

/// Git waits for a pipe in the place of a ref. The question is given up, and not asked again.
#[cfg(unix)]
#[test]
fn a_question_that_ran_into_its_limit_is_not_asked_again() {
    let world = World::new();
    let repo = world.open();
    let pipe = world.project.join(".git/refs/stuck");
    assert!(Command::new("mkfifo").arg(&pipe).status().unwrap().success());
    let limit = Duration::from_millis(300);
    let ask = || repo.ask_within(&["rev-parse", "--verify", "refs/stuck"], None, limit);
    assert!(matches!(ask(), Err(Error::TimedOut(_))));
    let start = Instant::now();
    assert!(matches!(ask(), Err(Error::TimedOut(_))));
    assert!(start.elapsed() < Duration::from_millis(100));
    assert!(repo.ask(&["rev-parse", "HEAD"], None).unwrap().status.success(), "others still are");
}

#[test]
fn what_is_kept_of_others_has_no_history_and_no_log() {
    let world = World::new();
    let (repo, name) = (world.open(), RefName::remote("origin", OTHER).unwrap());
    let notes = |text: &str| NoteMap::from([(repo.empty_tree(), text.into())]);
    let one = repo.keep(&name, None, &notes("one")).unwrap();
    assert_eq!(repo.keep(&name, None, &notes("two")), Err(Error::Busy(name.to_string(), "try again".into())));
    let two = repo.keep(&name, Some(&one), &notes("two")).unwrap();
    assert_eq!(repo.keep(&name, Some(&two), &notes("two")), Ok(two.clone()), "the same notes are the same commit");
    let said = world.git(&["cat-file", "commit", two.as_str()]);
    assert!(!said.contains("parent") && said.contains("chennai <chennai@localhost> 946684800 +0000"), "{said}");
    assert_eq!(world.git(&["reflog", "show", &name.to_string()]), "");
    world.git(&["fsck", "--strict"]);
}

/// A pipe that nobody writes to would hold up a git that reads it.
#[cfg(unix)]
#[test]
fn a_configuration_that_never_ends_does_not_hold_up() {
    let mut endless = Launch::new(crate::shared::run::Tool::Git, Path::new("/bin/sh"));
    let start = std::time::Instant::now();
    let slow = endless.args(["-c", "sleep 60"]).output_within(None, Duration::from_millis(200), 10);
    assert_eq!(slow.unwrap_err().kind(), ErrorKind::TimedOut);
    let mut much = Launch::new(crate::shared::run::Tool::Git, Path::new("/bin/sh"));
    let much = much.args(["-c", "yes"]).output_within(None, Duration::from_secs(30), 1000);
    assert_eq!(much.unwrap_err().kind(), ErrorKind::FileTooLarge);
    assert!(start.elapsed() < Duration::from_secs(20));
}
