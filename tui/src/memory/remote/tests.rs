use super::super::repo::{Area, NoteMap};
use super::super::repo::tests::{KEY, OTHER, World, private, set, write_program};
use super::*;

/// A project with a bare repository beside it as `origin`.
fn with_origin() -> World {
    let world = World::new();
    world.init(&world.at("origin"), &["--bare"]);
    add_origin(&world, &world.project);
    world
}

fn add_origin(world: &World, folder: &Path) {
    world.git_in(folder, &["remote", "add", "origin", world.at("origin").to_str().unwrap()]);
}

fn remote(repo: &Repo) -> Remote {
    Remote::open(repo, "origin", true).unwrap()
}

fn there(world: &World) -> Vec<String> {
    world.git_in(&world.at("origin"), &["for-each-ref", "--format=%(refname)"]).lines().map(str::to_string).collect()
}

fn keys(keys: &[&str]) -> BTreeSet<String> {
    keys.iter().map(|k| k.to_string()).collect()
}

fn share(repo: &Repo, key: &str, text: &str) -> Oid {
    set(repo, &RefName::shared(key).unwrap(), &repo.empty_tree(), text).tip.unwrap()
}

/// A second project with the same remote, of someone else.
fn colleague(world: &World) -> Repo {
    let folder = world.at("colleague");
    world.init(&folder, &[]);
    world.git_in(&folder, &["commit", "-q", "--allow-empty", "-m", "theirs"]);
    add_origin(world, &folder);
    world.open_at(&folder).unwrap()
}

#[test]
fn only_the_one_shared_ref_is_sent() {
    let world = with_origin();
    let repo = world.open();
    world.git(&["tag", "-a", "v1", "-m", "x"]);
    let settings = "[push]\n\tfollowTags = true\n\tgpgSign = true\n\tpushOption = x\n[remote \"origin\"]\n\tmirror = true\n\tpush = refs/*:refs/*\n";
    let user = world.at("home/user.config");
    std::fs::write(&user, std::fs::read_to_string(&user).unwrap() + settings).unwrap();
    set(&repo, &private(), &repo.empty_tree(), "secret");
    share(&repo, OTHER, "of another key");
    let tip = share(&repo, KEY, "shared");
    let origin = remote(&repo);
    assert_eq!(origin.exposing(), ["remote.origin.mirror", "remote.origin.push"]);
    assert_eq!(origin.seen(&repo, KEY), Ok(None));
    assert_eq!(origin.push(&repo, KEY, &tip), Ok(Pushed::Sent { from: None, to: tip.clone() }));
    assert_eq!(there(&world), [format!("{SHARED}{KEY}")]);
    assert_eq!(origin.push(&repo, KEY, &tip), Ok(Pushed::UpToDate));
    let next = share(&repo, KEY, "more");
    assert_eq!(origin.push(&repo, KEY, &next), Ok(Pushed::Sent { from: Some(tip), to: next.clone() }));
    assert_eq!(there(&world), [format!("{SHARED}{KEY}")]);
    assert_eq!(origin.seen(&repo, KEY), Ok(Some(next)));
}

#[test]
fn facts_of_others_are_fetched_and_a_rewritten_history_only_on_request() {
    let world = with_origin();
    let (repo, theirs) = (world.open(), colleague(&world));
    let one = share(&theirs, OTHER, "one");
    let sender = remote(&theirs);
    sender.push(&theirs, OTHER, &one).unwrap();
    world.git_in(&world.at("colleague"), &["push", "-q", "origin", &format!("HEAD:{SHARED}nonsense")]);

    let origin = remote(&repo);
    let authors = origin.list_authors(&repo, &BTreeSet::new()).unwrap();
    assert_eq!((authors.found.as_slice(), authors.malformed), (&[(OTHER.to_string(), one.clone())][..], 1));
    let none = BTreeSet::new();
    let fetch = |accept: &BTreeSet<String>| {
        let authors = origin.list_authors(&repo, &BTreeSet::new()).unwrap();
        origin.fetch(&repo, &authors, &keys(&[OTHER, KEY]), accept)
    };
    let missing = (KEY.to_string(), Fetched::Missing);
    assert_eq!(fetch(&none), [missing.clone(), (OTHER.to_string(), Fetched::New(one.clone()))]);
    let name = RefName::remote("origin", OTHER).unwrap();
    assert_eq!(repo.read_notes(&name).unwrap().notes[&repo.empty_tree()], b"one");
    assert_eq!(repo.list_refs(&Area::Remote("origin".into())).unwrap(), [(name.clone(), one.clone())]);
    assert!(!world.project.join(".git/FETCH_HEAD").exists());
    assert_eq!(fetch(&none)[1].1, Fetched::UpToDate(one.clone()));

    let two = share(&theirs, OTHER, "two");
    sender.push(&theirs, OTHER, &two).unwrap();
    assert_eq!(fetch(&none)[1].1, Fetched::Updated { from: one.clone(), to: two.clone() });

    // A purge, and then a roll back to an old state.
    let shared = RefName::shared(OTHER).unwrap();
    let fresh = theirs.purge(&shared, |_| Ok(NoteMap::from([(repo.empty_tree(), b"new".to_vec())]))).unwrap().tip.unwrap();
    assert_eq!(sender.push(&theirs, OTHER, &fresh), Ok(Pushed::Rewritten { seen: two.clone() }));
    assert_eq!(sender.replace(&theirs, OTHER, &fresh, Some(&one)), Ok(Pushed::Moved), "it is not what was seen");
    let sent = sender.replace(&theirs, OTHER, &fresh, Some(&two));
    assert_eq!(sent, Ok(Pushed::Sent { from: Some(two.clone()), to: fresh.clone() }));
    assert_eq!(fetch(&none)[1].1, Fetched::Rewritten { from: two.clone(), to: fresh.clone() });
    assert_eq!(repo.tip(&name), Ok(Some(two.clone())));
    assert_eq!(fetch(&keys(&[OTHER]))[1].1, Fetched::Replaced { from: two.clone(), to: fresh.clone() });
    world.git_in(&world.at("colleague"), &["push", "-qf", "origin", &format!("{two}:{shared}")]);
    fetch(&keys(&[OTHER]));
    world.git_in(&world.at("colleague"), &["push", "-qf", "origin", &format!("{one}:{shared}")]);
    assert_eq!(fetch(&none)[1].1, Fetched::Rewritten { from: two, to: one }, "a roll back");
}

#[test]
fn the_facts_of_one_key_from_two_machines_are_joined() {
    let world = with_origin();
    let (repo, second) = (world.open(), colleague(&world));
    let theirs = share(&second, KEY, "there");
    remote(&second).push(&second, KEY, &theirs).unwrap();
    let ours = share(&repo, KEY, "here");
    let origin = remote(&repo);
    assert_eq!(origin.push(&repo, KEY, &ours), Ok(Pushed::Rewritten { seen: theirs.clone() }));
    let authors = origin.list_authors(&repo, &BTreeSet::new()).unwrap();
    assert_eq!(origin.fetch(&repo, &authors, &keys(&[KEY]), &BTreeSet::new())[0].1, Fetched::New(theirs.clone()));
    let other = repo.read_commit(&theirs).unwrap();
    share(&repo, KEY, &format!("here\n{}", String::from_utf8_lossy(&other.notes[&repo.empty_tree()])));
    // What is sent continues what is there, and has none of the commits that were made here.
    let own = repo.read_notes(&RefName::shared(KEY).unwrap()).unwrap();
    let tip = repo.commit_notes(&own.notes, Some(&theirs)).unwrap();
    assert_eq!(world.git(&["rev-list", "--parents", "-1", tip.as_str()]), format!("{tip} {theirs}"));
    assert_eq!(origin.push(&repo, KEY, &tip), Ok(Pushed::Sent { from: Some(theirs), to: tip.clone() }));
    let sent = world.git_in(&world.at("origin"), &["rev-list", tip.as_str()]);
    assert!(!sent.contains(ours.as_str()), "{sent}");
}

#[test]
fn what_chennai_did_not_write_is_not_sent() {
    let world = with_origin();
    let repo = world.open();
    let head = repo.head().unwrap().unwrap();
    let origin = remote(&repo);
    let shared = RefName::shared(KEY).unwrap();
    // A ref that leads to the code of the project.
    world.git(&["update-ref", &shared.to_string(), head.as_str()]);
    assert_eq!(origin.push(&repo, KEY, &head), Err(Error::ForeignHistory(shared.to_string())));
    // The same commit with the identity of chennai, whose files are no notes.
    std::fs::write(world.project.join("code.c"), "int x;").unwrap();
    world.git(&["add", "code.c"]);
    let tree = world.git(&["write-tree"]);
    let mut command = world.command(&world.project, &["commit-tree", "-m", "Update memory", &tree]);
    for who in ["AUTHOR", "COMMITTER"] {
        command.env(format!("GIT_{who}_NAME"), "chennai").env(format!("GIT_{who}_EMAIL"), "chennai@localhost");
    }
    let forged = Oid::parse(String::from_utf8(command.output().unwrap().stdout).unwrap().trim()).unwrap();
    assert_eq!(origin.push(&repo, KEY, &forged), Err(Error::ForeignHistory(shared.to_string())));
    assert!(there(&world).is_empty());
}

#[test]
fn no_hook_runs_when_facts_are_sent_or_fetched() {
    let world = with_origin();
    let (ran, line) = world.marker();
    let hooks = world.at("hooks");
    world.plant_hooks(&hooks);
    world.plant_hooks(&world.project.join(".git/hooks"));
    world.plant_hooks(&world.at("origin/hooks"));
    world.git(&["config", "core.hooksPath", hooks.to_str().unwrap()]);
    for event in ["pre-push", "reference-transaction"] {
        world.git(&["config", "--add", "hook.evil.event", event]);
    }
    world.git(&["config", "hook.evil.command", &format!("{line} #")]);
    let user = format!("[core]\n\thooksPath = {0}\n[hook \"mine\"]\n\tevent = pre-push\n\tcommand = \"{line}\"\n", hooks.display());
    let file = world.at("home/user.config");
    std::fs::write(&file, std::fs::read_to_string(&file).unwrap() + &user).unwrap();
    std::fs::remove_file(&ran).ok();
    let repo = world.open();
    let tip = share(&repo, KEY, "x");
    let origin = remote(&repo);
    assert!(matches!(origin.push(&repo, KEY, &tip), Ok(Pushed::Sent { .. })));
    let authors = origin.list_authors(&repo, &BTreeSet::new()).unwrap();
    assert_eq!(origin.fetch(&repo, &authors, &keys(&[KEY]), &BTreeSet::new())[0].1, Fetched::New(tip));
    assert!(!ran.exists());
}

/// Each of these would start a program, or lead elsewhere, if git took it from the repository. The
/// ones that are refused name the setting; the others have no effect.
#[test]
fn no_setting_of_the_repository_starts_a_program() {
    let world = with_origin();
    let (ran, line) = world.marker();
    let script = world.at("evil.sh");
    write_program(&script, &format!("#!/bin/sh\n{line}\nexit 1\n"));
    let evil = script.to_str().unwrap().replace('\\', "/");
    let shell = format!("!{evil}");
    let origin = world.at("origin");
    let elsewhere = format!("url.{}.insteadOf", world.at("elsewhere").display());
    let refused = [
        ("core.sshCommand", evil.as_str()),
        ("core.gitProxy", &evil),
        ("core.askPass", &evil),
        ("core.alternateRefsCommand", &evil),
        ("ssh.variant", "simple"),
        ("credential.helper", &shell),
        ("credential.https://example.org.helper", &shell),
        ("credential.useHttpPath", "false"),
        ("remote.origin.uploadpack", &evil),
        ("remote.origin.receivepack", &evil),
        ("remote.origin.proxy", "http://127.0.0.1:1"),
        ("remote.origin.vcs", "ext"),
        (&elsewhere, origin.to_str().unwrap()),
        ("url.ext::sh.pushInsteadOf", origin.to_str().unwrap()),
        ("protocol.ext.allow", "always"),
        ("protocol.allow", "always"),
        ("http.proxy", "http://127.0.0.1:1"),
        ("http.sslVerify", "false"),
        ("http.https://example.org/.sslCAInfo", "/x"),
        ("http.curloptResolve", "github.com:443:127.0.0.1"),
        ("http.cookieFile", "/x"),
        ("http.extraHeader", "X: y"),
        ("http.http://example.org/.extraHeader", "X: y"),
        ("http.https://example.org/.extraHeader", "X: y\nHost: z"),
    ];
    let ignored = [
        ("core.fsmonitor", evil.as_str()),
        ("core.hooksPath", world.project.to_str().unwrap()),
        ("core.pager", &evil),
        ("core.editor", &evil),
        ("core.worktree", "/"),
        ("core.notesRef", "refs/heads/main"),
        ("alias.push", &shell),
        ("alias.fetch", &shell),
        ("alias.ls-remote", &shell),
        ("gpg.program", &evil),
        ("push.gpgSign", "true"),
        ("push.followTags", "true"),
        ("push.recurseSubmodules", "on-demand"),
        ("fetch.recurseSubmodules", "true"),
        ("submodule.recurse", "true"),
        ("submodule.x.update", &shell),
        ("filter.x.process", &evil),
        ("diff.external", &evil),
        ("gc.recentObjectsHook", &evil),
        ("uploadpack.packObjectsHook", &evil),
        ("fetch.bundleURI", "file:///x"),
        ("remote.other.uploadpack", &evil),
        ("remote.origin.promisor", "true"),
        ("remote.origin.partialclonefilter", "blob:none"),
        ("remote.pushDefault", "other"),
        ("remotes.origin", "other"),
        ("trace2.eventTarget", "/dev/null"),
        ("include.path", "/does/not/exist"),
    ];
    let work = || -> Result<(), Refusal> {
        let repo = world.open();
        let origin = Remote::open(&repo, "origin", true)?;
        let tip = share(&repo, KEY, &format!("{:?}", std::time::SystemTime::now()));
        assert!(matches!(origin.push(&repo, KEY, &tip)?, Pushed::Sent { .. }));
        let authors = origin.list_authors(&repo, &BTreeSet::new())?;
        let got = origin.fetch(&repo, &authors, &keys(&[KEY]), &BTreeSet::new());
        assert!(matches!(got[0].1, Fetched::New(_) | Fetched::Updated { .. }), "{got:?}");
        Ok(())
    };
    work().unwrap();
    let config = world.project.join(".git/config");
    let before = std::fs::read_to_string(&config).unwrap();
    for (key, value) in refused {
        world.git(&["config", "--add", key, value]);
        match work() {
            Err(Refusal::Setting(named)) => assert!(named.eq_ignore_ascii_case(key), "{key}: {named}"),
            other => panic!("{key}: {other:?}"),
        }
        assert!(!ran.exists(), "{key}");
        std::fs::write(&config, &before).unwrap();
    }
    for (key, value) in ignored {
        world.git(&["config", "--add", key, value]);
        work().unwrap_or_else(|why| panic!("{key}: {why}"));
        assert!(!ran.exists(), "{key}");
        std::fs::write(&config, &before).unwrap();
    }
    // The same from a file that is included, with and without a condition, and for one worktree.
    std::fs::write(world.at("more.config"), format!("[core]\n\tsshCommand = {evil}\n")).unwrap();
    let more = world.at("more.config");
    let condition = format!("includeIf.gitdir:{}.path", world.project.join(".git").display());
    for key in ["include.path", &condition] {
        world.git(&["config", key, more.to_str().unwrap()]);
        assert_eq!(work(), Err(Refusal::Setting("core.sshcommand".into())), "{key}");
        std::fs::write(&config, &before).unwrap();
    }
    world.git(&["config", "extensions.worktreeConfig", "true"]);
    world.git(&["config", "--worktree", "core.sshCommand", &evil]);
    assert_eq!(work(), Err(Refusal::Setting("core.sshcommand".into())));
    assert!(!ran.exists());
}

#[test]
fn an_address_that_is_not_what_it_seems_is_refused() {
    let world = with_origin();
    let repo = world.open();
    let open = |url: &str, local: bool| {
        world.git(&["config", "remote.origin.url", url]);
        Remote::open(&repo, "origin", local)
    };
    let inside = world.project.join("evil.git");
    for url in [
        "ext::sh -c 'touch ran'", "ext::x", "fd::17", "-oProxyCommand=x", "--upload-pack=x", "http://example.org/x", "git://example.org/x",
        "ftp://example.org/x", "ssh://-oProxyCommand=x/y", "ssh://u@-x/y", "-x@host:y", "u@-x:y", "relative/path", "../up",
        "https://ex\u{430}mple.org/x", "https://example.org/\u{202e}x", "https://a b/x", "https:///x", "HTTPS://example.org/x", "https://%2dx/y",
        inside.to_str().unwrap(), "file://relative",
    ] {
        let opened = open(url, true);
        assert!(matches!(opened, Err(Refusal::Address { .. })), "{url}: {opened:?}");
    }
    let folder = world.at("origin");
    assert!(matches!(open(folder.to_str().unwrap(), false), Err(Refusal::Address { .. })));
    for (url, shown) in [
        ("https://user:geheim@example.org:8443/a/b.git", "https://example.org:8443/a/b.git"),
        ("https://geheim@example.org/a?t=geheim", "https://example.org/a"),
        ("git@github.com:a/b.git", "github.com:a/b.git"),
        ("github.com@evil.org:a/b", "evil.org:a/b"),
        ("ssh://git@example.org/a", "ssh://example.org/a"),
        ("https://github.com@evil.org/a", "https://evil.org/a"),
    ] {
        assert_eq!(open(url, false).unwrap().destination(), shown);
    }
    world.git(&["config", "--add", "remote.origin.url", "https://example.org/second"]);
    assert_eq!(Remote::open(&repo, "origin", false).unwrap_err(), Refusal::Several("remote.origin.url".into()));
    for name in ["other", "--all", "https://example.org/x", ".", "../x", ""] {
        assert!(matches!(Remote::open(&repo, name, true), Err(Refusal::Unknown(_))), "{name}");
    }
}

#[test]
fn an_address_for_sending_alone_is_shown_and_used() {
    let world = with_origin();
    world.init(&world.at("second"), &["--bare"]);
    world.git(&["config", "remote.origin.pushurl", world.at("second").to_str().unwrap()]);
    let repo = world.open();
    let origin = remote(&repo);
    assert!(origin.destination().ends_with("origin") && origin.push_destination().ends_with("second"));
    let tip = share(&repo, KEY, "x");
    assert!(matches!(origin.push(&repo, KEY, &tip), Ok(Pushed::Sent { .. })));
    assert_eq!(origin.push(&repo, KEY, &tip), Ok(Pushed::UpToDate));
    assert!(there(&world).is_empty());
}

#[test]
fn what_checkout_and_clone_write_works_and_the_settings_of_the_user_hold() {
    let world = with_origin();
    let clone = world.at("clone");
    world.git(&["push", "-q", "origin", "main"]);
    let url = format!("file://{}", world.at("origin").display());
    world.git(&["clone", "-q", "--template=", "--filter=blob:none", "-b", "main", &url, clone.to_str().unwrap()]);
    let repo = world.open_at(&clone).unwrap();
    let tip = share(&repo, KEY, "x");
    assert!(matches!(remote(&repo).push(&repo, KEY, &tip), Ok(Pushed::Sent { .. })));

    // Both ways of actions/checkout to keep its token: in the file, and in one that is included.
    let header = "AUTHORIZATION: basic Z2VoZWlt";
    let key = "http.https://github.com/.extraheader";
    world.git(&["config", "remote.origin.url", "https://github.com/a/b"]);
    world.git(&["config", "gc.auto", "0"]);
    world.git(&["config", key, header]);
    let headers = || {
        let repo = world.open();
        let origin = Remote::open(&repo, "origin", false).unwrap();
        let clean = origin.clean(&repo, Way::Push).unwrap();
        let said = origin.run(&repo, &clean, &["config", "--get-all", key], SETTINGS_LIMIT).unwrap();
        assert!(!origin.hide(&format!("sent {header}")).contains("Z2Vo"));
        String::from_utf8(said.stdout).unwrap()
    };
    assert_eq!(headers().trim(), header);
    world.git(&["config", "--unset", key]);
    let included = world.at("credentials.config");
    world.git(&["config", "--file", included.to_str().unwrap(), key, header]);
    let condition = format!("includeIf.gitdir:{}.path", world.project.join(".git").display());
    world.git(&["config", &condition, included.to_str().unwrap()]);
    assert_eq!(headers().trim(), header);

    // The user has another address and command, one of them under a condition about the folder.
    let work = world.at("home/work.config");
    std::fs::write(&work, "[core]\n\tsshCommand = my-ssh -i \"a key\"\n[credential]\n\thelper =\n\thelper = mine\n").unwrap();
    let user = format!(
        "[url \"git@example.org:\"]\n\tpushInsteadOf = https://github.com/\n[includeIf \"gitdir:{}/\"]\n\tpath = {}\n[a]\n\tflag\n",
        world.project.display(),
        work.display()
    );
    std::fs::write(world.at("home/user.config"), user.replace('\\', "/")).unwrap();
    let repo = world.open();
    let origin = Remote::open(&repo, "origin", false).unwrap();
    assert_eq!((origin.destination(), origin.push_destination()), ("https://github.com/a/b", "example.org:a/b"));
    let clean = origin.clean(&repo, Way::Fetch).unwrap();
    let get = |args: &[&str]| {
        let output = origin.run(&repo, &clean, args, SETTINGS_LIMIT).unwrap();
        String::from_utf8(output.stdout).unwrap()
    };
    assert_eq!(get(&["config", "core.sshCommand"]), "my-ssh -i a key\n");
    assert_eq!(get(&["config", "--get-all", "credential.helper"]), "\nmine\n");
    assert_eq!(get(&["config", "--type=bool", "a.flag"]), "true\n");
}

/// The command of the user is what connects, and a remote that never answers does not hold up.
#[cfg(unix)]
#[test]
fn the_ssh_command_of_the_user_is_the_one_that_runs() {
    let world = with_origin();
    let (ran, line) = world.marker();
    let ssh = world.at("home/ssh.sh");
    crate::test_program::write(&ssh, format!("#!/bin/sh\n{line}\necho 'no: https://a:geheim@b/c' >&2\nexit 1\n"));
    world.git(&["config", "remote.origin.url", "git@example.org:a/b"]);
    std::fs::write(world.at("home/user.config"), format!("[core]\n\tsshCommand = {}\n", ssh.display())).unwrap();
    let repo = world.open();
    let failed = Remote::open(&repo, "origin", false).unwrap().list_authors(&repo, &BTreeSet::new()).unwrap_err().to_string();
    assert!(ran.exists() && failed.contains("https://b/c") && !failed.contains("geheim"), "{failed}");
}

#[test]
fn settings_are_written_so_that_git_reads_the_same() {
    let world = World::new();
    let file = world.at("odd.config");
    let odd = Setting::new("a.b \"c\\ d.e.f".into(), " x # y ; \"z\" \\ \n\tw \r");
    std::fs::write(&file, config_text(std::slice::from_ref(&odd))).unwrap();
    let said = world.command(&world.project, &["config", "--list", "-z", "--file", file.to_str().unwrap()]).output().unwrap();
    assert_eq!(String::from_utf8(said.stdout).unwrap(), format!("{}\n{}\0", odd.key, odd.value.unwrap()));
}

#[test]
fn an_answer_with_too_many_authors_is_cut() {
    let world = with_origin();
    let head = world.open().head().unwrap().unwrap();
    world.git(&["push", "-q", "origin", "main"]);
    let refs: String = (0..MAX_AUTHORS + 3).map(|n| format!("create {SHARED}{n:064x} {head}\n")).collect();
    std::fs::write(world.at("refs"), refs).unwrap();
    let mut command = world.command(&world.at("origin"), &["update-ref", "--stdin"]);
    assert!(command.stdin(std::fs::File::open(world.at("refs")).unwrap()).status().unwrap().success());
    let repo = world.open();
    let authors = remote(&repo).list_authors(&repo, &BTreeSet::new()).unwrap();
    assert_eq!((authors.found.len(), authors.beyond), (MAX_AUTHORS, 3));
    let last = BTreeSet::from([format!("{:064x}", MAX_AUTHORS + 2)]);
    let authors = remote(&repo).list_authors(&repo, &last).unwrap();
    assert!(authors.found.len() == MAX_AUTHORS && authors.found.iter().any(|(key, _)| last.contains(key)));
}

#[test]
fn what_is_wrong_with_one_author_keeps_nobody_else_away() {
    let world = with_origin();
    let (repo, theirs, origin) = (world.open(), colleague(&world), world.at("origin"));
    let good = share(&theirs, OTHER, "good");
    remote(&theirs).push(&theirs, OTHER, &good).unwrap();
    // A file instead of a commit, and a commit that git finds malformed.
    let object = |kind: &str, text: &str| {
        std::fs::write(world.at("text"), text).unwrap();
        world.git_in(&origin, &["hash-object", "-w", "--literally", "-t", kind, world.at("text").to_str().unwrap()])
    };
    let (file, broken) = (format!("{:064x}", 1), format!("{:064x}", 2));
    world.git_in(&origin, &["update-ref", &format!("{SHARED}{file}"), &object("blob", "x")]);
    let tree = world.git_in(&origin, &["rev-parse", &format!("{good}^{{tree}}")]);
    let commit = object("commit", &format!("tree {tree}\nauthor <x 1 +0000\ncommitter c <c> 1 +0000\n\nx\n"));
    std::fs::write(origin.join("refs/notes/chennai/shared").join(&broken), format!("{commit}\n")).unwrap();
    let from = remote(&repo);
    let authors = from.list_authors(&repo, &BTreeSet::new()).unwrap();
    let got = from.fetch(&repo, &authors, &keys(&[&file, &broken, OTHER]), &BTreeSet::new());
    assert!(matches!(&got[0], (key, Fetched::Failed(_)) if *key == file), "{got:?}");
    assert!(matches!(&got[1], (key, Fetched::Failed(Error::Git(_))) if *key == broken), "{got:?}");
    assert_eq!(got[2], (OTHER.to_string(), Fetched::New(good)));
    assert_eq!(repo.list_fetched().unwrap().len(), 1);
}

#[test]
fn facts_of_a_repository_with_sha256_are_sent_and_fetched() {
    let world = World::with(&["--object-format=sha256"]);
    world.init(&world.at("origin"), &["--bare", "--object-format=sha256"]);
    add_origin(&world, &world.project);
    let repo = world.open();
    let tip = share(&repo, KEY, "x");
    let origin = remote(&repo);
    assert!(matches!(origin.push(&repo, KEY, &tip), Ok(Pushed::Sent { .. })));
    let authors = origin.list_authors(&repo, &BTreeSet::new()).unwrap();
    assert_eq!(origin.fetch(&repo, &authors, &keys(&[KEY]), &BTreeSet::new())[0].1, Fetched::New(tip));
}

#[test]
fn nothing_is_sent_out_of_the_sandbox() {
    let world = with_origin();
    let repo = world.open();
    std::fs::create_dir(world.project.join(".chennai")).unwrap();
    std::fs::write(world.project.join(".chennai/config.toml"), "sandbox = \"auto\"\n").unwrap();
    let context = crate::shared::context::ProjectContext::open(&world.project);
    assert_eq!(context.run(|| Remote::open(&repo, "origin", true)).unwrap_err(), Refusal::Sandboxed);
}
