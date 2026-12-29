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

/// A note about the project.
fn note(repo: &Repo, text: &str) -> NoteMap {
    NoteMap::from([(repo.empty_tree(), text.into())])
}

/// Send `text` as the facts of `key`, whatever is there.
fn push(repo: &Repo, key: &str, text: &str) -> Result<Pushed, Error> {
    let origin = remote(repo);
    let there = origin.look(repo, key)?;
    origin.push(repo, key, &note(repo, text), there.tip.as_ref())
}

fn fetch(repo: &Repo, key: &str) -> Result<NoteMap, Error> {
    remote(repo).fetch(repo, &[key]).remove(0).map(|notes| notes.notes)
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
    set(&repo, &RefName::shared(OTHER).unwrap(), &repo.empty_tree(), "of another key");
    let origin = remote(&repo);
    assert_eq!(origin.exposing(), ["remote.origin.mirror", "remote.origin.push"]);
    assert_eq!(origin.look(&repo, KEY), Ok(There { tip: None, notes: Ok(Notes::default()) }));
    let one = note(&repo, "one");
    assert_eq!(origin.push(&repo, KEY, &one, None), Ok(Pushed::Sent));
    let name = format!("{SHARED}{KEY}");
    assert_eq!(there(&world), [name.as_str()]);
    let first = origin.look(&repo, KEY).unwrap();
    assert_eq!(first.notes.unwrap().notes, one);
    assert_eq!(origin.push(&repo, KEY, &one, first.tip.as_ref()), Ok(Pushed::UpToDate));

    // It is changed only from what was seen, and what was there is out of reach then.
    let two = note(&repo, "two");
    assert_eq!(origin.push(&repo, KEY, &two, None), Ok(Pushed::Moved));
    assert_eq!(origin.push(&repo, KEY, &two, Some(repo.checked_out())), Ok(Pushed::Moved));
    assert_eq!(origin.push(&repo, KEY, &two, first.tip.as_ref()), Ok(Pushed::Sent));
    assert_eq!(fetch(&repo, KEY), Ok(two));
    assert_eq!(there(&world), [name.as_str()]);
    let origin = world.at("origin");
    assert_eq!(world.git_in(&origin, &["rev-list", "--count", "--all"]), "1");
    world.git_in(&origin, &["gc", "-q", "--prune=now"]);
    let objects = world.git_in(&origin, &["cat-file", "--batch-all-objects", "--batch-check=%(objecttype)"]);
    assert_eq!(objects.lines().collect::<Vec<_>>().len(), 3, "a commit, a tree and a note: {objects}");
    assert!(!world.project.join(".git/FETCH_HEAD").exists());
}

#[test]
fn a_command_that_uses_the_network_has_no_object_of_the_project() {
    let world = with_origin();
    let repo = world.open();
    let origin = remote(&repo);
    let head = repo.checked_out().as_str();
    for way in [Way::Fetch, Way::Push] {
        let clean = origin.clean(&repo, way).unwrap();
        assert!(!clean.ask(&["cat-file", "-e", head], None).unwrap().status.success());
        assert!(!clean.git_dir().join("objects/info").exists());
    }
}

#[test]
fn a_remote_that_refuses_is_told_apart_from_one_that_changed() {
    let world = with_origin();
    let repo = world.open();
    world.git_in(&world.at("origin"), &["config", "receive.hideRefs", "refs/notes"]);
    let refused = push(&repo, KEY, "two");
    assert!(matches!(&refused, Ok(Pushed::Rejected(why)) if why.contains("hidden") && why.lines().all(|l| l.starts_with("remote said: "))), "{refused:?}");
}

/// A path as git reads it in its settings, where a backslash of Windows has another meaning.
fn for_git(path: &Path) -> String {
    path.display().to_string().replace('\\', "/")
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
    let user = format!("[core]\n\thooksPath = {0}\n[hook \"mine\"]\n\tevent = pre-push\n\tcommand = \"{line}\"\n", for_git(&hooks));
    let file = world.at("home/user.config");
    std::fs::write(&file, std::fs::read_to_string(&file).unwrap() + &user).unwrap();
    std::fs::remove_file(&ran).ok();
    let repo = world.open();
    assert_eq!(push(&repo, KEY, "x"), Ok(Pushed::Sent));
    assert_eq!(fetch(&repo, KEY), Ok(note(&repo, "x")));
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
        let text = format!("{:?}", std::time::SystemTime::now());
        let there = origin.look(&repo, KEY)?;
        assert_eq!(origin.push(&repo, KEY, &note(&repo, &text), there.tip.as_ref())?, Pushed::Sent);
        assert_eq!(origin.fetch(&repo, &[KEY]).remove(0)?.notes, note(&repo, &text));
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
    let condition = format!("includeIf.gitdir:{}.path", for_git(&world.project.join(".git")));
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
        "https://github.com?@evil.example/x", "https://github.com#@evil.example/x", "ssh://github.com?@evil.example/x",
        "ssh://github.com#@evil.example/x", "github.com?@evil.example:x", "github.com#@evil.example:x", "https://github.com\\@evil.example/x",
        "ssh://github.com%2f@evil.example/x", "https://github.com@a@evil.example/x", "ssh://github.com:x/y", "[github.com:evil]:x",
        "https://example.org/a?t=x", "ssh://-oProxyCommand=x@example.org/y",
        inside.to_str().unwrap(), "file://relative",
    ] {
        let opened = open(url, true);
        assert!(matches!(opened, Err(Refusal::Address { .. })), "{url}: {opened:?}");
    }
    let folder = world.at("origin");
    assert!(matches!(open(folder.to_str().unwrap(), false), Err(Refusal::Address { .. })));
    for (url, shown) in [
        ("https://user:geheim@example.org:8443/a/b.git", "https://example.org:8443/a/b.git"),
        ("https://user%40work:x@example.org/a%20b", "https://example.org/a%20b"),
        ("ssh://git@[::1]:22/a", "ssh://[::1]:22/a"),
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

/// Git starts the hooks of a remote that is a folder, so no part of the project can be one.
#[test]
fn a_remote_inside_of_the_project_is_refused_however_it_is_named() {
    let world = with_origin();
    let linked = world.at("linked");
    world.git(&["worktree", "add", "-q", "-b", "other", linked.to_str().unwrap()]);
    let sub = world.project.join("sub");
    std::fs::create_dir(&sub).unwrap();
    world.init(&world.project.join("hidden.git"), &["--bare"]);
    world.init(&linked.join("evil.git"), &["--bare"]);
    let inside = world.project.join("hidden.git").display().to_string();
    let refused = |folder: &Path, url: &str| {
        world.git(&["config", "remote.origin.url", url]);
        let opened = Remote::open(&world.open_at(folder).unwrap(), "origin", true);
        assert!(matches!(opened, Err(Refusal::Address { .. })), "{url} from {}: {opened:?}", folder.display());
    };
    let own = world.project.join(".git");
    for folder in [&world.project, &sub, &linked] {
        refused(folder, &inside);
        refused(folder, &format!("file://{inside}"));
        refused(folder, &format!("file://{}", inside.replace("hidden", "%68idden")));
        refused(folder, inside.strip_suffix(".git").unwrap());
        refused(folder, linked.join("evil.git").to_str().unwrap());
        refused(folder, own.to_str().unwrap());
        refused(folder, &format!("{}/../project/hidden.git", world.at("origin").display()));
    }
    world.git(&["config", "remote.origin.url", world.at("origin").to_str().unwrap()]);
    assert!(Remote::open(&world.open_at(&sub).unwrap(), "origin", true).is_ok());
}

/// The project around a submodule has written the settings of it, and can hold the remote.
#[test]
fn a_remote_inside_of_a_project_around_a_submodule_is_refused() {
    let world = with_origin();
    world.git(&["push", "-q", "origin", "main"]);
    let origin = world.at("origin");
    let add = ["-c", "protocol.file.allow=always", "submodule", "add", "-q", origin.to_str().unwrap(), "libs/part"];
    world.git(&add);
    let part = world.project.join("libs/part");
    world.init(&world.project.join("libs/evil.git"), &["--bare"]);
    for (url, good) in [("libs/evil.git", false), (".git", false), ("../origin", true)] {
        world.git_in(&part, &["config", "remote.origin.url", world.project.join(url).to_str().unwrap()]);
        let opened = Remote::open(&world.open_at(&part).unwrap(), "origin", true);
        assert_eq!(opened.is_ok(), good, "{url}: {opened:?}");
        assert!(good || matches!(opened, Err(Refusal::Address { .. })));
    }
}

#[test]
fn settings_that_send_private_facts_are_found_in_every_form() {
    let world = with_origin();
    let repo = world.open();
    let exact = format!("refs/notes/chennai/private/{KEY}:refs/heads/x");
    let short = format!("+notes/chennai/private/{KEY}");
    for (spec, named) in [
        (exact.as_str(), true), (&short, true), ("*:*", true), ("+refs/*:refs/*", true), ("refs/notes/*:refs/notes/*", true),
        ("notes/*:notes/*", true), ("refs/notes/chennai/private/*:refs/x/*", true), ("refs/n*:refs/n*", true),
        ("refs/Notes/Chennai/private/*:refs/x/*", true), ("REFS/notes/*:refs/x/*", true), ("Notes/chennai/Private/x", true),
        ("refs/heads/*:refs/heads/*", false), ("main", false), (":", false), ("refs/notes/chennai/shared/*:refs/x/*", false),
    ] {
        world.git(&["config", "remote.origin.push", spec]);
        assert_eq!(exposing(&repo).unwrap() == ["remote.origin.push"], named, "{spec}");
    }
    world.git(&["config", "--unset", "remote.origin.push"]);
    let git = world.project.join(".git");
    std::fs::create_dir_all(git.join("remotes/team")).unwrap();
    std::fs::create_dir_all(git.join("branches")).unwrap();
    std::fs::write(git.join("remotes/team/old"), b"URL: /x\xff\nPush: refs/*:refs/*\n").unwrap();
    std::fs::write(git.join("remotes/fine"), "URL: /x\nPush: refs/heads/main\n").unwrap();
    std::fs::write(git.join("branches/odd"), format!("/x#{exact}\n")).unwrap();
    let mut found = exposing(&repo).unwrap();
    found.sort();
    assert_eq!(found, [".git/branches/odd", ".git/remotes/team/old"]);

    // A branch that stands for the private facts goes out with the branches.
    std::fs::remove_dir_all(git.join("remotes")).unwrap();
    std::fs::remove_dir_all(git.join("branches")).unwrap();
    assert_eq!(exposing(&repo).unwrap(), Vec::<String>::new());
    set(&repo, &private(), &repo.empty_tree(), "secret");
    world.git(&["symbolic-ref", "refs/heads/more", &private().to_string()]);
    world.git(&["symbolic-ref", "refs/heads/evenmore", "refs/heads/more"]);
    world.git(&["symbolic-ref", "refs/heads/fine", "refs/heads/main"]);
    assert_eq!(exposing(&repo).unwrap(), ["refs/heads/evenmore", "refs/heads/more"]);
    assert_eq!(Remote::open(&repo, "origin", true).unwrap().exposing(), ["refs/heads/evenmore", "refs/heads/more"]);
}

#[test]
fn an_address_for_sending_alone_is_shown_and_used() {
    let world = with_origin();
    world.init(&world.at("second"), &["--bare"]);
    world.git(&["config", "remote.origin.pushurl", world.at("second").to_str().unwrap()]);
    let repo = world.open();
    let origin = remote(&repo);
    assert!(origin.destination().ends_with("origin") && origin.push_destination().ends_with("second"));
    assert_eq!(push(&repo, KEY, "x"), Ok(Pushed::Sent));
    assert_eq!(push(&repo, KEY, "x"), Ok(Pushed::UpToDate));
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
    assert_eq!(push(&repo, KEY, "x"), Ok(Pushed::Sent));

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
        let said = clean.ask(&["config", "--get-all", key], None).unwrap();
        assert!(!origin.said(&format!("sent {header}")).contains("Z2Vo"));
        String::from_utf8(said.stdout).unwrap()
    };
    assert_eq!(headers().trim(), header);
    world.git(&["config", "--unset", key]);
    let included = world.at("credentials.config");
    world.git(&["config", "--file", included.to_str().unwrap(), key, header]);
    let condition = format!("includeIf.gitdir:{}.path", for_git(&world.project.join(".git")));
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
        let output = clean.ask(args, None).unwrap();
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
    assert!(ran.exists() && failed.contains("remote said: no: https://b/c") && !failed.contains("geheim"), "{failed}");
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
    let head = world.open().checked_out().clone();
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
    assert_eq!(push(&theirs, OTHER, "good"), Ok(Pushed::Sent));
    // A file instead of a commit, and a commit that git finds malformed.
    let object = |kind: &str, text: &str| {
        std::fs::write(world.at("text"), text).unwrap();
        world.git_in(&origin, &["hash-object", "-w", "--literally", "-t", kind, world.at("text").to_str().unwrap()])
    };
    let (file, broken) = (format!("{:064x}", 1), format!("{:064x}", 2));
    world.git_in(&origin, &["update-ref", &format!("{SHARED}{file}"), &object("blob", "x")]);
    let tree = world.git_in(&origin, &["rev-parse", &format!("{SHARED}{OTHER}^{{tree}}")]);
    let commit = object("commit", &format!("tree {tree}\nauthor <x 1 +0000\ncommitter c <c> 1 +0000\n\nx\n"));
    std::fs::write(origin.join("refs/notes/chennai/shared").join(&broken), format!("{commit}\n")).unwrap();
    let from = remote(&repo);
    let got = from.fetch(&repo, &[&file, &broken, OTHER]);
    assert!(got[0].is_err() && matches!(&got[1], Err(Error::Remote(_))), "{got:?}");
    assert_eq!(got[2].as_ref().unwrap().notes, note(&repo, "good"));
    // The same for the own ones, which can still be replaced.
    world.git_in(&origin, &["update-ref", &format!("{SHARED}{KEY}"), &format!("{SHARED}{file}")]);
    let there = from.look(&repo, KEY).unwrap();
    assert!(there.tip.is_some() && there.notes.is_err());
    assert_eq!(push(&repo, KEY, "x"), Ok(Pushed::Sent));
    assert_eq!(fetch(&repo, KEY), Ok(note(&repo, "x")));
}

#[test]
fn facts_of_a_repository_with_sha256_are_sent_and_fetched() {
    let world = World::with(&["--object-format=sha256"]);
    world.init(&world.at("origin"), &["--bare", "--object-format=sha256"]);
    add_origin(&world, &world.project);
    let repo = world.open();
    assert_eq!(push(&repo, KEY, "x"), Ok(Pushed::Sent));
    assert_eq!(fetch(&repo, KEY), Ok(note(&repo, "x")));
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
