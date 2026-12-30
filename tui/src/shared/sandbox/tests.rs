use super::grants::{self, Grants, Host, Request};
use super::profiles::{ALL, Starts};
use super::wrap::{Run, configuration};
use super::*;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::process::Command;

#[test]
fn every_tool_has_one_profile() {
    use Tool::*;
    let tools = [Engine, Atom, Cdxgen, CdxAudit, Depscan, DepscanDatabase, Golem, Rusi, RusiBuild, Kosi, Dosai, Blint, Git, Ripgrep, Cargo, Rustup, Npm, Container, GitHub, Parser, Tests];
    for tool in tools {
        assert_eq!(ALL.iter().filter(|p| p.tool == Some(tool)).count(), 1, "{tool:?}");
    }
    assert_eq!(ALL.len(), tools.len());
}

#[test]
fn only_containers_downloads_and_github_are_never_wrapped() {
    let never: Vec<_> = ALL.iter().filter(|p| p.never.is_some()).map(|p| p.name).collect();
    assert_eq!(never, ["dep-scan database", "npm", "docker or podman", "gh"]);
}

#[test]
fn the_search_tool_may_start_nothing_and_a_parser_only_itself() {
    assert_eq!(profile(Tool::Ripgrep).starts, Starts::Nothing);
    let parser = profile(Tool::Parser);
    assert_eq!(parser.starts, Starts::Listed);
    assert!(parser.input && parser.helpers.is_empty() && parser.env.is_empty());
    assert_eq!(parser.needs, [super::profiles::Needs::Toolchain]);
}

#[test]
fn the_command_line_comes_before_the_environment_and_that_before_the_file() {
    assert_eq!(user_mode(None, None, None), Ok(Mode::Off));
    assert_eq!(user_mode(None, None, Some("auto")), Ok(Mode::Auto));
    assert_eq!(user_mode(None, Some("require"), Some("auto")), Ok(Mode::Require));
    assert_eq!(user_mode(None, Some(""), Some("auto")), Ok(Mode::Auto));
    assert_eq!(user_mode(Some(Mode::Off), Some("require"), Some("auto")), Ok(Mode::Off));
    assert!(user_mode(None, Some("on"), None).unwrap_err().contains("CHENNAI_SANDBOX"));
    assert!(user_mode(None, None, Some("yes")).unwrap_err().contains("settings file"));
}

#[test]
fn a_project_can_make_the_mode_stricter_and_never_looser() {
    assert_eq!(with_project(Mode::Off, Some("require")), Mode::Require);
    assert_eq!(with_project(Mode::Require, Some("off")), Mode::Require);
    assert_eq!(with_project(Mode::Auto, Some("off")), Mode::Auto);
    assert_eq!(with_project(Mode::Auto, Some("nonsense")), Mode::Auto);
    assert_eq!(with_project(Mode::Auto, None), Mode::Auto);
}

#[test]
fn a_settings_file_that_cannot_be_read_as_one_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("config.toml");
    assert_eq!(setting(&file), Ok(None));
    std::fs::write(&file, "provider = \"x\"\nsandbox = \"require\"\n").unwrap();
    assert_eq!(setting(&file), Ok(Some("require".into())));
    std::fs::write(&file, "sandbox = true\n").unwrap();
    assert!(setting(&file).is_err());
    std::fs::write(&file, "sandbox = \n").unwrap();
    assert!(setting(&file).is_err());
}

#[test]
fn refusals_are_named_with_their_tool() {
    let refusals: Vec<Refusal> =
        (0..7).map(|n| Refusal { tool: "atom", what: format!("reading /f{n}") }).collect();
    let said = sentences(&refusals);
    assert_eq!(said.len(), 1);
    assert!(said[0].starts_with("The sandbox refused atom something"), "{said:?}");
    assert!(said[0].contains("reading /f0") && said[0].contains("and 2 more") && said[0].contains("incomplete"));
    assert!(sentences(&[]).is_empty());
}

/// The path of a program that is looked for on `PATH`, which Windows finds by its ending.
fn named(path: &str) -> String {
    format!("{path}{}", std::env::consts::EXE_SUFFIX)
}

/// A machine with a home, a project and programs in a folder of its own.
struct Machine {
    root: tempfile::TempDir,
    host: Host,
}

impl Machine {
    fn new() -> Machine {
        let root = tempfile::tempdir().unwrap();
        let real = grants::resolved(root.path());
        for dir in ["home", "tmp", "cache", "work/home", "project", "tools/bin", "jdk/bin"] {
            std::fs::create_dir_all(real.join(dir)).unwrap();
        }
        let host = Host {
            home: Some(real.join("home")),
            path: vec![real.join("tools/bin")],
            vars: BTreeMap::from([
                ("JAVA_HOME".to_string(), real.join("jdk").display().to_string()),
                ("GITHUB_TOKEN".to_string(), "secret".to_string()),
            ]),
            project: Some(real.join("project")),
            temp: real.join("tmp"),
            cache: Some(real.join("cache")),
            go: |_| BTreeMap::new(),
        };
        Machine { root, host }
    }

    fn at(&self, path: &str) -> PathBuf {
        path.split('/').filter(|p| !p.is_empty()).fold(grants::resolved(self.root.path()), |all, part| all.join(part))
    }

    fn program(&self, path: &str, text: &str) -> PathBuf {
        let path = self.at(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        #[cfg(unix)]
        crate::test_program::write(&path, text);
        #[cfg(not(unix))]
        std::fs::write(&path, text).unwrap();
        path
    }

    fn grants(&self, tool: Tool, program: &Path, writes: &[PathBuf]) -> Result<Grants, String> {
        let reads = [self.at("project")];
        let env = ["RUSTC".to_string(), "ANTHROPIC_API_KEY".to_string()];
        let work = self.at("work");
        let request = Request { profile: profile(tool), program, reads: &reads, writes, env: &env, work: &work };
        grants::grants(&self.host, &request)
    }
}

#[test]
fn a_tool_reads_its_installation_and_the_project_and_writes_its_temp_folder() {
    let machine = Machine::new();
    let program = machine.program("kosi-1/bin/kosi", "x");
    let grants = machine.grants(Tool::Kosi, &program, &[]).unwrap();
    for read in ["kosi-1", "jdk", "project"] {
        assert!(grants.reads.contains(&machine.at(read)), "{read} {grants:?}");
    }
    assert_eq!(grants.writes, [machine.at("work")].into());
    assert!(!grants.reads.contains(&machine.at("home")));
    #[cfg(unix)]
    {
        let starts = grants.starts.unwrap();
        assert!(starts.contains(&program) && !starts.contains(&machine.at("project")));
    }
}

#[test]
fn no_credential_passes_into_the_sandbox_and_the_home_is_empty() {
    let machine = Machine::new();
    let program = machine.program("tools/bin/atom", "x");
    let grants = machine.grants(Tool::Atom, &program, &[]).unwrap();
    assert!(grants.pass.contains("JAVA_HOME"));
    assert!(!grants.pass.iter().chain(grants.set.keys()).any(|name| grants::is_credential(name)), "{grants:?}");
    assert_eq!(grants.set["HOME"], machine.at("work/home").into_os_string());
    assert_eq!(grants.set["TMPDIR"], machine.at("work").into_os_string());
    for name in ["ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GITHUB_TOKEN", "AWS_PROFILE", "NPM_TOKEN", "SSH_AUTH_SOCK"] {
        assert!(grants::is_credential(name), "{name}");
    }
    for name in ["JAVA_HOME", "GOFLAGS", "GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0x", "CARGO_HOME"] {
        assert!(!grants::is_credential(name), "{name}");
    }
}

#[test]
fn a_script_is_granted_its_interpreter_and_a_package_its_node_modules() {
    let machine = Machine::new();
    let node = machine.program(&named("tools/bin/node"), "x");
    let program = machine.program("lib/node_modules/@a/b/index.js", "#!/usr/bin/env node\n");
    let grants = machine.grants(Tool::CdxAudit, &program, &[]).unwrap();
    assert!(grants.reads.contains(&machine.at("lib/node_modules")), "{grants:?}");
    assert!(grants.reads.contains(&node) && grants.reads.contains(&machine.at("tools")), "{grants:?}");
}

#[test]
fn broad_folders_are_not_granted_for_a_program_in_them() {
    let machine = Machine::new();
    for broad in ["/", "/usr", "/usr/local", "/opt/homebrew"] {
        assert!(machine.host.is_broad(Path::new(broad)), "{broad}");
    }
    for broad in ["home", "home/.cargo", "home/.local", "tmp"] {
        assert!(machine.host.is_broad(&machine.at(broad)), "{broad}");
    }
    let program = machine.program("home/.cargo/bin/tool", "x");
    assert!(!machine.host.installation(&program).contains(&machine.at("home/.cargo")));
    let grants = machine.grants(Tool::Ripgrep, &program, &[]).unwrap();
    assert!(!grants.reads.contains(&machine.at("home/.cargo")) && grants.block_fork);
}

#[test]
fn no_program_may_write_to_the_home_folder_or_above_it() {
    let machine = Machine::new();
    let program = machine.program("tools/bin/golem", "x");
    for wide in [machine.at("home"), machine.at(""), PathBuf::from("/")] {
        assert!(machine.grants(Tool::Golem, &program, std::slice::from_ref(&wide)).is_err(), "{wide:?}");
    }
    assert!(machine.grants(Tool::Golem, &program, &[machine.at("project/.chen")]).is_ok());
}

#[test]
fn the_tests_of_a_project_cannot_write_the_go_cache_that_projects_share() {
    let machine = Machine::new();
    machine.program(&named("tools/bin/go"), "x");
    let program = machine.program("tools/bin/golem", "x");
    let shared = machine.at("cache/sandbox/go-build");
    assert!(machine.grants(Tool::Golem, &program, &[]).unwrap().writes.contains(&shared));
    let tests = machine.grants(Tool::Tests, &program, &[]).unwrap();
    assert!(!tests.writes.contains(&shared) && !tests.reads.contains(&shared));
    assert_eq!(tests.set["GOCACHE"], machine.at("work/go-build").into_os_string());
}

#[test]
fn php_is_shown_its_settings_and_not_those_of_a_web_server() {
    let dir = tempfile::tempdir().unwrap();
    for part in ["cli", "mods-available", "fpm"] {
        std::fs::create_dir_all(dir.path().join("php/8.2").join(part)).unwrap();
    }
    let found = grants::php_settings(dir.path());
    assert!(found.contains(&dir.path().join("php/8.2/cli")));
    assert!(found.contains(&dir.path().join("php/8.2/mods-available")));
    assert!(!found.iter().any(|p| p.ends_with("fpm") || p.ends_with("php")));
    assert!(profile(Tool::Atom).needs.contains(&super::profiles::Needs::Php));
}

#[test]
fn rust_tools_do_not_see_the_credentials_of_cargo() {
    let machine = Machine::new();
    let program = machine.program("tools/bin/rusi", "x");
    machine.program("home/.cargo/credentials.toml", "token = \"x\"");
    machine.program("home/.cargo/registry/index", "x");
    machine.program("home/.cargo/config.toml", "[registry]\ntoken = \"x\"\n");
    let grants = machine.grants(Tool::Rusi, &program, &[]).unwrap();
    assert!(grants.reads.contains(&machine.at("home/.cargo/registry")));
    for secret in ["home/.cargo", "home/.cargo/credentials.toml", "home/.cargo/config.toml"] {
        assert!(!grants.reads.contains(&machine.at(secret)), "{secret}");
    }
    machine.program("home/.cargo/config.toml", "[build]\njobs = 2\n");
    let grants = machine.grants(Tool::Rusi, &program, &[]).unwrap();
    assert!(grants.reads.contains(&machine.at("home/.cargo/config.toml")));
}

fn configured(grants: &Grants, given: &Command) -> Result<rt::Config, String> {
    let arguments = [OsString::from("a b,$HOME"), OsString::from("é")];
    let run = Run { program: Path::new("/p"), arguments: &arguments, cwd: Path::new("/w"), report: Path::new("/r") };
    configuration(&run, grants, given)
}

#[test]
fn the_configuration_holds_the_grants_and_the_variables_that_pass() {
    let mut grants = Grants { hidden: true, ..Default::default() };
    grants.reads.insert("/a b,$HOME".into());
    grants.writes.insert("/w".into());
    grants.starts = Some(["/p".into()].into());
    grants.pass.extend(["CHN_GIVEN", "CHN_SET", "CHN_REMOVED", "CHN_UNSET"].map(String::from));
    grants.set.insert("CHN_SET".into(), "of the sandbox".into());
    let mut given = Command::new("x");
    given.env("CHN_GIVEN", "a").env("CHN_SET", "of the caller").env("CHN_OTHER", "b").env_remove("CHN_REMOVED");
    let config = configured(&grants, &given).unwrap();
    assert_eq!(config.args, ["a b,$HOME", "é"]);
    assert_eq!((config.cmd.as_str(), config.working_dir.as_str(), config.report_file.as_str()), ("/p", "/w", "/r"));
    assert_eq!((config.read_paths, config.write_paths, config.allow_exec), (vec!["/a b,$HOME".into()], vec!["/w".into()], vec!["/p".into()]));
    assert!(config.allow_hidden && config.disable_network && !config.block_fork);
    let env = [("CHN_GIVEN", "a"), ("CHN_SET", "of the sandbox")];
    assert_eq!(config.env, env.map(|(n, v)| (n.to_string(), v.to_string())).into());
    assert_eq!(config.allow_envs, ["CHN_GIVEN", "CHN_REMOVED", "CHN_SET", "CHN_UNSET"]);
    assert_eq!(config.use_reaper, cfg!(target_os = "linux"));
    grants.block_fork = true;
    assert!(!configured(&grants, &given).unwrap().use_reaper);
}

#[cfg(unix)]
#[test]
fn nothing_is_configured_with_a_name_that_is_not_utf8() {
    use std::os::unix::ffi::OsStringExt;
    let odd = || OsString::from_vec(b"/a/\xff".to_vec());
    let plain = Command::new("x");
    for place in 0..4 {
        let mut grants = Grants::default();
        match place {
            0 => drop(grants.reads.insert(odd().into())),
            1 => drop(grants.writes.insert(odd().into())),
            2 => grants.starts = Some([odd().into()].into()),
            _ => drop(grants.set.insert("CHN_ODD".into(), odd())),
        }
        assert!(configured(&grants, &plain).unwrap_err().contains("not UTF-8"), "{place}");
    }
}

#[cfg(unix)]
#[test]
fn a_link_in_the_project_grants_nothing_outside_of_it() {
    let machine = Machine::new();
    let program = machine.program("tools/bin/atom", "x");
    std::fs::create_dir_all(machine.at("home/.ssh")).unwrap();
    std::os::unix::fs::symlink(machine.at("home/.ssh"), machine.at("project/.chen")).unwrap();
    let why = machine.grants(Tool::Atom, &program, &[machine.at("project/.chen")]).unwrap_err();
    assert!(why.contains("link out of the project"), "{why}");
    let why = machine.grants(Tool::Atom, &program, &[machine.at("project/.chen/chennai-reports")]).unwrap_err();
    assert!(why.contains("link out of the project"), "{why}");
}

#[test]
fn git_reads_the_repository_around_a_folder_and_where_a_worktree_points() {
    let machine = Machine::new();
    let program = machine.program("tools/bin/git", "x");
    machine.program("main/.git/HEAD", "ref: x");
    machine.program("main/.git/worktrees/w/HEAD", "ref: x");
    machine.program("main/.git/worktrees/w/commondir", "../..\n");
    machine.program("main/.git/worktrees/w/gitdir", &format!("{}\n", machine.at("project/.git").display()));
    machine.program("project/.git", &format!("gitdir: {}\n", machine.at("main/.git/worktrees/w").display()));
    std::fs::create_dir_all(machine.at("project/sub")).unwrap();
    let reads = [machine.at("project/sub")];
    let work = machine.at("work");
    let request = Request { profile: profile(Tool::Git), program: &program, reads: &reads, writes: &[], env: &[], work: &work };
    let grants = grants::grants(&machine.host, &request).unwrap();
    for read in ["project", "main/.git", "main/.git/worktrees/w"] {
        assert!(grants.reads.contains(&machine.at(read)), "{read} {grants:?}");
    }
    assert_eq!(grants.writes, [work].into());
}

#[test]
fn git_may_write_the_folder_that_a_worktree_belongs_to_only_when_asked() {
    let machine = Machine::new();
    let program = machine.program("tools/bin/git", "x");
    machine.program("main/.git/HEAD", "ref: x");
    machine.program("main/.git/worktrees/w/HEAD", "ref: x");
    machine.program("main/.git/worktrees/w/commondir", "../..\n");
    machine.program("main/.git/worktrees/w/gitdir", &format!("{}\n", machine.at("project/.git").display()));
    machine.program("project/.git", &format!("gitdir: {}\n", machine.at("main/.git/worktrees/w").display()));
    let found = own_repository(&machine.at("project")).unwrap().unwrap();
    assert_eq!((&found.top, &found.common), (&machine.at("project"), &machine.at("main/.git")));
    let (reads, work) = ([machine.at("project")], machine.at("work"));
    let granted = |writes: &[PathBuf]| {
        let request = Request { profile: profile(Tool::Git), program: &program, reads: &reads, writes, env: &[], work: &work };
        grants::grants(&machine.host, &request).unwrap().writes
    };
    assert_eq!(granted(&[]), BTreeSet::from([work.clone()]));
    assert_eq!(granted(std::slice::from_ref(&found.common)), BTreeSet::from([work.clone(), found.common.clone()]));
    // The folder of the worktree names another repository than the one it lies in.
    machine.program("other/.git/HEAD", "ref: x");
    machine.program("main/.git/worktrees/w/commondir", "../../../../other/.git\n");
    assert_eq!(own_repository(&machine.at("project")), Err(machine.at("other/.git")));
}

#[test]
fn a_project_cannot_make_git_read_another_repository() {
    let machine = Machine::new();
    let program = machine.program("tools/bin/git", "x");
    machine.program("other/.git/HEAD", "ref: x");
    machine.program("project/fake/HEAD", "ref: x");
    machine.program("project/fake/commondir", "../../other/.git\n");
    let reads = [machine.at("project")];
    let work = machine.at("work");
    let granted = |dot: &str| {
        machine.program("project/.git", dot);
        let request = Request { profile: profile(Tool::Git), program: &program, reads: &reads, writes: &[], env: &[], work: &work };
        grants::grants(&machine.host, &request).unwrap().reads.contains(&machine.at("other/.git"))
    };
    assert!(!granted("gitdir: ../other/.git\n"));
    assert!(!granted("gitdir: fake\n"));
    // A submodule is named by the repository that it belongs to.
    machine.program("other/.git/config", "[core]\n\tworktree = ../../project\n");
    assert!(granted("gitdir: ../other/.git\n"));
}

/// The engine can leave what a program started in the background running, with its errors open.
#[cfg(unix)]
#[test]
fn the_errors_of_a_wrapped_program_end_soon_after_it_does() {
    let mut command = std::process::Command::new("/bin/sh");
    command.args(["-c", "sleep 30 & echo said >&2"]).stderr(std::process::Stdio::piped());
    let mut child = command.spawn().unwrap();
    let pipe = child.stderr.take().unwrap();
    let start = std::time::Instant::now();
    let mut said = String::new();
    std::io::Read::read_to_string(&mut crate::shared::run::until_ended(pipe, child.id()), &mut said).unwrap();
    assert_eq!(said, "said\n");
    assert!(start.elapsed() < std::time::Duration::from_secs(10));
    assert!(child.wait().unwrap().success());
}

#[cfg(windows)]
#[test]
fn on_windows_no_list_of_programs_is_asked_for_and_the_home_of_windows_is_empty() {
    let machine = Machine::new();
    let program = machine.program("tools/bin/kosi.exe", "x");
    let grants = machine.grants(Tool::Kosi, &program, &[]).unwrap();
    assert_eq!(grants.starts, None);
    assert!(!grants.block_fork);
    let empty = machine.at("work/home").into_os_string();
    assert_eq!((&grants.set["HOME"], &grants.set["USERPROFILE"]), (&empty, &empty));
}

#[cfg(windows)]
#[test]
fn on_windows_the_programs_that_resolve_paths_in_java_are_not_held() {
    let safer = SaferExec { program: "safer-exec-rt.exe".into(), version: "1".into(), level: Level::Full };
    for tool in [Tool::Atom, Tool::Cdxgen, Tool::Kosi] {
        assert!(safer.cannot_hold(profile(tool)).is_some(), "{tool:?}");
    }
    for tool in [Tool::Engine, Tool::Golem, Tool::Rusi, Tool::Dosai] {
        assert!(safer.cannot_hold(profile(tool)).is_none(), "{tool:?}");
    }
}

#[cfg(windows)]
#[test]
fn the_folders_of_windows_are_too_broad_and_an_installation_in_them_is_not() {
    let mut machine = Machine::new();
    let files = machine.at("Program Files");
    machine.host.vars.insert("ProgramFiles".into(), files.display().to_string());
    let git = machine.program("Program Files/Git/cmd/git.exe", "x");
    assert!(machine.host.is_broad(&files));
    let found = machine.host.installation(&git);
    assert!(found.contains(&machine.at("Program Files/Git")) && !found.contains(&files), "{found:?}");
}

#[cfg(windows)]
#[test]
fn a_program_of_a_virtual_environment_can_read_the_python_it_was_made_from() {
    let machine = Machine::new();
    let blint = machine.program("venv/Scripts/blint.exe", "x");
    machine.program("Python314/python.exe", "x");
    let base = machine.at("Python314");
    machine.program("venv/pyvenv.cfg", &format!("home = {}\r\nversion = 3.14.0\r\n", base.display()));
    let grants = machine.grants(Tool::Blint, &blint, &[]).unwrap();
    assert!(grants.reads.contains(&base) && grants.reads.contains(&machine.at("venv")), "{:?}", grants.reads);
}

#[test]
fn a_dotnet_program_is_told_that_the_system_has_no_icu() {
    const NAME: &str = "DOTNET_SYSTEM_GLOBALIZATION_INVARIANT";
    let mut machine = Machine::new();
    let program = machine.program("tools/bin/dosai", "x");
    assert!(!machine.grants(Tool::Dosai, &program, &[]).unwrap().pass.contains(NAME));
    machine.host.vars.insert(NAME.into(), "1".into());
    assert!(machine.grants(Tool::Dosai, &program, &[]).unwrap().pass.contains(NAME));
}
