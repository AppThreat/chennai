//! The real paths of a profile: where programs are installed, and what their toolchains read.

use super::profiles::{Home, Needs, Profile, Starts};
use crate::shared::programs::{self, RealPath};
use crate::shared::run::Tool;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

/// The machine that a profile is made for.
pub struct Host {
    pub home: Option<PathBuf>,
    /// The folders of `PATH` that are absolute and outside of the project.
    pub path: Vec<PathBuf>,
    pub vars: BTreeMap<String, String>,
    pub project: Option<PathBuf>,
    pub temp: PathBuf,
    /// Where chennai keeps what it can make again.
    pub cache: Option<PathBuf>,
    /// GOROOT, GOPATH, GOMODCACHE and GOFLAGS, as `go env` says them.
    pub go: fn(&Path) -> BTreeMap<&'static str, String>,
}

/// What one run of a program may do.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Grants {
    pub reads: BTreeSet<PathBuf>,
    pub writes: BTreeSet<PathBuf>,
    /// The programs it may start, when that is limited.
    pub starts: Option<BTreeSet<PathBuf>>,
    pub block_fork: bool,
    pub hidden: bool,
    /// Variables of chennai's environment that pass.
    pub pass: BTreeSet<String>,
    /// Variables that are set for this run.
    pub set: BTreeMap<String, OsString>,
}

/// What a caller says about one run.
pub struct Request<'a> {
    pub profile: &'a Profile,
    pub program: &'a Path,
    pub reads: &'a [PathBuf],
    pub writes: &'a [PathBuf],
    /// The variables that the caller set.
    pub env: &'a [String],
    /// The temp folder of this run of the program.
    pub work: &'a Path,
}

/// Whether a variable of this name holds a key or a password, which no program gets.
pub fn is_credential(name: &str) -> bool {
    let name = name.to_ascii_uppercase();
    let parts = ["TOKEN", "SECRET", "PASSWORD", "PASSWD", "API_KEY", "APIKEY", "CREDENTIAL", "PRIVATE_KEY", "COOKIE"];
    let starts = ["AWS_", "AZURE_", "ANTHROPIC_", "OPENAI_", "SSH_"];
    parts.iter().any(|part| name.contains(part))
        || starts.iter().any(|start| name.starts_with(start))
        || name.ends_with("_KEY")
        || name.ends_with("_AUTH")
}

/// The Python that a virtual environment was made from, for a program in the `Scripts` of one. On
/// Windows the environment has no link to it, only a small program that starts it.
fn base_python(program: &Path) -> Option<PathBuf> {
    let settings = resolved(program).parent()?.parent()?.join("pyvenv.cfg");
    let text = std::fs::read_to_string(settings).ok()?;
    let home = text.lines().filter_map(|l| l.split_once('=')).find(|(key, _)| key.trim() == "home")?.1.trim();
    Some(PathBuf::from(home).join("python.exe")).filter(|p| p.is_absolute())
}

impl Host {
    pub fn here(project: Option<PathBuf>) -> Host {
        let vars: BTreeMap<String, String> = crate::shared::environment::vars_os()
            .into_iter()
            .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
            .collect();
        let path = crate::shared::environment::var_os("PATH").unwrap_or_default();
        Host {
            home: std::env::home_dir().map(|h| resolved(&h)),
            path: programs::outside(std::env::split_paths(&path), project.as_deref()),
            vars,
            project: project.map(|p| resolved(&p)),
            temp: resolved(&std::env::temp_dir()),
            cache: crate::session::plan::cache_root(),
            go: go_env,
        }
    }

    fn var_path(&self, name: &str) -> Option<PathBuf> {
        self.vars.get(name).map(PathBuf::from).filter(|p| p.is_absolute())
    }

    fn find(&self, name: &str) -> Option<PathBuf> {
        self.path.iter().find_map(|dir| programs::startable(&dir.join(name)))
    }

    /// Whether to read all of a folder would give away far more than an installation.
    pub fn is_broad(&self, folder: &Path) -> bool {
        let system = ["/", "/usr", "/usr/local", "/opt", "/opt/homebrew", "/home", "/Users", "/var", "/etc", "/private", "/private/var"];
        if folder.parent().is_none() || system.iter().any(|s| folder == Path::new(s)) {
            return true;
        }
        if cfg!(windows) && self.windows_folders().iter().any(|p| p.starts_with(folder)) {
            return true;
        }
        let own = [&self.temp].into_iter().chain(&self.home);
        if own.into_iter().any(|p| p.starts_with(folder)) {
            return true;
        }
        // The project itself can be read, but not for the sake of a program that lies beside it.
        if self.project.as_ref().is_some_and(|p| p != folder && p.starts_with(folder)) {
            return true;
        }
        let inside = [".cargo", ".config", ".local", ".local/share", ".cache", "go", "Library", ".docker", ".m2", ".gradle"];
        self.home.as_ref().is_some_and(|home| inside.iter().any(|i| folder == home.join(i)))
    }

    /// The folders of Windows that hold many programs or the settings of all of them.
    fn windows_folders(&self) -> Vec<PathBuf> {
        let names = ["SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramData", "APPDATA", "LOCALAPPDATA"];
        let var = |name: &str| self.vars.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v);
        let mut found: Vec<PathBuf> = names.iter().filter_map(|n| var(n)).map(|v| resolved(Path::new(v))).collect();
        if let Some(local) = var("LOCALAPPDATA") {
            found.push(resolved(&Path::new(local).join("Programs")));
        }
        found
    }

    /// What has to be read so that the program at `path` can run: its file, and the folder of its
    /// installation where that is not a folder with much else in it.
    pub fn installation(&self, path: &Path) -> Vec<PathBuf> {
        let real = resolved(path);
        let mut found = vec![path.to_path_buf(), real.clone()];
        let mut folder = PathBuf::new();
        for part in real.components() {
            folder.push(part);
            if part == Component::Normal("node_modules".as_ref()) {
                found.push(folder);
                return found;
            }
        }
        let Some(parent) = real.parent() else { return found };
        // Git for Windows starts from `cmd`, and the programs of Python's packages from `Scripts`.
        let below = |name: &OsStr| name == "bin" || cfg!(windows) && (name == "cmd" || name == "Scripts");
        let folder = match parent.file_name() {
            Some(name) if below(name) => parent.parent(),
            _ => Some(parent),
        };
        found.extend(folder.filter(|f| !self.is_broad(f)).map(Path::to_path_buf));
        found
    }

    /// The installations of the program and of the interpreters that its first line names.
    fn program(&self, path: &Path) -> Vec<PathBuf> {
        let mut found = self.installation(path);
        let mut script = path.to_path_buf();
        for _ in 0..3 {
            let Some(interpreter) = self.interpreter(&script) else { break };
            found.extend(self.installation(&interpreter));
            script = interpreter;
        }
        if cfg!(windows)
            && let Some(python) = base_python(path)
        {
            found.extend(self.installation(&python));
        }
        found
    }

    fn interpreter(&self, script: &Path) -> Option<PathBuf> {
        let mut head = [0; 256];
        let n = std::fs::File::open(script).ok()?.read(&mut head).ok()?;
        let line = head[..n].strip_prefix(b"#!")?.split(|b| *b == b'\n').next()?;
        let mut words = std::str::from_utf8(line).ok()?.split_whitespace();
        let first = Path::new(words.next()?);
        if first.file_name()? != "env" {
            return Some(first.to_path_buf());
        }
        self.find(words.find(|w| !w.starts_with('-') && !w.contains('='))?)
    }
}

/// Whether a path below the project goes through a link of the project to a place outside of it,
/// which the project could use to be granted that place.
fn leads_out(host: &Host, path: &Path) -> bool {
    let Some(project) = &host.project else { return false };
    let Ok(path) = std::path::absolute(path) else { return true };
    path.ancestors().filter(|a| a.is_symlink()).any(|link| {
        let inside = link.parent().is_some_and(|folder| resolved(folder).starts_with(project));
        inside && !link.real_path().is_ok_and(|to| to.starts_with(project))
    })
}

/// The path without links, as far as it exists.
pub fn resolved(path: &Path) -> PathBuf {
    let path = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    if let Ok(real) = path.real_path() {
        return real;
    }
    match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) => resolved(parent).join(name),
        _ => path,
    }
}

fn is_hidden(path: &Path) -> bool {
    path.components().any(|c| matches!(c, Component::Normal(n) if n.as_encoded_bytes().starts_with(b".")))
}

/// What the toolchain of Go uses, which its own settings can move.
fn go_env(go: &Path) -> BTreeMap<&'static str, String> {
    const NAMES: [&str; 4] = ["GOROOT", "GOPATH", "GOMODCACHE", "GOFLAGS"];
    let mut command = std::process::Command::new(go);
    crate::shared::console::without_window(&mut command);
    let output = command
        .arg("env")
        .args(NAMES)
        .env("GOTOOLCHAIN", "local")
        .current_dir(std::env::temp_dir())
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output();
    let said = output.map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default();
    NAMES.into_iter().zip(said.lines().map(|l| l.trim().to_string())).collect()
}

/// What git reads of the repository that holds `folder`: its top folder, and where the `.git` of a
/// worktree or submodule points.
fn repository(host: &Host, folder: &Path) -> Vec<PathBuf> {
    let folder = resolved(folder);
    let Some(top) = folder.ancestors().find(|a| a.join(".git").exists()) else { return Vec::new() };
    let dot = top.join(".git");
    let mut found = Vec::new();
    if !host.is_broad(top) {
        found.push(top.to_path_buf());
    } else {
        found.push(dot.clone());
    }
    let named = |file: &Path, prefix: &str, base: &Path| {
        let text = std::fs::read_to_string(file).ok()?;
        let dir = resolved(&base.join(text.trim().strip_prefix(prefix)?.trim()));
        (dir.join("HEAD").is_file() && !host.is_broad(&dir)).then_some(dir)
    };
    if let Some(dir) = named(&dot, "gitdir:", top) {
        // What lies in the project was written by the project, and has no say about other folders.
        let common = named(&dir.join("commondir"), "", &dir);
        if dir.starts_with(top) {
            found.extend(common.filter(|c| c.starts_with(top)));
        } else if belongs_to(&dir, top) {
            found.extend(common.filter(|c| is_worktree_of(&dir, c)));
            found.push(dir);
        }
    }
    found
}

/// Whether `dir` lies where git puts the folder of a linked worktree of the repository at `common`.
fn is_worktree_of(dir: &Path, common: &Path) -> bool {
    dir.parent() == Some(&common.join("worktrees"))
}

/// A repository whose folder of git may be written for the project in it.
#[derive(Debug, PartialEq, Eq)]
pub struct OwnRepository {
    /// The top folder of the worktree.
    pub top: PathBuf,
    /// The folder of git that all worktrees share.
    pub common: PathBuf,
}

/// The repository that holds `folder`, and `None` where there is none. The error is a `.git` that
/// leads to a folder that does not name this worktree: a project could have any repository of the
/// user written that way.
pub fn own_repository(folder: &Path) -> Result<Option<OwnRepository>, PathBuf> {
    let folder = resolved(folder);
    let Some(top) = folder.ancestors().find(|a| a.join(".git").symlink_metadata().is_ok()) else { return Ok(None) };
    let dot = top.join(".git");
    let own = |common: PathBuf| Ok(Some(OwnRepository { top: top.to_path_buf(), common }));
    let kind = dot.symlink_metadata().map_err(|_| dot.clone())?;
    if kind.is_dir() {
        // Only the folder of a linked worktree has this file.
        return if dot.join("commondir").symlink_metadata().is_ok() { Err(dot) } else { own(dot) };
    }
    if !kind.is_file() {
        return Err(dot);
    }
    let text = crate::agent::seal::read_plain(&dot).map_err(|_| dot.clone())?;
    let dir = text.trim().strip_prefix("gitdir:").map(|to| resolved(&top.join(to.trim()))).ok_or_else(|| dot.clone())?;
    let inside = dir.starts_with(top);
    if !inside && !belongs_to(&dir, top) {
        return Err(dir);
    }
    let named = dir.join("commondir");
    if named.symlink_metadata().is_err() {
        return own(dir);
    }
    let common = crate::agent::seal::read_plain(&named).map_err(|_| named)?;
    let common = resolved(&dir.join(common.trim()));
    match is_worktree_of(&dir, &common) && (!inside || common.starts_with(top)) {
        true => own(common),
        false => Err(common),
    }
}

/// Whether the folder of git at `dir` names `top` as its worktree or submodule. A project could name
/// any repository of the user in its `.git`.
fn belongs_to(dir: &Path, top: &Path) -> bool {
    let worktree = std::fs::read_to_string(dir.join("gitdir")).is_ok_and(|t| resolved(&dir.join(t.trim())) == top.join(".git"));
    worktree || std::fs::read_to_string(dir.join("config")).is_ok_and(|config| {
        config.lines().filter_map(|l| l.trim().strip_prefix("worktree")?.trim_start().strip_prefix('=')).any(|value| {
            resolved(&dir.join(value.trim().trim_matches('"'))) == top
        })
    })
}

/// The settings of PHP below `etc`. Without them PHP on Debian and Fedora loads no extension, and its
/// parser cannot read code. The settings of its web server can hold passwords and are left out.
pub(super) fn php_settings(etc: &Path) -> Vec<PathBuf> {
    let mut found = vec![etc.join("php.ini"), etc.join("php.d")];
    for version in std::fs::read_dir(etc.join("php")).into_iter().flatten().flatten() {
        found.extend(["cli", "mods-available"].map(|part| version.path().join(part)));
    }
    found
}

/// A settings file of Cargo that can be shown to a program: one that names no credential.
fn holds_no_secret(file: &Path) -> bool {
    let secret = |text: &str| {
        let text = text.to_ascii_lowercase();
        ["token", "secret", "password", "credential", "include"].iter().any(|word| text.contains(word))
            || text.lines().any(|l| l.split_once("://").is_some_and(|(_, rest)| rest.split('/').next().is_some_and(|a| a.contains('@'))))
    };
    std::fs::read_to_string(file).is_ok_and(|text| !secret(&text))
}

/// The grants of one run.
pub fn grants(host: &Host, request: &Request) -> Result<Grants, String> {
    let profile = request.profile;
    let mut grants = Grants::default();
    // What a toolchain brings, which may also be started.
    let mut programs: Vec<PathBuf> = host.program(request.program);
    for helper in profile.helpers {
        // Python is installed as `python` on Windows, where `python3` can be a placeholder of the Store.
        let other = (cfg!(windows) && *helper == "python3").then_some("python");
        for path in [Some(*helper), other].into_iter().flatten().filter_map(|name| host.find(name)) {
            programs.extend(host.program(&path));
        }
    }
    let home = |under: &str| host.home.as_ref().map(|h| h.join(under));
    let mut reads: Vec<PathBuf> = Vec::new();
    let tools = host.project.as_deref().map(crate::shared::places::tools).unwrap_or_default();
    for need in profile.needs {
        match need {
            Needs::Toolchain => {
                let rustup = host.var_path("RUSTUP_HOME").or_else(|| home(".rustup"));
                let cargo = host.var_path("CARGO_HOME").or_else(|| home(".cargo"));
                if let (Some(rustup), Some(cargo)) = (rustup, cargo)
                    && request.program.starts_with(cargo.join("bin"))
                {
                    grants.set.insert("RUSTUP_HOME".into(), rustup.clone().into_os_string());
                    grants.set.insert("CARGO_HOME".into(), cargo.clone().into_os_string());
                    programs.extend([rustup, cargo.join("bin")]);
                }
            }
            Needs::Jdk => {
                for name in ["JAVA_HOME", "ATOM_JAVA_HOME"] {
                    programs.extend(host.var_path(name).filter(|p| !host.is_broad(&resolved(p))));
                }
            }
            Needs::JavaPackages => {
                reads.extend([".m2/repository", ".gradle/caches"].iter().filter_map(|d| home(d)));
                reads.extend(home(".m2/settings.xml").filter(|f| holds_no_secret(f)));
                // Maven locks what it reads of its repository.
                if let Some(locks) = home(".m2/repository/.locks").filter(|d| d.is_dir() && !d.is_symlink()) {
                    grants.writes.insert(resolved(&locks));
                }
            }
            Needs::PythonPackages => {
                reads.extend(["Library/Python", ".local/lib"].iter().filter_map(|d| home(d)));
                if cfg!(windows) {
                    reads.extend(home("AppData").map(|d| d.join("Roaming").join("Python")));
                }
            }
            Needs::Go => {
                let Some(go) = host.find("go") else { continue };
                let env = (host.go)(&go);
                let value = |name: &str| env.get(name).cloned().unwrap_or_default();
                programs.extend(Some(PathBuf::from(value("GOROOT"))).filter(|p| p.is_absolute() && !host.is_broad(p)));
                reads.extend(Some(PathBuf::from(value("GOMODCACHE"))).filter(|p| p.is_absolute() && !host.is_broad(p)));
                for name in ["GOPATH", "GOMODCACHE", "GOFLAGS"] {
                    grants.set.insert(name.into(), value(name).into());
                }
                // Its own build cache: a program in the sandbox must not fill the one that builds
                // of the user read. The tests are code of the project, so what they write there must
                // not reach the analysis of another one.
                let shared = host.cache.as_ref().filter(|_| profile.tool != Some(Tool::Tests));
                let cache = shared.map_or_else(|| request.work.to_path_buf(), |c| c.join("sandbox"));
                // Where the project has a state root of its own for that, it is used.
                let own = shared.and(tools.go_cache.clone());
                let cache = own.unwrap_or_else(|| cache.join("go-build"));
                grants.set.insert("GOCACHE".into(), cache.clone().into_os_string());
                grants.writes.insert(cache);
                for (name, value) in [("GOENV", "off"), ("GOPROXY", "off"), ("GOTOOLCHAIN", "local")] {
                    grants.set.insert(name.into(), value.into());
                }
            }
            Needs::Rust => {
                let rustup = host.var_path("RUSTUP_HOME").or_else(|| home(".rustup"));
                let cargo = host.var_path("CARGO_HOME").or_else(|| home(".cargo"));
                if let Some(rustup) = rustup {
                    grants.set.insert("RUSTUP_HOME".into(), rustup.clone().into_os_string());
                    programs.push(rustup);
                }
                if let Some(cargo) = cargo {
                    programs.push(cargo.join("bin"));
                    reads.extend(["registry", "git"].map(|d| cargo.join(d)));
                    // Cargo locks its caches with these, and stops when it cannot. They hold no code.
                    for lock in [".package-cache", ".package-cache-mutate", ".global-cache"] {
                        let file = cargo.join(lock);
                        if file.is_file() && !file.is_symlink() {
                            grants.writes.insert(resolved(&file));
                        }
                    }
                    reads.extend(["config.toml", "config"].map(|f| cargo.join(f)).into_iter().filter(|f| holds_no_secret(f)));
                    grants.set.insert("CARGO_HOME".into(), cargo.into_os_string());
                }
                grants.set.insert("CARGO_NET_OFFLINE".into(), "true".into());
            }
            Needs::Dotnet => {
                programs.extend(host.var_path("DOTNET_ROOT").filter(|p| !host.is_broad(&resolved(p))));
                // Where its installers put it, which programs look into whatever `PATH` says.
                programs.extend(["/usr/local/share/dotnet", "/usr/share/dotnet", "/usr/lib/dotnet"].map(PathBuf::from));
                // Names the folder of the installation where it is another one, as on Fedora and RHEL.
                reads.push("/etc/dotnet".into());
                // Without the second one a .NET program ends at once on a system that has no ICU.
                for name in ["DOTNET_ROOT", "DOTNET_SYSTEM_GLOBALIZATION_INVARIANT"] {
                    if host.vars.contains_key(name) {
                        grants.pass.insert(name.into());
                    }
                }
                reads.extend(host.var_path("NUGET_PACKAGES").or_else(|| home(".nuget/packages")));
                for (name, under) in [("DOTNET_BUNDLE_EXTRACT_BASE_DIR", "bundle"), ("DOTNET_CLI_HOME", "dotnet")] {
                    grants.set.insert(name.into(), request.work.join(under).into_os_string());
                }
                // Without the diagnostics there is no socket to listen on.
                let settings = [("DOTNET_CLI_TELEMETRY_OPTOUT", "1"), ("DOTNET_NOLOGO", "1"), ("DOTNET_EnableDiagnostics", "0")];
                for (name, value) in settings {
                    grants.set.insert(name.into(), value.into());
                }
                if let Some(nuget) = home(".nuget/packages") {
                    grants.set.insert("NUGET_PACKAGES".into(), host.var_path("NUGET_PACKAGES").unwrap_or(nuget).into_os_string());
                }
            }
            Needs::Php => {
                if host.find("php").is_some() {
                    reads.extend(php_settings(Path::new("/etc")));
                    for name in ["PHPRC", "PHP_INI_SCAN_DIR"] {
                        reads.extend(host.var_path(name).filter(|p| !host.is_broad(&resolved(p))));
                        if host.vars.contains_key(name) {
                            grants.pass.insert(name.into());
                        }
                    }
                }
            }
            Needs::GitSettings => {
                reads.extend(request.reads.iter().flat_map(|folder| repository(host, folder)));
                reads.extend(host.var_path("GIT_CONFIG_GLOBAL"));
                reads.extend(home(".gitconfig"));
                let config = host.var_path("XDG_CONFIG_HOME").or_else(|| home(".config"));
                if let Some(git) = config.map(|c| c.join("git")) {
                    reads.extend(["config", "ignore", "attributes"].map(|f| git.join(f)));
                }
            }
        }
    }

    for path in request.writes {
        if leads_out(host, path) {
            return Err(format!("{} is a link out of the project", path.display()));
        }
        let real = resolved(path);
        if real.parent().is_none() || host.home.as_ref().is_some_and(|h| h.starts_with(&real)) {
            return Err(format!("{} is too wide a folder to write to", path.display()));
        }
        grants.writes.insert(real);
    }
    grants.writes.insert(resolved(request.work));
    match profile.starts {
        // Windows has no list of the programs that may start, and the engine refuses a run that asks for
        // one. What is left is what the program can read.
        Starts::Listed if cfg!(windows) => {}
        Starts::Listed => {
            grants.starts = Some(programs.iter().filter(|p| p.exists()).map(|p| resolved(p)).collect());
        }
        Starts::Nothing => grants.block_fork = true,
        Starts::Readable => {}
    }
    reads.extend(programs);
    reads.extend(request.reads.iter().filter(|p| !leads_out(host, p)).cloned());
    grants.reads = reads.iter().filter(|p| p.exists()).map(|p| resolved(p)).collect();
    // The program is found by its name, which can be a link.
    grants.reads.insert(std::path::absolute(request.program).unwrap_or_else(|_| request.program.to_path_buf()));
    // An analyzer reads the hidden folders of a project as it does outside, and atom writes `.chen`.
    grants.hidden = profile.check || profile.name == "git" || grants.reads.iter().chain(&grants.writes).any(|p| is_hidden(p));

    // Python would leave the code it compiled beside what is installed.
    grants.set.insert("PYTHONDONTWRITEBYTECODE".into(), "1".into());
    grants.set.insert("TMPDIR".into(), request.work.as_os_str().to_owned());
    grants.set.insert("TMP".into(), request.work.as_os_str().to_owned());
    grants.set.insert("TEMP".into(), request.work.as_os_str().to_owned());
    if profile.home == Home::Empty {
        let empty = request.work.join("home");
        // Programs of Windows look for the home folder under these names.
        if cfg!(windows) {
            grants.set.insert("USERPROFILE".into(), empty.clone().into_os_string());
            grants.set.insert("APPDATA".into(), empty.join("AppData").join("Roaming").into_os_string());
        }
        grants.set.insert("HOME".into(), empty.into_os_string());
    }
    // chennai names these for the program, which would else write below the project.
    if let Some(target) = &tools.cargo_target
        && profile.needs.iter().any(|n| matches!(n, Needs::Rust))
    {
        grants.set.insert("CARGO_TARGET_DIR".into(), target.clone().into_os_string());
        grants.writes.insert(resolved(target));
    }
    if tools.fresh_astgen && matches!(profile.tool, Some(Tool::Atom | Tool::Cdxgen | Tool::Depscan)) {
        grants.pass.extend(["CHEN_ASTGEN_OUT", "JAVA_TOOL_OPTIONS"].map(String::from));
    }
    let asked = profile.env.iter().map(|name| name.to_string()).filter(|name| host.vars.contains_key(name));
    grants.pass.extend(asked.chain(request.env.iter().cloned()).filter(|name| !is_credential(name)));
    // What is set for this run is not taken from the environment.
    grants.pass.retain(|name| !grants.set.contains_key(name) || request.env.contains(name));
    grants.set.retain(|name, _| !request.env.contains(name));
    Ok(grants)
}
