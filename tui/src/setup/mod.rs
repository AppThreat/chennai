//! `chennai setup agents`: gives the coding agents of the user the skills of chennai and its MCP server.
//!
//! Claude Code gets the plugin. The other agents read skills from a folder and servers from a settings
//! file, so those two places are written, and nothing else in the file changes. All that is written
//! comes from this program: no network is used, and an agent gets the skills that fit this version.

pub mod jsonc;
pub mod plugin;

use crate::shared::programs::{self, RealPath};
use clap::ValueEnum;
use serde_json::{Value, json};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const NAME: &str = "chennai";
const PLUGIN_ID: &str = "chennai@chennai-plugins";
/// In each skill folder that was written here, with the version. A folder without it is the user's.
const MARKER: &str = ".chennai-version";
const VERSION: &str = env!("CARGO_PKG_VERSION");
/// How long a tool may take, for the agents that stop a scan of a larger project otherwise: ZCode
/// after 30 seconds and Codex after 60. A limit that the user set stays.
const TOOL_SECONDS: i64 = 30 * 60;
const ZCODE_LIMIT: &str = "timeoutMs";
const CODEX_LIMIT: &str = "tool_timeout_sec";

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Agent {
    /// Claude Code
    Claude,
    /// OpenAI Codex
    Codex,
    /// Cursor
    Cursor,
    /// Gemini CLI
    Gemini,
    /// Kiro, the IDE and the command line
    Kiro,
    /// OpenCode
    Opencode,
    /// ZCode
    Zcode,
}

/// Where the MCP servers of an agent are set.
enum Servers {
    /// The plugin brings the server.
    Plugin,
    Json { file: PathBuf, path: &'static [&'static str], value: Value },
    Toml(PathBuf),
}

/// The folders of the user and how the server is started.
pub struct Places {
    home: PathBuf,
    config: PathBuf,
    data: PathBuf,
    codex: PathBuf,
    /// Whether programs are looked for. Tests have only the folders.
    programs: bool,
    server: Vec<String>,
}

impl Places {
    /// `arguments` follow `chennai mcp`.
    pub fn of_user(arguments: &[String]) -> Result<Places, String> {
        let folder = |name: &str| std::env::var_os(name).map(PathBuf::from).filter(|p| p.is_absolute());
        let home = folder("HOME").or_else(|| folder("USERPROFILE")).ok_or("the home folder is not known")?;
        let data = crate::session::archive::data_folder().ok_or("the data folder is not known")?;
        let mut server = vec![own_program()?, "mcp".into()];
        // The launcher of npm names the engine, and an agent starts the program without the launcher.
        if let Some(engine) = programs::given("CHENNAI_ENGINE").and_then(|p| p.real_path().ok()) {
            server.extend(["--engine".into(), text_of(&engine)?]);
        }
        server.extend_from_slice(arguments);
        Ok(Places {
            config: folder("XDG_CONFIG_HOME").unwrap_or_else(|| home.join(".config")),
            codex: folder("CODEX_HOME").unwrap_or_else(|| home.join(".codex")),
            data,
            home,
            programs: true,
            server,
        })
    }

    fn program(&self, name: &str) -> Option<PathBuf> {
        self.programs.then(|| on_path(name)).flatten()
    }

    /// The folder that holds the plugin as Claude Code installs it.
    fn marketplace(&self) -> PathBuf {
        self.data.join("agents")
    }

    fn command_and_args(&self) -> Value {
        json!({"command": self.server[0], "args": self.server[1..]})
    }
}

/// The program `name` on `PATH`, and not from the project in which this is run: a project can bring a
/// `claude` of its own, and `npm exec` puts the programs of a project on `PATH`.
fn on_path(name: &str) -> Option<PathBuf> {
    let here = std::env::current_dir().ok()?;
    let project = here.ancestors().find(|dir| dir.join(".git").exists()).unwrap_or(&here);
    programs::on_path_outside(name, &[project.to_path_buf()])
}

fn text_of(path: &Path) -> Result<String, String> {
    path.to_str().map(String::from).ok_or_else(|| format!("{} has a name that is not text", path.display()))
}

/// The absolute path that starts this program. An agent with a window often has a short `PATH`. The
/// entry of `PATH` is taken when it leads here, because a package manager keeps it over versions.
fn own_program() -> Result<String, String> {
    let own = std::env::current_exe().map_err(|e| format!("the path of chennai is not known: {e}"))?;
    let same = |p: &PathBuf| p.real_path().ok().is_some_and(|p| own.real_path().is_ok_and(|own| own == p));
    text_of(&on_path(NAME).filter(same).unwrap_or(own))
}

impl Agent {
    pub fn title(self) -> &'static str {
        match self {
            Agent::Claude => "Claude Code",
            Agent::Codex => "Codex",
            Agent::Cursor => "Cursor",
            Agent::Gemini => "Gemini CLI",
            Agent::Kiro => "Kiro",
            Agent::Opencode => "OpenCode",
            Agent::Zcode => "ZCode",
        }
    }

    /// The agents that this user has.
    pub fn found(places: &Places) -> Vec<Agent> {
        Self::value_variants().iter().copied().filter(|a| a.is_there(places)).collect()
    }

    fn is_there(self, places: &Places) -> bool {
        let Places { home, config, codex, .. } = places;
        match self {
            // Its plugins are installed with its own program.
            Agent::Claude => places.program("claude").is_some(),
            Agent::Codex => codex.is_dir() || places.program("codex").is_some(),
            Agent::Cursor => home.join(".cursor").is_dir(),
            Agent::Gemini => home.join(".gemini").is_dir() || places.program("gemini").is_some(),
            Agent::Kiro => home.join(".kiro").is_dir() || places.program("kiro-cli").is_some(),
            Agent::Opencode => config.join("opencode").is_dir() || places.program("opencode").is_some(),
            Agent::Zcode => home.join(".zcode").is_dir() || places.program("zcode").is_some(),
        }
    }

    /// The folder from which it reads the skills of the user. Most agents read the shared one, and a
    /// second copy in their own would show each skill twice. Not every Kiro reads the shared one.
    fn skills(self, places: &Places) -> Option<PathBuf> {
        match self {
            Agent::Claude => None,
            Agent::Kiro => Some(places.home.join(".kiro/skills")),
            _ => Some(places.home.join(".agents/skills")),
        }
    }

    fn has_server(self, places: &Places) -> bool {
        match self.servers(places) {
            Servers::Plugin => false,
            Servers::Json { file, path, .. } => {
                read(&file).and_then(|t| jsonc::parse(&t)).is_ok_and(|v| pointer(&v, path).is_some())
            }
            Servers::Toml(file) => read(&file).is_ok_and(|t| codex_server(&t).is_some()),
        }
    }

    fn servers(self, places: &Places) -> Servers {
        let json = |file: &str| Servers::Json {
            file: places.home.join(file),
            path: &["mcpServers", NAME],
            value: places.command_and_args(),
        };
        match self {
            Agent::Claude => Servers::Plugin,
            Agent::Codex => Servers::Toml(places.codex.join("config.toml")),
            Agent::Cursor => json(".cursor/mcp.json"),
            Agent::Gemini => json(".gemini/settings.json"),
            Agent::Kiro => json(".kiro/settings/mcp.json"),
            Agent::Opencode => opencode(places),
            Agent::Zcode => Servers::Json {
                file: places.home.join(".zcode/cli/config.json"),
                path: &["mcp", "servers", NAME],
                value: json!({"command": places.server[0], "args": places.server[1..], ZCODE_LIMIT: TOOL_SECONDS * 1000}),
            },
        }
    }

    /// Install or renew the skills and the server. Returns what was done, in sentences.
    pub fn connect(self, places: &Places, dry_run: bool) -> Result<Vec<String>, String> {
        let mut done = Vec::new();
        // The settings come first, because a file that cannot be changed ends it with nothing written.
        match self.servers(places) {
            Servers::Plugin => return connect_claude(places, dry_run),
            Servers::Json { file, path, value } => {
                let old = read(&file)?;
                let mut new = old.clone();
                let settings = jsonc::parse(&old).map_err(|e| by_hand(&file, &e, path, &value))?;
                if let Some(present) = pointer(&settings, path).and_then(Value::as_object) {
                    // What the user set beside it, such as tools that need no question, stays.
                    let changed = |key: &&String| *key != ZCODE_LIMIT || !present.contains_key(ZCODE_LIMIT);
                    for (key, part) in value.as_object().into_iter().flatten().filter(|(key, _)| changed(key)) {
                        let path: Vec<&str> = path.iter().copied().chain([key.as_str()]).collect();
                        new = jsonc::set(&new, &path, part).map_err(|e| by_hand(&file, &e, &path, part))?;
                    }
                } else {
                    new = jsonc::set(&old, path, &value).map_err(|e| by_hand(&file, &e, path, &value))?;
                }
                done.push(change(&file, &old, &new, "the MCP server", dry_run)?);
            }
            Servers::Toml(file) => {
                let old = read(&file)?;
                let new = codex_with(&old, &places.server).map_err(|e| format!("{}: {e}", file.display()))?;
                done.push(change(&file, &old, &new, "the MCP server", dry_run)?);
            }
        }
        if let Some(folder) = self.skills(places) {
            done.extend(write_skills(&folder, dry_run)?);
        }
        Ok(done)
    }

    /// Take out what `connect` put in.
    pub fn disconnect(self, places: &Places, dry_run: bool) -> Result<Vec<String>, String> {
        let mut done = Vec::new();
        match self.servers(places) {
            Servers::Plugin => {
                let claude = places.program("claude").ok_or("its program claude is not on PATH")?;
                if self.state(places) == "not connected" {
                    done.push("Its plugin was not installed.".into());
                } else {
                    run(&claude, &["plugin", "uninstall", PLUGIN_ID], dry_run)?;
                    done.push(format!("{} the plugin {PLUGIN_ID}.", if dry_run { "Would remove" } else { "Removed" }));
                }
                // Only a marketplace that was added from here goes too.
                let folder = places.marketplace();
                if folder.is_dir() {
                    if !dry_run {
                        run(&claude, &["plugin", "marketplace", "remove", "chennai-plugins"], false)?;
                        remove_folder(&folder)?;
                    }
                    let verb = if dry_run { "Would remove" } else { "Removed" };
                    done.push(format!("{verb} its marketplace {}.", folder.display()));
                }
            }
            Servers::Json { file, path, .. } => {
                let old = read(&file)?;
                // Of the two forms that OpenCode reads, the one that is not used now can be there too.
                let both: &[&[&str]] = if self == Agent::Opencode { &[&["mcp", "servers", NAME], &["mcp", NAME]] } else { &[path] };
                let new = both.iter().try_fold(old.clone(), |text, path| jsonc::remove(&text, path));
                let new = new.map_err(|e| format!("{}: {e}; take {} out of it yourself", file.display(), path.join(".")))?;
                done.push(change(&file, &old, &new, "the MCP server", dry_run)?);
            }
            Servers::Toml(file) => {
                let old = read(&file)?;
                let new = codex_without(&old).map_err(|e| format!("{}: {e}", file.display()))?;
                done.push(change(&file, &old, &new, "the MCP server", dry_run)?);
            }
        }
        if let Some(folder) = self.skills(places) {
            let needs = |other: &&Agent| **other != self && other.skills(places).as_ref() == Some(&folder) && other.has_server(places);
            if let Some(other) = Self::value_variants().iter().find(needs) {
                done.push(format!("Kept the skills in {}, because {} uses them too.", folder.display(), other.title()));
                return Ok(done);
            }
            let own = own_skills(&folder);
            if !dry_run {
                own.iter().try_for_each(|(dir, _)| remove_folder(dir))?;
            }
            done.push(format!("{} {} skills from {}.", if dry_run { "Would remove" } else { "Removed" }, own.len(), folder.display()));
        }
        Ok(done)
    }

    /// Whether the skills and the server are there, in a few words.
    pub fn state(self, places: &Places) -> String {
        if self == Agent::Claude {
            let Some(claude) = places.program("claude") else { return "not installed".into() };
            let listed = Command::new(claude).args(["plugin", "list", "--json"]).stdin(Stdio::null()).output();
            let listed: Value = listed.ok().and_then(|o| serde_json::from_slice(&o.stdout).ok()).unwrap_or_default();
            let mine = listed.as_array().into_iter().flatten().find(|p| p["id"] == PLUGIN_ID);
            return match mine.map(|p| (p["version"].as_str().unwrap_or("?"), p["enabled"] != false)) {
                Some((version, true)) => connected(version),
                Some((_, false)) => "the plugin is installed and disabled".into(),
                None => "not connected".into(),
            };
        }
        let skills = self.skills(places).map(|folder| own_skills(&folder)).unwrap_or_default();
        match (self.has_server(places), skills.iter().map(|(_, version)| version).min()) {
            (true, Some(version)) => connected(version),
            (true, None) => "the MCP server is set, and the skills are missing".into(),
            (false, _) => "not connected".into(),
        }
    }
}

fn connected(version: &str) -> String {
    match version == VERSION {
        true => format!("connected, version {version}"),
        false => format!("connected with the skills of version {version}; `chennai setup agents` renews them"),
    }
}

fn pointer<'v>(value: &'v Value, path: &[&str]) -> Option<&'v Value> {
    path.iter().try_fold(value, |at, key| at.get(key))
}

/// OpenCode 2 has the servers one level deeper than version 1, whose form it still reads.
fn opencode(places: &Places) -> Servers {
    let folder = places.config.join("opencode");
    let named = ["opencode.jsonc", "opencode.json", "config.json"].map(|name| folder.join(name));
    let file = named.iter().find(|f| f.is_file()).unwrap_or(&named[1]).clone();
    let settings = read(&file).and_then(|t| jsonc::parse(&t)).unwrap_or_default();
    let has_old_form = settings["mcp"].as_object().is_some_and(|mcp| mcp.values().any(|s| s["type"].is_string()));
    let is_old_program = || {
        let program = places.program("opencode")?;
        let said = Command::new(program).arg("--version").stdin(Stdio::null()).output().ok()?;
        let said = String::from_utf8_lossy(&said.stdout).into_owned();
        let major: u32 = said.trim_start_matches(|c: char| !c.is_ascii_digit()).split('.').next()?.parse().ok()?;
        Some(major < 2)
    };
    if has_old_form || is_old_program() == Some(true) {
        let value = json!({"type": "local", "command": places.server, "enabled": true});
        return Servers::Json { file, path: &["mcp", NAME], value };
    }
    Servers::Json { file, path: &["mcp", "servers", NAME], value: json!({"type": "local", "command": places.server}) }
}

fn by_hand(file: &Path, why: &str, path: &[&str], value: &Value) -> String {
    format!("{} was left as it is: {why}. Add this yourself as {}:\n{value:#}", file.display(), path.join("."))
}

fn read(file: &Path) -> Result<String, String> {
    match std::fs::read_to_string(file) {
        Ok(text) => Ok(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(format!("{}: {e}", file.display())),
    }
}

fn change(file: &Path, old: &str, new: &str, what: &str, dry_run: bool) -> Result<String, String> {
    if old == new {
        return Ok(format!("{} needed no change for {what}.", file.display()));
    }
    if dry_run {
        return Ok(format!("Would change {what} in {}.", file.display()));
    }
    write(file, new)?;
    Ok(format!("Changed {what} in {}.", file.display()))
}

/// Replace a file at once, so that an agent never reads half of it. A link stays a link, and the
/// permissions stay too, because such a file can hold keys.
fn write(file: &Path, text: &str) -> Result<(), String> {
    let failed = |e: std::io::Error| format!("{}: {e}", file.display());
    let target = match (file.real_path(), std::fs::read_link(file)) {
        (Ok(real), _) => real,
        // The file that the link names does not exist yet.
        (Err(_), Ok(named)) => file.parent().unwrap_or(Path::new("/")).join(named),
        (Err(_), Err(_)) => file.to_path_buf(),
    };
    let folder = target.parent().unwrap_or(Path::new("/"));
    std::fs::create_dir_all(folder).map_err(failed)?;
    let mut new = tempfile::NamedTempFile::new_in(folder).map_err(failed)?;
    new.write_all(text.as_bytes()).map_err(failed)?;
    if let Ok(old) = target.metadata() {
        new.as_file().set_permissions(old.permissions()).map_err(failed)?;
    }
    new.persist(&target).map_err(|e| failed(e.error))?;
    Ok(())
}

/// The skill folders below `folder` that were written here, with their version.
fn own_skills(folder: &Path) -> Vec<(PathBuf, String)> {
    let entries = std::fs::read_dir(folder).into_iter().flatten().flatten().map(|e| e.path());
    entries.filter_map(|dir| Some((dir.clone(), std::fs::read_to_string(dir.join(MARKER)).ok()?.trim().to_string()))).collect()
}

fn remove_folder(dir: &Path) -> Result<(), String> {
    std::fs::remove_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))
}

fn write_skills(folder: &Path, dry_run: bool) -> Result<Vec<String>, String> {
    let (own, others): (Vec<&str>, Vec<&str>) = plugin::skills().partition(|name| {
        let dir = folder.join(name);
        dir.symlink_metadata().is_err() || (!dir.is_symlink() && dir.join(MARKER).is_file())
    });
    let mut done: Vec<String> = others
        .iter()
        .map(|name| format!("Left {} as it is, because `chennai setup` did not write it.", folder.join(name).display()))
        .collect();
    let written: Vec<(PathBuf, String)> = own
        .iter()
        .flat_map(|name| {
            let version = (MARKER, format!("{VERSION}\n"));
            plugin::skill(name).into_iter().chain([version]).map(move |(file, text)| (folder.join(name).join(file), text))
        })
        .collect();
    let there = own_skills(folder);
    if there.len() == own.len() && written.iter().all(|(file, text)| read(file).is_ok_and(|now| now == *text)) {
        done.push(format!("{} has the {} skills already.", folder.display(), own.len()));
        return Ok(done);
    }
    done.push(format!("{} {} skills to {}.", if dry_run { "Would write" } else { "Wrote" }, own.len(), folder.display()));
    if dry_run {
        return Ok(done);
    }
    // A skill that this version no longer has goes too.
    there.iter().try_for_each(|(dir, _)| remove_folder(dir))?;
    written.iter().try_for_each(|(file, text)| write(file, text))?;
    Ok(done)
}

/// Write the plugin with the server as it is started here, and have Claude Code install it from there.
fn connect_claude(places: &Places, dry_run: bool) -> Result<Vec<String>, String> {
    let claude = places.program("claude").ok_or("its program claude is not on PATH, and it installs the plugin")?;
    let folder = places.marketplace();
    if !dry_run {
        write_plugin(&folder, &places.command_and_args())?;
    }
    run(&claude, &["plugin", "marketplace", "add", &text_of(&folder)?], dry_run)?;
    // A copy that came from GitHub stays in use otherwise, because it has the same version.
    let _ = run(&claude, &["plugin", "uninstall", PLUGIN_ID, "--keep-data"], dry_run);
    run(&claude, &["plugin", "install", PLUGIN_ID, "--scope", "user"], dry_run)?;
    Ok(vec![format!("{} the plugin {PLUGIN_ID} from {}.", if dry_run { "Would install" } else { "Installed" }, folder.display())])
}

fn write_plugin(folder: &Path, server: &Value) -> Result<(), String> {
    if folder.exists() {
        remove_folder(folder)?;
    }
    for (name, text) in plugin::FILES {
        let is_server = matches!(*name, "agent-plugin/.mcp.json" | "agent-plugin/mcp.json");
        let own = is_server.then(|| format!("{:#}\n", json!({"mcpServers": {NAME: server}})));
        write(&folder.join(name), own.as_deref().unwrap_or(text))?;
    }
    Ok(())
}

fn run(program: &Path, arguments: &[&str], dry_run: bool) -> Result<(), String> {
    if dry_run {
        return Ok(());
    }
    let shown = || format!("{} {}", program.display(), arguments.join(" "));
    let output = Command::new(program).args(arguments).stdin(Stdio::null()).output();
    let output = output.map_err(|e| format!("{}: {e}", shown()))?;
    if output.status.success() {
        return Ok(());
    }
    let said = [output.stderr, output.stdout].map(|o| String::from_utf8_lossy(&o).trim().to_string());
    Err(format!("`{}` failed: {}", shown(), said.join(" ").trim()))
}

fn codex_server(text: &str) -> Option<toml::Value> {
    text.parse::<toml::Table>().ok()?.get("mcp_servers")?.get(NAME).cloned()
}

const CODEX_TABLE: &str = "[mcp_servers.chennai]";

/// The settings of Codex with the server. Other keys of its table, and tables below it, stay.
fn codex_with(text: &str, server: &[String]) -> Result<String, String> {
    let quoted = |s: &String| toml::Value::from(s.as_str()).to_string();
    let args: Vec<String> = server[1..].iter().map(quoted).collect();
    let mut entry = format!("{CODEX_TABLE}\ncommand = {}\nargs = [{}]\n", quoted(&server[0]), args.join(", "));
    let has_limit = codex_server(text).is_some_and(|own| own.get(CODEX_LIMIT).is_some());
    if !has_limit {
        entry.push_str(&format!("{CODEX_LIMIT} = {TOOL_SECONDS}\n"));
    }
    let new = match text.lines().any(|line| line.trim() == CODEX_TABLE) {
        true => {
            let mut inside = false;
            let mut kept = String::new();
            for line in text.split_inclusive('\n') {
                let shown = line.trim();
                if shown.starts_with('[') {
                    inside = shown == CODEX_TABLE;
                }
                let key = shown.split('=').next().unwrap_or_default().trim();
                match inside {
                    true if shown == CODEX_TABLE => kept.push_str(&entry),
                    true if matches!(key, "command" | "args") => {}
                    _ => kept.push_str(line),
                }
            }
            kept
        }
        false if text.trim().is_empty() => entry.clone(),
        false => format!("{}\n\n{entry}", text.trim_end()),
    };
    let mut expected: toml::Table = text.parse().map_err(|_| "it is not valid TOML")?;
    let servers = expected.entry("mcp_servers").or_insert_with(|| toml::Table::new().into());
    let table = servers.as_table_mut().ok_or("mcp_servers is not a table")?;
    let own = table.entry(NAME).or_insert_with(|| toml::Table::new().into());
    let own = own.as_table_mut().ok_or("mcp_servers.chennai is not a table")?;
    own.insert("command".into(), server[0].as_str().into());
    own.insert("args".into(), server[1..].to_vec().into());
    if !has_limit {
        own.insert(CODEX_LIMIT.into(), TOOL_SECONDS.into());
    }
    match new.parse::<toml::Table>() {
        Ok(table) if table == expected => Ok(new),
        _ => Err(format!("it was left as it is. Add this yourself:\n{entry}")),
    }
}

fn codex_without(text: &str) -> Result<String, String> {
    let below = format!("{}.", CODEX_TABLE.trim_end_matches(']'));
    let mut inside = false;
    let mut kept = String::new();
    for line in text.split_inclusive('\n') {
        let shown = line.trim();
        if shown.starts_with('[') {
            inside = shown == CODEX_TABLE || shown.starts_with(&below);
        }
        if !inside {
            kept.push_str(line);
        }
    }
    let mut expected: toml::Table = text.parse().map_err(|_| "it is not valid TOML")?;
    if let Some(servers) = expected.get_mut("mcp_servers").and_then(|s| s.as_table_mut()) {
        servers.remove(NAME);
        if servers.is_empty() {
            expected.remove("mcp_servers");
        }
    }
    let same = |new: toml::Table| new == expected;
    match kept.parse::<toml::Table>().is_ok_and(same) {
        true if kept.len() != text.len() => Ok(format!("{}\n", kept.trim_end()).trim_start_matches('\n').to_string()),
        true => Ok(text.to_string()),
        false => Err(format!("it was left as it is; take {CODEX_TABLE} out of it yourself")),
    }
}

#[cfg(test)]
mod tests;
