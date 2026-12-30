//! One run of dep-scan, from its version to the results that are kept.
//!
//! The project is not trusted. dep-scan is started in an empty folder, because it reads settings from
//! the folder that it is started in, and it is given copies of the SBOMs instead of the project as its
//! target, so that it takes no decisions about findings from the project either. Only the step that
//! fetches the database has the network, and that one is not told about the project.

use super::kept::{self, Kept, Note};
use super::{Check, INSTALL, find, line};
use crate::agent::{markdown::clip, seal};
use crate::bom::{generator as bom, made};
use crate::shared::programs::RealPath;
use crate::shared::run::{self, Errors, Launch, Tool};
use crate::shared::{complaint, places};
use serde_json::Value;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::mpsc;
use std::time::Duration;

/// How long dep-scan has to answer a question about itself.
const ANSWER: Duration = Duration::from_secs(120);
const MOST_PRINTED: usize = 64 * 1024 * 1024;
/// The most that is copied of one file for a run.
const MOST_COPIED: u64 = 512 * 1024 * 1024;
/// How many of its last lines a failure shows.
const LAST: usize = 5;
/// The database for the packages of applications, which is the smallest that fits a project.
const FLAVOR: &str = "app-only";

/// Its exit codes when it could do its work although it says that something is open: a rule of the user
/// about the results matched, or one of the checks could not be done.
const WITH_RESULTS: [i32; 3] = [0, 3, 4];

/// What the interfaces show while it runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Progress {
    pub stage: String,
    pub seconds: u64,
    pub stopping: bool,
}

impl Progress {
    /// The stage and the time since the start.
    pub fn text(&self) -> String {
        let time = match self.seconds {
            s if s < 60 => format!("{s} s"),
            s => format!("{} min {} s", s / 60, s % 60),
        };
        let stage = if self.stopping { "stopping" } else { &self.stage };
        format!("dep-scan: {stage}, {time}")
    }
}

/// Why there are no new results, with the last lines that dep-scan printed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Failure {
    pub why: String,
    pub said: Vec<String>,
}

impl From<String> for Failure {
    fn from(why: String) -> Self {
        Failure { why, said: Vec::new() }
    }
}

#[derive(Debug, Clone)]
pub struct Request {
    pub project: PathBuf,
    pub reports: PathBuf,
    /// The files of the SBOM that is shown. Without any it is looked for.
    pub boms: Vec<PathBuf>,
    /// With an SBOM that is made for it, whatever is there.
    pub fresh: bool,
    /// Without the network, with the database that is there.
    pub offline: bool,
}

/// What `program` prints about itself, whatever its exit code says. dep-scan ends with one when a part
/// of it cannot be used.
fn ask(launch: &mut Launch) -> Result<(bool, String, String), String> {
    let out = launch.output_within(None, ANSWER, MOST_PRINTED).map_err(|e| format!("dep-scan could not be started: {e}"))?;
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    Ok((out.status.success(), text(&out.stdout), text(&out.stderr)))
}

/// The version of the program, or why it is not used.
fn version(program: &Path, folder: &Path) -> Result<String, String> {
    let said = |how: &str| {
        let mut launch = Launch::new(Tool::Depscan, program);
        ask(launch.arg(how).current_dir(folder).writes(folder).unchecked())
    };
    // Version 7 has a command for it, and those before an option.
    let (_, printed, errors) = match said("version")? {
        (true, out, errors) => (true, out, errors),
        _ => said("--version")?,
    };
    let number = printed.split_whitespace().find(|w| w.starts_with(|c: char| c.is_ascii_digit()) && w.contains('.'));
    let Some(number) = number.map(line) else {
        let why = complaint(&errors).map(|c| format!(": {c}")).unwrap_or_default();
        return Err(format!("{} does not say its version{why}. Install dep-scan with `{INSTALL}`", program.display()));
    };
    let major: u32 = number.split('.').next().and_then(|n| n.parse().ok()).unwrap_or(0);
    if major < 7 {
        return Err(format!("dep-scan {number} is too old: chennai needs version 7 or later. Renew it with `{INSTALL} --upgrade`"));
    }
    Ok(number)
}

/// What dep-scan says about itself and its database.
struct Doctor(Value);

impl Doctor {
    fn ask(program: &Path, folder: &Path) -> Result<Doctor, String> {
        let mut launch = Launch::new(Tool::Depscan, program);
        launch.args(["doctor", "--format", "json"]).current_dir(folder).writes(folder).unchecked();
        // The database of the user, which a sandbox would not let it look at.
        if let Some(home) = database_folder() {
            launch.env("VDB_HOME", &home).reads(home);
        }
        let (_, out, errors) = ask(&mut launch)?;
        let answer = serde_json::from_str::<Value>(&out).ok().filter(|a| a["capabilities"].is_array());
        answer.map(Doctor).ok_or_else(|| {
            let why = complaint(&errors).map(|c| format!(": {c}")).unwrap_or_default();
            format!("dep-scan could not say what it is able to do{why}")
        })
    }

    fn database(&self) -> &Value {
        &self.0["data"]["vulnerabilityDatabase"]
    }

    fn has_database(&self) -> bool {
        self.database()["present"] == true
    }

    /// The days since the database was made, when that is longer than dep-scan takes for current.
    fn old(&self) -> Option<u64> {
        let hours = self.database()["ageHours"].as_f64()?;
        (self.database()["stale"] == true).then_some((hours / 24.0).round().max(0.0) as u64)
    }

    /// What keeps it from a check. `None` when nothing does.
    fn obstacle(&self, check: Check) -> Option<String> {
        let all = self.0["capabilities"].as_array().into_iter().flatten();
        let Some(found) = all.into_iter().find(|c| c["name"] == check.name()) else {
            return Some("This version of dep-scan does not know the check.".into());
        };
        if found["status"] == "available" {
            return None;
        }
        let missing = found["missing"].as_array().into_iter().flatten().filter_map(Value::as_str);
        let missing: Vec<String> = missing.map(|m| line(m.split_once(':').map_or(m, |(_, name)| name))).collect();
        Some(match missing.is_empty() {
            true => "dep-scan says that it cannot do this here.".into(),
            false => format!("dep-scan needs {} for it, which it did not find.", missing.join(" and ")),
        })
    }
}

/// Where the vulnerability database lies: the folder that the user names, or else the one that
/// dep-scan takes, which its library for folders chooses by the system.
fn database_folder() -> Option<PathBuf> {
    let var = |name: &str| crate::shared::environment::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from);
    if let Some(given) = var("VDB_HOME") {
        return Some(given);
    }
    let home = var("HOME");
    if cfg!(target_os = "macos") {
        home.map(|h| h.join("Library/Application Support/vdb"))
    } else if cfg!(windows) {
        var("LOCALAPPDATA").map(|l| l.join("vdb").join("vdb"))
    } else {
        var("XDG_DATA_HOME").or_else(|| home.map(|h| h.join(".local/share"))).map(|d| d.join("vdb"))
    }
}

/// Runs `launch` to its end and gives each line of its errors to `heard`. Returns its exit code and the
/// last lines that say something.
fn follow(launch: &mut Launch, heard: &dyn Fn(&str)) -> Result<(Option<i32>, String), String> {
    let failed = |e: std::io::Error| format!("dep-scan could not be started: {e}");
    let mut running = launch.stdout(Stdio::null()).stderr(Errors::Piped).spawn().map_err(failed)?;
    let (tx, rx) = mpsc::channel::<String>();
    if let Some(mut errors) = running.take_stderr() {
        std::thread::spawn(move || {
            let (mut part, mut buffer) = (Vec::new(), [0u8; 4096]);
            while let Ok(n @ 1..) = errors.read(&mut buffer) {
                for byte in &buffer[..n] {
                    match byte {
                        // Progress is drawn over itself.
                        b'\n' | b'\r' => {
                            let _ = tx.send(String::from_utf8_lossy(&std::mem::take(&mut part)).into_owned());
                        }
                        _ if part.len() < 4000 => part.push(*byte),
                        _ => {}
                    }
                }
            }
            let _ = tx.send(String::from_utf8_lossy(&part).into_owned());
        });
    }
    let mut said = std::collections::VecDeque::new();
    let mut take = |text: String| {
        heard(&text);
        if !text.trim().is_empty() {
            said.push_back(text);
        }
        if said.len() > 200 {
            said.pop_front();
        }
    };
    let status = loop {
        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok(text) => take(text),
            // Without the pipe there is only the program to wait for.
            Err(mpsc::RecvTimeoutError::Disconnected) => break running.wait().map_err(failed)?,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
        if let Some(status) = running.try_wait().map_err(failed)? {
            break status;
        }
    };
    while let Ok(text) = rx.recv_timeout(Duration::from_millis(300)) {
        take(text);
    }
    Ok((status.code(), said.into_iter().collect::<Vec<_>>().join("\n")))
}

/// Whether a line of the log is of this level, with or without the time before it.
fn is_level(text: &str, level: &str) -> bool {
    text.split_whitespace().take(3).any(|word| word.trim_end_matches(':') == level)
}

/// Why a step failed, from what it printed: the first error of its log, or else the line that says so.
fn failure(what: &str, code: Option<i32>, said: &str) -> Failure {
    let ended = code.map_or("was ended by a signal".to_string(), |c| format!("ended with exit code {c}"));
    let safe = |l: &str| clip(&line(l), 300);
    let error = said.lines().find(|l| is_level(l, "ERROR"));
    let why = error.map(safe).or_else(|| complaint(said));
    // What went well before does not explain it.
    let marked = |l: &&str| is_level(l, "ERROR") || is_level(l, "WARNING");
    let logged = said.lines().any(|l| marked(&l));
    let useful = said.lines().filter(|l| if logged { marked(l) } else { !is_level(l, "INFO") });
    let mut useful: Vec<String> = useful.map(safe).filter(|l| !l.is_empty() && Some(l) != why.as_ref()).collect();
    useful.drain(..useful.len().saturating_sub(LAST));
    Failure { why: format!("{what} {ended}{}", why.map(|w| format!(": {w}")).unwrap_or_default()), said: useful }
}

/// What dep-scan does after it says that a stage is completed.
fn next_stage(said: &str) -> Option<&'static str> {
    let (_, rest) = said.split_once("stage ")?;
    let (name, _) = rest.split_once(' ')?;
    rest.trim_end().ends_with("completed").then_some(())?;
    Some(match name {
        "setup" => "opening the database",
        "database" => "reading the SBOM",
        "inventory" => "looking at the packages",
        "enrichment" => "looking at the cryptography",
        "crypto" => "looking at the memory safety",
        "memory-safety" => "matching the packages with the database",
        "matching" | "vdr" | "render" => "writing the results",
        _ => return None,
    })
}

fn stopped() -> Result<(), String> {
    if run::scope_is_over() { Err("it was stopped".into()) } else { Ok(()) }
}

/// Copy the SBOMs into `target`. Beside those that chennai had made are slices, from which dep-scan
/// learns what the code uses, and which are copied when they were made with it. Returns whether
/// chennai had made all of the SBOMs.
fn gather(boms: &[PathBuf], target: &Path) -> Result<bool, String> {
    // The copy is what is looked at, so that the file cannot be another one by then.
    let copy = |from: &Path, only_own: bool| -> Result<bool, String> {
        let small = from.symlink_metadata().is_ok_and(|m| m.is_file() && m.len() <= MOST_COPIED);
        let (Some(name), Some(folder), true) = (from.file_name(), from.parent(), small) else { return Ok(false) };
        let to = target.join(name);
        let failed = |e: std::io::Error| format!("{}: {e}", from.display());
        std::fs::copy(from, &to).map_err(failed)?;
        let own = made::is_own(&made::read(folder), &name.to_string_lossy(), &std::fs::read(&to).map_err(failed)?);
        if only_own && !own {
            std::fs::remove_file(&to).map_err(failed)?;
        }
        Ok(own)
    };
    let mut all = true;
    let mut folders = std::collections::BTreeSet::new();
    for bom in boms {
        match copy(bom, false)? {
            true => folders.extend(bom.parent()),
            false => all = false,
        }
    }
    for entry in folders.into_iter().filter_map(|f| std::fs::read_dir(f).ok()).flatten().flatten() {
        if entry.file_name().to_string_lossy().ends_with(".slices.json") {
            copy(&entry.path(), true)?;
        }
    }
    Ok(all)
}

/// The SBOMs to read: those that are shown, or new ones where there are none or fresh ones are wanted.
fn boms(request: &Request, say: &dyn Fn(&str)) -> Result<Vec<PathBuf>, String> {
    let there = kept::shown_boms(&request.boms, &request.project, &request.reports);
    if !there.is_empty() && !request.fresh {
        return Ok(there);
    }
    say("making an SBOM with cdxgen");
    let language = bom::detect_language(&request.project).unwrap_or_default();
    let mut why = String::new();
    for lifecycle in bom::LIFECYCLES {
        stopped()?;
        match bom::generate_bom(&request.project, &request.reports, lifecycle, Some(&language)) {
            Ok(_) => {
                let (all, own) = (kept::boms_in(&request.reports), made::read(&request.reports));
                let is_own = |p: &PathBuf| {
                    let name = p.file_name().unwrap_or_default().to_string_lossy();
                    std::fs::read(p).is_ok_and(|content| made::is_own(&own, &name, &content))
                };
                let fresh: Vec<PathBuf> = all.iter().filter(|p| is_own(p)).cloned().collect();
                return match (fresh.is_empty(), all.is_empty()) {
                    (false, _) => Ok(fresh),
                    // Without a key there is nothing to know them by.
                    (true, false) => Ok(all),
                    (true, true) => Err("cdxgen wrote no SBOM, and dep-scan needs one".into()),
                };
            }
            Err(e) => why = e,
        }
    }
    Err(match there.is_empty() {
        true => format!("there is no SBOM for dep-scan to read, and none could be made: {why}"),
        false => format!("no fresh SBOM could be made: {why}"),
    })
}

/// Fetch the database when there is none or it is old. What to say about it when that is not done.
fn renew(program: &Path, folder: &Path, doctor: &mut Doctor, offline: bool, say: &dyn Fn(&str)) -> Result<Option<String>, Failure> {
    let old = doctor.old();
    if doctor.has_database() && old.is_none() {
        return Ok(None);
    }
    let days = old.unwrap_or(0);
    if offline {
        return match doctor.has_database() {
            true => Ok(Some(format!("The vulnerability database is {days} days old. A scan with the network renews it."))),
            false => Err("there is no vulnerability database on this computer, and a scan without the network cannot fetch \
                          one. Scan with the network once"
                .to_string()
                .into()),
        };
    }
    say("fetching the vulnerability database");
    let flavor = doctor.database()["flavor"].as_str().filter(|_| doctor.has_database());
    let plain = |f: &&str| !f.is_empty() && f.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    let flavor = flavor.filter(plain).unwrap_or(FLAVOR);
    let mut launch = Launch::new(Tool::DepscanDatabase, program);
    launch.args(["vdb", "download", "--flavor", flavor]).current_dir(folder).unchecked();
    let (code, said) = follow(&mut launch, &|_| {})?;
    stopped()?;
    if code == Some(0) {
        *doctor = Doctor::ask(program, folder)?;
        if doctor.has_database() {
            return Ok(None);
        }
        return Err("dep-scan has no vulnerability database although it fetched one".to_string().into());
    }
    let failure = failure("fetching the vulnerability database", code, &said);
    match doctor.has_database() {
        true => Ok(Some(format!("The vulnerability database is {days} days old, because {}.", failure.why))),
        false => Err(failure),
    }
}

/// Check what dep-scan wrote. Half of the results would pass for all of them.
fn results(out: &Path) -> Result<(String, String), String> {
    let read = |name: &str, list: &str| {
        let text = seal::read_plain(&out.join(name)).map_err(|e| format!("dep-scan wrote no {name}: {e}"))?;
        let whole = serde_json::from_str::<Value>(&text).is_ok_and(|v| v[list].is_array());
        if whole { Ok(text) } else { Err(format!("the {name} of dep-scan is not complete")) }
    };
    let (findings, manifest) = (read(kept::FINDINGS, "findings")?, read(kept::MANIFEST, "analyzers")?);
    let record: Value = serde_json::from_str(&manifest).unwrap_or_default();
    let mut matching = record["analyzers"].as_array().into_iter().flatten().filter(|a| a["name"] == "vdb").peekable();
    if matching.peek().is_some() && matching.all(|a| a["status"] == "failed") {
        return Err("dep-scan could not match the packages with its database".into());
    }
    Ok((findings, manifest))
}

/// Look at the project and keep the results. `say` hears what is being done. Results of an earlier run
/// stay when this fails.
pub fn scan(request: &Request, say: &dyn Fn(&str)) -> Result<(), Failure> {
    scan_with(&find()?, request, say)
}

pub(super) fn scan_with(program: &Path, request: &Request, say: &dyn Fn(&str)) -> Result<(), Failure> {
    let reports = &request.reports;
    if places::holds(reports) {
        seal::refuse_links(reports)?;
    }
    std::fs::create_dir_all(reports).map_err(|e| format!("{}: {e}", reports.display()))?;
    say("waiting for another scan of the project");
    let _one = seal::lock_analysis(&reports.join(kept::FOLDER))?;
    let work = run::temp_dir("depscan").map_err(|e| format!("no folder for dep-scan: {e}"))?;
    let folder = |name: &str| -> Result<PathBuf, String> {
        let folder = work.path().join(name);
        std::fs::create_dir(&folder).map_err(|e| format!("no folder for dep-scan: {e}"))?;
        Ok(folder)
    };
    let (empty, input, out) = (folder("cwd")?, folder("sbom")?, folder("results")?);

    say("asking dep-scan what it can do");
    let version = version(program, &empty)?;
    let mut doctor = Doctor::ask(program, &empty)?;
    let mut remarks: Vec<String> = renew(program, &empty, &mut doctor, request.offline, say)?.into_iter().collect();
    let mut left_out = std::collections::BTreeMap::new();
    let mut checks = Vec::new();
    for check in Check::ALL {
        match doctor.obstacle(check) {
            None => checks.push(check.name()),
            Some(why) if check == Check::Vulnerabilities => return Err(why.into()),
            Some(why) => drop(left_out.insert(check.name().to_string(), why)),
        }
    }
    stopped()?;
    let boms = boms(request, say)?;
    let made = gather(&boms, &input)?;
    // A fresh one is read alone, and stands beside what else is there.
    let there = if request.fresh { kept::current_boms(&request.project, reports) } else { boms };
    let boms_digest = kept::digest_of(&there);

    say("starting dep-scan");
    let mut launch = Launch::new(Tool::Depscan, program);
    launch.reads(&request.project).writes(work.path()).current_dir(&empty);
    let database = doctor.database()["directory"].as_str().map(PathBuf::from).or_else(database_folder);
    // dep-scan opens no database whose path goes through a link.
    let database = database.map(|d| d.real_path().unwrap_or(d));
    if let Some(database) = &database {
        launch.env("VDB_HOME", database).reads(database);
    }
    // The code for the memory safety. dep-scan reads it and does not build it.
    launch.env("DEPSCAN_SOURCE_DIR_IMAGE", &request.project);
    launch.arg("scan").arg(&input).args(["--target-kind", "bom-dir", "--offline", "--no-banner"]);
    launch.arg("--checks").arg(checks.join(",")).arg("-o").arg(&out);
    let (code, said) = follow(&mut launch, &|text| {
        if let Some(stage) = next_stage(text) {
            say(stage);
        }
    })?;
    stopped()?;
    if !code.is_some_and(|c| WITH_RESULTS.contains(&c)) {
        return Err(failure("dep-scan", code, &said));
    }
    let (findings, manifest) = results(&out).map_err(|why| Failure { why, ..failure("dep-scan", code, &said) })?;

    let mut plan = None;
    if checks.contains(&Check::Crypto.name()) {
        say("planning the post-quantum transition");
        let mut launch = Launch::new(Tool::Depscan, program);
        launch.writes(work.path()).current_dir(&empty).arg("crypto").arg(&out).args(["--plan", "--format", "json"]);
        plan = match ask(&mut launch) {
            Ok((_, printed, _)) if serde_json::from_str::<Value>(&printed).is_ok_and(|p| p["outcome"].is_string()) => Some(printed),
            Ok((_, _, errors)) => {
                let why = complaint(&errors).unwrap_or_else(|| "it printed no plan".into());
                remarks.push(format!("dep-scan made no plan for the post-quantum transition: {why}"));
                None
            }
            Err(why) => {
                remarks.push(format!("There is no plan for the post-quantum transition: {why}"));
                None
            }
        };
    }
    stopped()?;
    say("keeping the results");
    let note = Note {
        ended: chrono::Utc::now().to_rfc3339(),
        version,
        left_out,
        remarks,
        boms: boms_digest,
        made,
        files: Default::default(),
    };
    Ok(kept::keep(reports, &mut Kept { note, findings, manifest, plan })?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_completed_stage_says_what_comes_next() {
        assert_eq!(next_stage("2026-12-30 16:49:02,479 INFO stage crypto bom completed"), Some("looking at the memory safety"));
        assert_eq!(next_stage("INFO stage database - completed"), Some("reading the SBOM"));
        assert_eq!(next_stage("INFO stage risk bom started"), None);
        assert_eq!(next_stage("on stage"), None);
    }

    #[test]
    fn a_failure_shows_its_error_and_the_last_lines_without_what_went_well() {
        let said = "x INFO stage setup - completed\nWARNING old\n2026-12-30 16:49:02,479 ERROR The database \u{202e} is gone.\nStages\n0 warnings";
        let failed = failure("dep-scan", Some(1), said);
        assert!(failed.why.starts_with("dep-scan ended with exit code 1: 2026-12-30 16:49:02,479 ERROR The database"), "{}", failed.why);
        assert_eq!(failed.said, ["WARNING old"]);
        assert!(!failed.why.contains('\u{202e}'));
        let failed = failure("dep-scan", Some(1), "Traceback (most recent call last):\n  File x\nKeyError: 'a'\nbye");
        assert!(failed.why.ends_with("KeyError: 'a'"));
        assert_eq!(failed.said.last().unwrap(), "bye");
    }
}
