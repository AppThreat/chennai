//! One run: build, check the valid files, change them, judge what fails.

use super::container::{self, Container, Ended, Purpose};
use super::judge::{self, Candidate};
use super::runner::{self, Plan, Ran, Said};
use super::spec::{Language, Spec};
use super::store::{self, Ask, Target};
use super::{Case, Limits, MEMORY_KB, MEMORY_RATIO, Native, Run, SCHEMA, State, Verdict, deps, existing, languages, templates};
use crate::agent::container::{Runtime, random_hex, valid_image};
use crate::agent::patch::copy_project;
use crate::shared::places;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

const MOST_INPUT: u64 = 16 << 20;
const MOST_SEEDS: usize = 300;
/// How many failures of earlier runs are tried again.
const MOST_EARLIER: usize = 100;
/// The part of the time that the fuzzer of the image or the project gets, where there is one.
const NATIVE_PART: f64 = 0.4;
/// And where a driver of chennai goes on from one input to the next, when each change would start a machine
/// or an interpreter of its own otherwise.
const DRIVER_PART: f64 = 0.6;

#[derive(Debug, Clone, Default)]
pub struct Options {
    /// An image that the person named. It is the only one that is ever pulled.
    pub image: Option<String>,
    pub seed: Option<u64>,
    pub limits: Limits,
    /// Leave out the fuzzer that the image or the project has.
    pub no_native: bool,
    /// Files to try as they are, beside the cases.
    pub inputs: Vec<PathBuf>,
    /// The project whose earlier failures are tried, when a copy of it is fuzzed.
    pub earlier_of: Option<PathBuf>,
    /// Run this instead of a build. It has to succeed.
    pub script: Option<String>,
}

/// Why there is no run. The command line ends with status 2.
pub type Refused = String;

/// What a run tells while it goes on.
pub type Tell<'a> = &'a mut dyn FnMut(&Run, &str);

pub fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

/// A built target, ready to be run.
pub struct Bench {
    pub project: PathBuf,
    pub target: Target,
    pub runtime: Runtime,
    pub image: String,
    pub limits: Limits,
    pub work: PathBuf,
    pub helper: PathBuf,
    /// Held while the build is used.
    _lock: std::fs::File,
    pub notes: Vec<String>,
    /// The valid files and the files to start from, as the container names them.
    pub seeds: Vec<Input>,
    pub cases: Vec<Input>,
    /// How long the program takes to start, once that is known.
    pub start_ms: AtomicU64,
}

/// A file that the program is given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Input {
    pub name: String,
    pub about: String,
    /// It is known to be valid.
    pub control: bool,
    /// The path on the host, below the work folder.
    pub path: PathBuf,
    /// The records that a reader has to report when it says that it succeeded.
    pub records: Option<Vec<String>>,
    /// How it failed in an earlier run.
    pub signature: Option<String>,
    /// See [`super::Found::accepted`].
    pub accepted: Option<bool>,
    /// The name of the file as the reader gets it. Empty when it has none.
    pub given: String,
}

/// The name that the reader of a file gets to see. What stands before a `~` only tells files apart, and so
/// does the number of a sample of the project. Empty when there is no plain one.
pub fn seen_name(name: &str) -> String {
    let name = name.split_once('~').map_or(name, |(_, name)| name);
    let name = match name.strip_prefix("sample-").and_then(|n| n.split_once('-')) {
        Some((number, name)) if !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()) => name,
        _ => name,
    };
    let plain = name.chars().all(|c| c.is_ascii_alphanumeric() || "._-+@".contains(c));
    if plain && !matches!(name, "" | "." | "..") && name.len() <= 120 { name.into() } else { String::new() }
}

/// The image for a target: the one that the person named, the one of the target, or an official one
/// that is there. Only the first is pulled.
fn image_for(runtime: &Runtime, spec: &Spec, named: Option<&str>) -> Result<String, Refused> {
    if let Some(image) = named {
        if !valid_image(image) {
            return Err(format!("'{image}' is not an image reference"));
        }
        if !runtime.has_image(image) {
            eprintln!("[fuzz] Pulling {image}, which --image names...");
            crate::events::progress(|| format!("pulling {image}"));
            if runtime.call(&["pull", image], Duration::from_secs(1800)).is_none() {
                return Err(format!("the image {image} could not be pulled"));
            }
        }
        return Ok(image.into());
    }
    if !spec.image.is_empty() {
        let there = runtime.has_image(&spec.image);
        let how = format!("the image {} is not there. Allow chennai to pull it with --image {}", spec.image, spec.image);
        return if there { Ok(spec.image.clone()) } else { Err(how) };
    }
    let there = runtime.official_images();
    let of = |name: &&str| {
        let named = |i: &&String| i.trim_start_matches("docker.io/library/").split(':').next() == Some(*name);
        // The last one in the order of names has the newest version as a rule.
        there.iter().rfind(named).cloned()
    };
    let example = spec.language.example_image();
    spec.language.images().iter().find_map(of).ok_or_else(|| {
        format!("no image that can build {} is there. Name one, and chennai pulls it: --image {example}", spec.language.name())
    })
}

/// A mount cannot express every path.
fn mountable(path: &Path) -> bool {
    !path.to_string_lossy().contains([',', '"', '\n'])
}

fn remove(path: &Path) -> Result<(), String> {
    match std::fs::remove_dir_all(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(format!("{}: {e}", path.display())),
        _ => Ok(()),
    }
}

fn write(path: &Path, bytes: impl AsRef<[u8]>) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    std::fs::write(path, bytes).map_err(|e| format!("{}: {e}", path.display()))
}

fn text_at(path: &Path) -> String {
    store::read_back(path, 16 << 20).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default()
}

/// What a build may take where a run gets less.
const BUILD_MEMORY_MB: u64 = 6144;

/// Copy the source and build the target. A build of the same source is used again.
pub fn build(
    project: &Path,
    target: Target,
    options: &Options,
    cancel: &AtomicBool,
    tell: &mut dyn FnMut(&str),
) -> Result<Bench, Refused> {
    let Some(runtime) = Runtime::find(project) else {
        return Err("neither docker nor podman answers, and a fuzz run never happens outside a container".into());
    };
    let spec = target.spec.clone();
    let image = image_for(&runtime, &spec, options.image.as_deref())?;
    let limits = spec.lower(options.limits);
    let state = target.state.clone();
    let work = store::build_folder(project, &target);
    store::make(&work)?;
    if !mountable(&work) {
        return Err("the path of the project has a comma or a quote, which a mount cannot express".into());
    }
    if let Some(why) = container::no_room(&work) {
        return Err(why);
    }
    let lock = std::fs::File::create(state.join(store::LOCK)).map_err(|e| e.to_string())?;
    if lock.try_lock().is_err() {
        return Err(format!("another chennai fuzzes {} right now", spec.name));
    }
    let helper = container::helper(&runtime, &state)?;

    tell("copying the source");
    let fresh = work.join("src.new");
    remove(&fresh)?;
    let sources = copy_project(project, &fresh)?;
    let given = work.join("given");
    remove(&given)?;
    std::fs::create_dir_all(&given).map_err(|e| e.to_string())?;
    let mut notes = Vec::new();
    give_seeds(&spec, project, &fresh, &given, &mut notes)?;

    let mut all = Sha256::new();
    all.update(format!("{image}\0{}\0", target.digest));
    // What chennai itself puts beside the harness is a part of the build.
    all.update(format!("{}\0{}\0", env!("CARGO_PKG_VERSION"), templates::NODE));
    all.update(languages::driver(spec.language).map_or("", |d| d.text));
    all.update(options.script.as_deref().unwrap_or_default());
    for name in &sources {
        all.update(format!("{name}\0"));
        all.update(std::fs::read(fresh.join(name)).unwrap_or_default());
    }
    let key = store::hex(&all.finalize());
    let built = work.join("key");
    let same = std::fs::read_to_string(&built).is_ok_and(|k| k == key) && work.join("src").is_dir();
    if same {
        remove(&fresh)?;
        notes.extend(text_at(&work.join("notes")).lines().map(String::from));
    } else {
        let _ = std::fs::remove_file(&built);
        for old in ["src", "target", "bin", "made", "objects", "packages"] {
            remove(&work.join(old))?;
        }
        std::fs::rename(&fresh, work.join("src")).map_err(|e| e.to_string())?;
        for name in store::own_files(&target.folder)? {
            let bytes = store::read_back(&target.folder.join(&name), 64 << 20)?;
            write(&work.join("target").join(&name), bytes)?;
        }
        let source = work.join("src");
        let packages = work.join("packages");
        std::fs::create_dir_all(&packages).map_err(|e| e.to_string())?;
        let below = |name: &str| source.join(&spec.directory).join(name);
        let copied = match spec.language {
            Language::Go => deps::go(&text_at(&below("go.sum").with_file_name("go.sum")), &packages)?,
            Language::Rust => {
                let own = [work.join("target/harness/Cargo.lock"), below("Cargo.lock"), source.join("Cargo.lock")];
                let lock = own.iter().find(|l| l.is_file()).map(|l| text_at(l)).unwrap_or_default();
                write(&packages.join("Cargo.lock"), &lock)?;
                deps::rust(&lock, &packages)?
            }
            Language::Javascript => {
                write(&work.join("driver.mjs"), templates::NODE)?;
                // A build and a test need what the project is made with, and a run does not.
                let all = options.script.is_some() || !spec.build.command.is_empty();
                deps::node(project, &spec.directory, &source, all)?
            }
            Language::Python => deps::python(project, &spec.directory, &packages)?,
            Language::Php => deps::php(project, &spec.directory, &source)?,
            Language::Ruby => deps::ruby(project, &spec.directory, &packages)?,
            Language::Dotnet => super::nuget::dotnet(project, &spec.directory, &packages)?,
            language if languages::is_jvm(language) => super::jars::jvm(project, &spec.directory, language, image.contains("gradle"), &packages)?,
            _ => deps::Copied::default(),
        };
        if let Some(driver) = languages::driver(spec.language) {
            write(&work.join(driver.file), driver.text)?;
        }
        let has_main = |file: &str| {
            let text = text_at(&source.join(file));
            text.lines().any(|l| {
                let l = l.trim_start();
                !l.starts_with("//") && !l.ends_with(';') && (l.contains(" main(") || l.contains(" main (") || l.starts_with("main("))
            })
        };
        let installed = spec.language == Language::Javascript || languages::driver(spec.language).is_some();
        if installed && !copied.missing.is_empty() {
            let some: Vec<&str> = copied.missing.iter().take(5).map(String::as_str).collect();
            notes.push(format!("{} packages were left out of the container: {}", copied.missing.len(), some.join(", ")));
        }
        let script = options.script.clone().unwrap_or_else(|| templates::build_script(&spec, &sources, has_main));
        write(&work.join("build.sh"), script)?;
        tell(&format!("building {} in {image}", spec.name));
        let out = state.join("build.out");
        store::make(&out)?;
        // A compiler needs more than the program that it makes.
        let for_build = Limits { memory_mb: limits.memory_mb.max(BUILD_MEMORY_MB), ..limits };
        let c = Container { runtime: &runtime, image: &image, work: &work, out: &out, helper: &helper, limits: for_build, env: build_environment(&spec, &work) };
        let script = Purpose::Build { script: "/work/build.sh".into() };
        let (ended, output) = c.run(&script, Duration::from_secs(limits.build_seconds), cancel, |_| {})?;
        remove(&out)?;
        // What a person, or a model that is to repair it, can read.
        write(&state.join("build.log"), &output)?;
        match ended {
            Ended::Exit(Some(0)) => {}
            Ended::Cancelled => return Err("the build was stopped".into()),
            Ended::Time => return Err(format!("the build took longer than {} seconds", limits.build_seconds)),
            Ended::Disk(why) => return Err(why),
            Ended::Exit(code) => {
                let code = code.map_or("a signal".into(), |c| format!("status {c}"));
                let mut why = format!("the harness was not built ({code}):\n{}", last_lines(&output, 25));
                // The system ends a process that way when the container has no memory left.
                if output.contains("Killed") || output.contains("SIGKILL") || output.contains("signal: killed") || code == "status 137" {
                    why.push_str(&format!("\nIt may have needed more memory than the {} MB that it had. --memory gives more.", for_build.memory_mb));
                }
                if !copied.missing.is_empty() {
                    let fetch = match spec.language {
                        Language::Go => "go mod download",
                        Language::Javascript => "npm install",
                        other => languages::driver(other).map_or("cargo fetch", |d| d.fetch),
                    };
                    let some: Vec<&str> = copied.missing.iter().take(5).map(String::as_str).collect();
                    why.push_str(&format!(
                        "\n{} packages that the project names are not on this computer, such as {}. The container has no network: \
                         `{fetch}` gets them, and then the build can use them.",
                        copied.missing.len(),
                        some.join(", ")
                    ));
                }
                return Err(why);
            }
        }
        let left: Vec<&str> = output.lines().filter(|l| l.contains(" was left out, because")).take(20).collect();
        if !left.is_empty() {
            notes.push(format!("{} source files were not built, because they cannot be compiled by themselves", left.len()));
        }
        write(&work.join("notes"), notes.join("\n"))?;
        write(&built, &key)?;
    }
    let (seeds, mut cases) = inputs(&spec, &work, &options.inputs, &given)?;
    if spec.input != "other" {
        for (name, found, input) in store::earlier(options.earlier_of.as_deref().unwrap_or(project), &spec.name, MOST_EARLIER) {
            let path = given.join(&name);
            write(&path, store::read_back(&input, MOST_INPUT)?)?;
            let records = Some(found.lost).filter(|l| !l.is_empty());
            cases.push(Input { about: "the input that failed before".into(), name, control: false, path, records, signature: Some(found.signature), accepted: found.accepted, given: seen_name(&found.name) });
        }
    }
    notes.dedup();
    Ok(Bench {
        project: project.to_path_buf(),
        target,
        runtime,
        image,
        limits,
        work,
        helper,
        _lock: lock,
        notes,
        seeds,
        cases,
        start_ms: AtomicU64::new(0),
    })
}

/// What a build gets, which loads the harness once where it has a driver.
fn build_environment(spec: &Spec, work: &Path) -> Vec<(String, String)> {
    if languages::driver(spec.language).is_some() { templates::environment(spec, work) } else { Vec::new() }
}

fn last_lines(text: &str, count: usize) -> String {
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    crate::agent::markdown::visible(&lines[lines.len().saturating_sub(count)..].join("\n"))
}

/// The valid files that the project has, copied to where the container sees them.
fn give_seeds(spec: &Spec, project: &Path, source: &Path, to: &Path, notes: &mut Vec<String>) -> Result<(), String> {
    let mut number = 0;
    let mut give = |name: &str, bytes: &[u8]| -> Result<(), String> {
        number += 1;
        let name: String = name.chars().map(|c| if c.is_ascii_alphanumeric() || "-_.".contains(c) { c } else { '-' }).collect();
        write(&to.join(format!("{number:03}~{name}")), bytes)
    };
    if !spec.existing.is_empty() && spec.language == Language::Go {
        let corpus = source.join(&spec.directory).join("testdata/fuzz").join(&spec.existing);
        for (name, _) in store::files(&corpus)?.into_iter().take(MOST_SEEDS) {
            let bytes = store::read_back(&corpus.join(&name), MOST_INPUT)?;
            match (existing::go_value(&String::from_utf8_lossy(&bytes)), spec.input.as_str()) {
                (Some(value), "bytes" | "string") => give(&name, &value)?,
                (_, "other") => give(&name, &bytes)?,
                _ => {}
            }
        }
    }
    if !spec.existing.is_empty() && spec.language == Language::Rust {
        let corpus = source.join(&spec.directory).join("corpus").join(&spec.existing);
        for (name, _) in store::files(&corpus)?.into_iter().take(MOST_SEEDS) {
            give(&name, &store::read_back(&corpus.join(&name), MOST_INPUT)?)?;
        }
    }
    if !spec.seed_directory.is_empty() {
        let folder = project.join(&spec.seed_directory);
        let inside = places::resolved(&folder).starts_with(places::resolved(project));
        if !inside || !folder.is_dir() {
            return Err(format!("{} is not a folder in the project", spec.seed_directory));
        }
        let all = store::files(&folder)?;
        if all.len() > MOST_SEEDS {
            notes.push(format!("only {MOST_SEEDS} of the {} files in {} were used", all.len(), spec.seed_directory));
        }
        for (name, bytes) in all.into_iter().take(MOST_SEEDS) {
            if bytes <= MOST_INPUT {
                give(&name, &store::read_back(&folder.join(&name), MOST_INPUT)?)?;
            }
        }
    }
    Ok(())
}

/// What is there to start from, and the files with one suspected defect each.
fn inputs(spec: &Spec, work: &Path, more: &[PathBuf], given: &Path) -> Result<(Vec<Input>, Vec<Input>), String> {
    let side = |name: &str| name.ends_with(".map") || name.ends_with(".records");
    let read = |folder: &Path, control: bool| -> Result<Vec<Input>, String> {
        let mut out = Vec::new();
        for (name, _) in store::files(folder)? {
            // A program of the project chose these names, and a plan has one in a line.
            if side(&name) || name.chars().any(char::is_control) {
                continue;
            }
            let path = folder.join(&name);
            let records = PathBuf::from(format!("{}.records", path.display()));
            let records = records.is_file().then(|| text_at(&records).lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect());
            out.push(Input { about: name.clone(), given: seen_name(&name), name, control, path, records, signature: None, accepted: None });
        }
        Ok(out)
    };
    let mut seeds = read(&work.join("made/seeds"), true)?;
    // A test with several values reads only files in the form of its own fuzzer.
    if spec.input != "other" || !spec.generic_seeds {
        seeds.extend(read(&work.join("target/seeds"), !spec.generic_seeds)?);
    }
    seeds.extend(read(given, spec.input != "other")?);
    // The generic ones say nothing beside a valid file.
    if seeds.iter().any(|s| s.control) {
        seeds.retain(|s| s.control);
    }
    seeds.truncate(MOST_SEEDS);
    let mut cases = read(&work.join("made/cases"), false)?;
    cases.extend(read(&work.join("target/cases"), false)?);
    // A name without its ending is enough where only one file can be meant.
    let meant = |said: &str, name: &str| said == name || name.strip_prefix(said).is_some_and(|rest| rest.starts_with('.'));
    let names: Vec<String> = cases.iter().map(|c| c.name.clone()).collect();
    for case in &mut cases {
        let is = |c: &&super::spec::Case| c.file == case.name || (meant(&c.file, &case.name) && names.iter().filter(|n| meant(&c.file, n)).count() == 1);
        if let Some(said) = spec.cases.iter().find(is) {
            (case.about, case.control, case.accepted) = (said.about.clone(), said.control, said.accepted);
        }
    }
    let missing: Vec<&str> = spec.cases.iter().map(|c| c.file.as_str()).filter(|f| !names.iter().any(|n| meant(f, n))).collect();
    if !missing.is_empty() {
        let there: Vec<&str> = names.iter().take(40).map(String::as_str).collect();
        return Err(format!("target.toml names cases that are not there: {}. The generator wrote: {}", missing.join(", "), there.join(", ")));
    }
    for (number, file) in more.iter().enumerate() {
        let name = file.file_name().map_or_else(|| "input".into(), |n| n.to_string_lossy().into_owned());
        let path = given.join(format!("more-{number}"));
        write(&path, store::read_back(&crate::shared::places::resolved(file), MOST_INPUT)?)?;
        cases.push(Input { about: format!("the file {name}"), given: seen_name(&name), name, control: false, path, records: None, signature: None, accepted: None });
    }
    Ok((seeds, cases))
}

/// The result of one step of the helper.
pub struct Step {
    pub ended: Ended,
    pub end: Option<String>,
    pub error: Option<String>,
    pub output: String,
}

impl Bench {
    /// The path in a container of a file below the work folder.
    pub fn inside(&self, path: &Path) -> String {
        let name = path.strip_prefix(&self.work).unwrap_or(path).to_string_lossy().replace('\\', "/");
        format!("/work/{name}")
    }

    /// A plan with everything that does not differ from one step to the next.
    pub fn plan(&self, mode: &str) -> Plan {
        self.plan_of(mode, &templates::command(&self.target.spec, self.limits.memory_mb))
    }

    fn plan_of(&self, mode: &str, command: &[String]) -> Plan {
        let spec = &self.target.spec;
        let mut plan = Plan::new(mode);
        plan.all("arg", command).all("other", &spec.compare.command);
        plan.set("out", "/out").set("input_ms", self.limits.input_ms).set("memory_kb", MEMORY_KB).set("memory_ratio", MEMORY_RATIO);
        plan.set("most_kb", self.limits.memory_mb * 1024 * 3 / 4);
        plan.set("inputs", "/tmp/inputs").all("not_own", templates::not_own(spec));
        plan.set("start_ms", self.start_ms.load(Ordering::Relaxed));
        let batches = command.iter().any(|a| a == "{files}");
        if spec.language == Language::Go && !spec.existing.is_empty() {
            let kind = match spec.input.as_str() {
                "bytes" => "[]byte",
                "string" => "string",
                _ => "",
            };
            plan.set("go", kind).set("directory", format!("/work/src/{}", spec.directory)).set("batch", 64);
        } else {
            plan.set("batch", if batches { 128 } else { 1 });
        }
        if spec.language == Language::C {
            // The sanitizer prints the stack of a program that aborts.
            plan.set("ask", 6);
        }
        if languages::is_jvm(spec.language) {
            // The machine keeps SIGQUIT for itself, so its driver listens to SIGUSR1.
            plan.set("ask", 10);
        }
        if spec.language == Language::Php {
            // It has a clock of its own and knows no signal, so nothing is sent while it says where it is.
            plan.set("ask", 0);
        }
        if !spec.run.ending.is_empty() {
            plan.set("ending", &spec.run.ending);
        }
        plan
    }

    /// Run the helper with `plan`. `out` is the folder of its results.
    pub fn step(
        &self,
        plan: &Plan,
        out: &Path,
        limit: Duration,
        cancel: &AtomicBool,
        said: &mut dyn FnMut(Said),
    ) -> Result<Step, String> {
        write(&out.join("plan"), plan.text())?;
        let (mut end, mut error) = (None, None);
        let (ended, output) = self.container(out).run(&Purpose::Run { plan: "/out/plan".into() }, limit, cancel, |line| {
            match runner::read(line) {
                Some(Said::End(why)) => end = Some(why),
                Some(Said::Error(why)) => error = Some(why),
                Some(other) => said(other),
                None => {}
            }
        })?;
        Ok(Step { ended, end, error, output })
    }

    pub fn container<'a>(&'a self, out: &'a Path) -> Container<'a> {
        Container {
            runtime: &self.runtime,
            image: &self.image,
            work: &self.work,
            out,
            helper: &self.helper,
            limits: self.limits,
            env: templates::environment(&self.target.spec, &self.work),
        }
    }

    /// An empty folder for the results of a step.
    pub fn out(&self, name: &str) -> Result<PathBuf, String> {
        let out = self.target.state.join("out").join(name);
        remove(&out)?;
        store::make(&out)?;
        // With a container engine that maps users, and with one that chennai runs as root.
        #[cfg(unix)]
        if unsafe { libc::getuid() } == 0 {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o777)).map_err(|e| e.to_string())?;
        }
        Ok(out)
    }

    /// The valid files as the start of changed ones, each with its name.
    pub fn bases(&self, plan: &mut Plan) {
        for seed in &self.seeds {
            plan.set("base", self.inside(&seed.path));
            if !seed.given.is_empty() {
                plan.set("base_name", &seed.given);
            }
        }
    }

    /// Run each file by itself, `times` times. With each goes the name that the reader gets, or none.
    #[allow(clippy::too_many_arguments)]
    pub fn each(
        &self,
        files: &[(String, String)],
        times: u32,
        input_ms: u64,
        usual_kb: u64,
        out: &Path,
        cancel: &AtomicBool,
        said: &mut dyn FnMut(&Ran),
    ) -> Result<Step, String> {
        let mut plan = self.plan("each");
        for (file, name) in files {
            plan.set("file", file);
            if !name.is_empty() {
                plan.set("file_name", name);
            }
        }
        plan.set("times", times).set("input_ms", input_ms).set("keep_stdout", "").set("usual_kb", usual_kb);
        let most = Duration::from_millis(input_ms + 2000) * times * files.len() as u32 + Duration::from_secs(60);
        self.step(&plan, out, most, cancel, &mut |line| {
            if let Said::Ran(ran) = line {
                said(&ran);
            }
        })
    }
}

/// The records that the reader left out though it says that it succeeded.
pub fn lost(records: Option<&Vec<String>>, said: &str) -> Vec<String> {
    let Some(expected) = records else { return Vec::new() };
    if !said.lines().any(|l| l.trim() == "ok") {
        return Vec::new();
    }
    let mut read: BTreeMap<String, usize> = BTreeMap::new();
    for line in said.lines().filter_map(|l| l.strip_prefix("record ")) {
        *read.entry(plain(line)).or_default() += 1;
    }
    let mut out = Vec::new();
    for record in expected {
        // Some write the whole line that the harness prints.
        let bare = record.strip_prefix("record ").map(plain);
        let key = [Some(plain(record)), bare].into_iter().flatten().find(|k| read.get(k).is_some_and(|n| *n > 0));
        match key.and_then(|k| read.get_mut(&k)) {
            Some(left) => *left -= 1,
            None => out.push(record.clone()),
        }
    }
    out
}

/// A record with one word for each way to write that a value is not there.
fn plain(record: &str) -> String {
    let word = |w| if matches!(w, "undefined" | "null" | "None" | "nil" | "<nil>" | "\"\"" | "''") { "-" } else { w };
    record.trim().split(' ').map(word).collect::<Vec<_>>().join(" ")
}

/// Whether the harness prints at least one of these records as it is expected.
fn some_read(expected: &[String], said: &str) -> bool {
    said.lines().any(|l| l.starts_with("record ") && expected.iter().any(|e| plain(e) == plain(l) || plain(e) == plain(&l[7..])))
}

/// Why records that are missing may only be written in another way, where no record was ever seen as expected.
fn other_form(missing: &[String], said: &str) -> Option<String> {
    let first = missing.first()?;
    let printed = said.lines().find_map(|l| l.strip_prefix("record "))?;
    let short = |text: &str| crate::agent::markdown::visible(&text.chars().take(160).collect::<String>());
    Some(format!(
        "{OTHER_FORM}: it has `{}` and the harness prints `record {}`. Write both the same way, and give a valid file its `.records` too",
        short(first),
        short(printed)
    ))
}

/// Says when to stop: the person ended chennai, or another chennai asked for it.
struct Watch {
    flag: Arc<AtomicBool>,
    done: Arc<AtomicBool>,
    asked: Arc<std::sync::Mutex<Option<Ask>>>,
}

impl Watch {
    fn start(project: &Path, run: &Run, cancel: &Arc<AtomicBool>) -> Watch {
        let watch = Watch { flag: Arc::default(), done: Arc::default(), asked: Arc::default() };
        let (flag, done, asked) = (watch.flag.clone(), watch.done.clone(), watch.asked.clone());
        let (project, run, cancel) = (project.to_path_buf(), run.clone(), cancel.clone());
        std::thread::spawn(move || {
            while !done.load(Ordering::Relaxed) {
                let what = if cancel.load(Ordering::Relaxed) { Some(Ask::Pause) } else { store::asked(&project, &run) };
                if what.is_some() {
                    *asked.lock().unwrap_or_else(|e| e.into_inner()) = what;
                    flag.store(true, Ordering::Relaxed);
                    return;
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        });
        watch
    }

    fn asked(&self) -> Option<Ask> {
        *self.asked.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        self.done.store(true, Ordering::Relaxed);
    }
}

/// A new run of `target`, before anything is built.
pub fn begin(target: &Target, options: &Options) -> Run {
    let spec = &target.spec;
    let limits = spec.lower(options.limits);
    let seed = options.seed.unwrap_or_else(|| u64::from_str_radix(&random_hex()[..8], 16).unwrap_or(1));
    Run {
        schema: SCHEMA.into(),
        id: format!("{}-{}", chrono::Utc::now().format("%Y%m%d-%H%M%S"), &random_hex()[..4]),
        target: spec.name.clone(),
        language: spec.language.name().into(),
        about: spec.about.clone(),
        function: spec.function.clone(),
        file: spec.file.clone(),
        line: spec.line,
        started: now(),
        updated: now(),
        seed,
        budget: limits.seconds,
        written_by: target.writer.name().into(),
        ..Run::default()
    }
}

/// Make the run, or go on with it. What it found is in the result, and in `run.json` all along.
pub fn go(
    project: &Path,
    target: Target,
    mut run: Run,
    options: &Options,
    cancel: &Arc<AtomicBool>,
    tell: Tell<'_>,
) -> Result<Run, Refused> {
    let folder = store::run_folder(project, &run.target, &run.id);
    store::make(&folder)?;
    run.state = State::Building;
    run.ended_by.clear();
    let watch = Watch::start(project, &run, cancel);
    store::write_run(project, &run)?;
    let built = build(project, target, options, &watch.flag, &mut |what| tell(&run, what));
    let bench = match built {
        Ok(bench) => bench,
        Err(why) => {
            run.state = if watch.asked().is_some() { State::Stopped } else { State::Failed };
            run.ended_by = why.clone();
            run.updated = now();
            store::write_run(project, &run)?;
            return Err(why);
        }
    };
    let outcome = steps(&bench, &mut run, &folder, options, &watch, cancel, tell);
    let _ = remove(&bench.target.state.join("out"));
    run.updated = now();
    if let Err(why) = &outcome {
        run.state = State::Failed;
        run.ended_by = why.clone();
    }
    store::write_run(project, &run)?;
    tell(&run, "");
    outcome.map(|()| run)
}

fn steps(
    bench: &Bench,
    run: &mut Run,
    folder: &Path,
    options: &Options,
    watch: &Watch,
    cancel: &Arc<AtomicBool>,
    tell: Tell<'_>,
) -> Result<(), String> {
    let project = bench.project.as_path();
    run.image = bench.image.clone();
    for note in &bench.notes {
        if !run.notes.contains(note) {
            run.notes.push(note.clone());
        }
    }
    // What an earlier part of this run left to be judged.
    let mut candidates: Vec<Candidate> = Vec::new();
    for found in run.results.iter().filter(|r| r.verdict == Verdict::Candidate) {
        candidates.push(Candidate::again(found, folder));
    }
    run.results.retain(|r| r.verdict != Verdict::Candidate);
    let begun = !run.cases.is_empty();
    bench.start_ms.store(run.start_ms, Ordering::Relaxed);

    if !begun {
        run.state = State::Checking;
        store::write_run(project, run)?;
        tell(run, &format!("checking {} and {}", super::words::many(bench.seeds.len() as u64, "starting file"), super::words::many(bench.cases.len() as u64, "case")));
        candidates.extend(check(bench, run, folder, &watch.flag)?);
        if run.cases.iter().any(|c| c.control && c.failed.is_some()) {
            run.state = State::Done;
            run.ended_by = "a valid file was not read, so the harness or its generator is wrong, and nothing else was tried".into();
            // A valid file that ends the program is still worth a look.
            return Ok(());
        }
        store::write_run(project, run)?;
    }

    if watch.asked().is_none() && run.seconds < run.budget {
        mutate(bench, run, folder, options, &watch.flag, &mut candidates, tell)?;
    }
    if watch.asked().is_none() && !options.no_native && run.seconds < run.budget {
        native(bench, run, folder, &watch.flag, &mut candidates, tell)?;
    }
    let asked = watch.asked();
    if asked == Some(Ask::Pause) {
        run.results.extend(candidates.iter().map(Candidate::unjudged));
        run.state = State::Paused;
        run.ended_by = "it was paused".into();
        return Ok(());
    }
    run.state = State::Judging;
    store::write_run(project, run)?;
    if !candidates.is_empty() {
        tell(run, &format!("trying {} again in new processes", super::words::many(candidates.len() as u64, "failure")));
    }
    let judged = judge::judge(bench, run, folder, candidates, cancel)?;
    for found in judged {
        match run.results.iter_mut().find(|r| r.id == found.id) {
            Some(known) if known.verdict <= found.verdict => {}
            Some(known) => *known = found,
            None => run.results.push(found),
        }
    }
    // What is lost from a valid file comes before what is lost from a damaged one.
    let order = |f: &super::Found| (f.verdict, f.accepted == Some(false));
    run.results.sort_by(|a, b| (order(a), &a.signature).cmp(&(order(b), &b.signature)));
    let stopped = cancel.load(Ordering::Relaxed) || asked == Some(Ask::Stop);
    run.state = if stopped { State::Stopped } else { State::Done };
    run.ended_by = match (stopped, run.ended_by.as_str()) {
        (true, _) => "it was stopped".into(),
        (_, "") => "the time was up".into(),
        (_, why) => why.into(),
    };
    Ok(())
}

/// What a first look at a new target gave.
#[derive(Default)]
pub struct Tried {
    /// What keeps it from working.
    pub wrong: Option<String>,
    /// What its writer should look at again. It works all the same.
    pub doubts: Option<String>,
}

/// Whether the words for a case say that the reader loses something.
fn says_lost(about: &str) -> bool {
    let about = about.to_lowercase();
    ["dropped", "drops", "is lost", "are lost", "gets lost", "get lost", "loses", "without an error", "silently", "leaves out", "left out", "vanish"]
        .iter()
        .any(|w| about.contains(w))
}

/// The cases that tell of a loss and expect it, so that it is never reported.
fn expected_losses(inputs: &[Input], tried: &[Case]) -> Option<String> {
    let works = |name: &str| tried.iter().any(|c| c.name == name && !c.control && c.failed.is_none());
    let of: Vec<&Input> = inputs.iter().filter(|i| i.records.as_ref().is_some_and(|r| !r.is_empty()) && says_lost(&i.about) && works(&i.name)).collect();
    if of.is_empty() {
        return None;
    }
    let mut out = String::from(
        "It builds and its valid files are read. But these cases tell of a loss, and their `.records` are just what the reader gave back, so nothing is reported. \
         `.records` lists what the file says, and not what this code makes of it. Write there what a right reader gives back, with each value. \
         Where nothing is lost after all, correct `about`.",
    );
    for input in of.iter().take(12) {
        out.push_str(&format!("\n{}: {}", input.name, crate::agent::markdown::clip(&input.about, 400)));
    }
    Some(out)
}

/// Build a target and read its files once, for the one who wrote it. `Err` when it could not be found out
/// whether it works.
pub fn try_out(project: &Path, target: Target, options: &Options, cancel: &AtomicBool, tell: &mut dyn FnMut(&str)) -> Result<Tried, Refused> {
    let (log, state) = (target.state.join("build.log"), target.state.clone());
    let _ = std::fs::remove_file(&log);
    let mut run = begin(&target, options);
    let bench = match build(project, target, options, cancel, tell) {
        Ok(bench) => bench,
        Err(why) if cancel.load(Ordering::Relaxed) => return Err(why),
        // Without a log nothing was built, and another harness does not help.
        Err(why) => return if log.is_file() { Ok(Tried { wrong: Some(format!("{why}\n\n{}", text_at(&log))), doubts: None }) } else { Err(why) },
    };
    tell("reading its files");
    let folder = state.join("try");
    let checked = check(&bench, &mut run, &folder, cancel);
    let _ = remove(&folder);
    checked?;
    let mut wrong: Vec<String> = Vec::new();
    for case in run.cases.iter().filter(|c| c.control) {
        wrong.extend(case.failed.as_ref().map(|why| format!("The valid file {} fails: {why}", case.name)));
    }
    wrong.extend(run.notes.iter().filter(|n| n.contains(REFUSED) || n.contains(OTHER_FORM)).cloned());
    Ok(Tried { wrong: (!wrong.is_empty()).then(|| wrong.join("\n")), doubts: expected_losses(&bench.cases, &run.cases) })
}

const REFUSED: &str = "said to be valid and the reader refuses";
const OTHER_FORM: &str = "expects records in a form that the harness never prints";

/// The valid files and the cases, each once.
fn check(bench: &Bench, run: &mut Run, folder: &Path, cancel: &AtomicBool) -> Result<Vec<Candidate>, String> {
    let all: Vec<&Input> = bench.seeds.iter().chain(&bench.cases).collect();
    if all.is_empty() && bench.target.spec.input == "other" {
        // The test brings its own.
        return Ok(Vec::new());
    }
    if all.is_empty() {
        return Err("there is no file to start from. Put valid ones into seeds/ of the target".into());
    }
    let out = bench.out("check")?;
    let files: Vec<(String, String)> = all.iter().map(|i| (bench.inside(&i.path), i.given.clone())).collect();
    let mut ended: BTreeMap<u64, Ran> = BTreeMap::new();
    let step = bench.each(&files, 1, bench.limits.input_ms, 0, &out, cancel, &mut |ran| {
        ended.insert(ran.number, ran.clone());
    })?;
    if cancel.load(Ordering::Relaxed) {
        return Ok(Vec::new());
    }
    fail_of(&step)?;
    let mut candidates = Vec::new();
    // A harness that says `ok` for one file says by its silence that it did not read another.
    let (mut read, mut refused) = (0, Vec::new());
    let mut otherwise: Vec<(&str, String)> = Vec::new();
    let shown = all.iter().enumerate().any(|(number, input)| {
        let said = ended.get(&(number as u64)).map_or(String::new(), |ran| text_at(&out.join(format!("{}.stdout", ran.kept))));
        input.records.as_ref().is_some_and(|expected| some_read(expected, &said))
    });
    for (number, input) in all.iter().enumerate() {
        let Some(ran) = ended.get(&(number as u64)) else {
            return Err(format!("{} was not tried: {}", input.name, last_lines(&step.output, 5)));
        };
        let said = text_at(&out.join(format!("{}.stdout", ran.kept)));
        let mut missing = lost(input.records.as_ref(), &said);
        if !shown
            && !input.control
            && let Some(why) = other_form(&missing, &said)
        {
            otherwise.push((input.name.as_str(), why));
            missing.clear();
        }
        if input.control && said.lines().any(|l| l.trim() == "ok") {
            read += 1;
        } else if input.control && ran.kind.is_none() && ran.exit == "0" {
            let output = text_at(&out.join(format!("{}.output", ran.kept)));
            let why = output.lines().find_map(|l| l.strip_prefix("refused: ")).map(|w| format!(" ({w})"));
            refused.push(format!("{}{}", input.name, why.unwrap_or_default()));
        }
        let failed = match (&ran.kind, missing.is_empty()) {
            (Some(_), _) => Some(ran.summary.clone()),
            (None, false) => {
                let printed = said.lines().find(|l| l.starts_with("record ") && !input.records.iter().flatten().any(|e| l[7..].trim() == e));
                let printed = printed.map_or(String::new(), |l| format!(", and the harness prints `{}`", l.chars().take(200).collect::<String>()));
                Some(format!("{} records are missing, such as {}{printed}", missing.len(), missing[0]))
            }
            _ if input.control && ran.exit != "0" => Some(format!("the harness ended with status {}", ran.exit)),
            _ => None,
        };
        // The quickest valid file takes little more than the start of the program.
        if input.control || ran.kind.is_none() {
            run.start_ms = if number == 0 { ran.milliseconds } else { run.start_ms.min(ran.milliseconds) };
        }
        if input.control {
            run.usual_kb = run.usual_kb.max(ran.kilobytes);
        }
        if failed.is_some() && !input.control {
            let output = text_at(&out.join(format!("{}.output", ran.kept)));
            let origin = if bench.cases.iter().any(|c| c.name == input.name) { "the case" } else { "the file" };
            let bytes = store::read_back(&input.path, MOST_INPUT)?;
            let mut made = Candidate::new(folder, &bytes, &format!("{origin} {}: {}", input.name, input.about), ran, &output)?.named(&input.given);
            if ran.kind.is_none() {
                made.lose(missing, input.records.clone(), &said);
                made.accepted = input.accepted;
                let name = format!("lost_result|{}", input.name);
                made.ran.signature = input.signature.clone().unwrap_or(name);
            }
            candidates.push(made);
        }
        run.cases.push(Case {
            name: input.name.clone(),
            about: input.about.clone(),
            control: input.control,
            failed: failed.map(|f| crate::agent::markdown::visible(&f)),
        });
    }
    if (read > 0 || refused.iter().any(|r| r.contains(" ("))) && !refused.is_empty() {
        let some = crate::agent::markdown::visible(&refused.iter().take(8).cloned().collect::<Vec<_>>().join(", "));
        run.notes.push(format!("{} files are {REFUSED} them: {some}", refused.len()));
    }
    if let Some((name, why)) = otherwise.first() {
        let more = otherwise.len() - 1;
        let more = if more == 0 { String::new() } else { format!(" (and {more} more)") };
        run.notes.push(format!("{name}{more} {why}"));
    }
    bench.start_ms.store(run.start_ms, Ordering::Relaxed);
    run.executions += all.len() as u64;
    if !bench.seeds.iter().any(|s| s.control) {
        run.notes.push("no file is known to be valid, so most inputs may be refused early. Add valid files to seeds/ of the target".into());
    }
    Ok(candidates)
}

/// Why a step did not do what it was for.
fn fail_of(step: &Step) -> Result<(), String> {
    match (&step.error, &step.ended) {
        (Some(why), _) => Err(format!("the program was not run: {}", crate::agent::markdown::visible(why))),
        (_, Ended::Disk(why)) => Err(why.clone()),
        (_, Ended::Exit(Some(137)) | Ended::Exit(None)) if step.end.is_none() => Err("the container ran out of memory".into()),
        (_, Ended::Exit(Some(code))) if step.end.is_none() => {
            Err(format!("the container ended with status {code}: {}", last_lines(&step.output, 5)))
        }
        _ => Ok(()),
    }
}

/// The mutator of chennai, which gives the same inputs for the same seed.
fn mutate(
    bench: &Bench,
    run: &mut Run,
    folder: &Path,
    options: &Options,
    cancel: &AtomicBool,
    candidates: &mut Vec<Candidate>,
    tell: Tell<'_>,
) -> Result<(), String> {
    let spec = &bench.target.spec;
    if spec.input == "other" {
        run.notes.push("the fuzz test takes more than one value, so only its own fuzzer was used".into());
        return Ok(());
    }
    let has_native = !options.no_native && has_native(bench);
    let native = if languages::driver(spec.language).is_some() { DRIVER_PART } else { NATIVE_PART };
    let part = if has_native { (run.budget as f64 * (1.0 - native)) as u64 } else { run.budget };
    let left = part.saturating_sub(run.seconds);
    if left == 0 {
        return Ok(());
    }
    run.state = State::Running;
    store::write_run(&bench.project, run)?;
    tell(run, "trying changed inputs");
    let out = bench.out("mutate")?;
    let mut plan = bench.plan("mutate");
    bench.bases(&mut plan);
    plan.set("seed", run.seed).set("from", run.next).set("seconds", left).set("usual_kb", run.usual_kb);
    let (before, spent) = (run.executions, run.seconds);
    let start = Instant::now();
    let mut wrote = Instant::now();
    let mut wrong = None;
    let mut kept = container::size(&folder.join("inputs"));
    let (mut unstable, known) = (run.unstable, run.unstable);
    let (run_now, project) = (&mut *run, bench.project.as_path());
    let step = bench.step(&plan, &out, Duration::from_secs(left + 60), cancel, &mut |said| match said {
        Said::Found(ran) => {
            // Taken now, so that it is not lost when chennai ends.
            let bytes = store::read_back(&out.join(&ran.kept), MOST_INPUT);
            let output = text_at(&out.join(format!("{}.output", ran.kept)));
            kept += bytes.as_ref().map_or(0, |b| b.len() as u64);
            if kept > bench.limits.corpus_mb << 20 {
                return;
            }
            let origin = format!("changed input {} of seed {}", ran.number, run_now.seed);
            match bytes.and_then(|b| Candidate::new(folder, &b, &origin, &ran, &output)) {
                Ok(candidate) => {
                    let base = chennai_fuzz::mutate::base_of(bench.seeds.len(), run_now.seed, ran.number);
                    candidates.push(candidate.named(bench.seeds.get(base).map_or("", |s| &s.given)));
                }
                Err(why) => wrong = Some(why),
            }
        }
        Said::At { next, done, unstable: failed, .. } => {
            (run_now.next, run_now.executions) = (next, before + done);
            run_now.seconds = (spent + start.elapsed().as_secs()).min(part);
            unstable = known + failed;
            if wrote.elapsed() > Duration::from_millis(1500) {
                wrote = Instant::now();
                run_now.updated = now();
                let _ = store::write_run(project, run_now);
                tell(run_now, &format!("{} inputs tried, {} failures to judge", run_now.executions, candidates.len()));
            }
        }
        _ => {}
    })?;
    run.unstable = unstable;
    run.seconds = (spent + start.elapsed().as_secs()).min(part);
    if let Some(why) = wrong {
        run.notes.push(format!("an input that failed could not be kept: {why}"));
    }
    if cancel.load(Ordering::Relaxed) {
        return Ok(());
    }
    fail_of(&step)?;
    match step.end.as_deref() {
        Some("failures") => {
            run.ended_by = "so many different failures were found that the run ended early".into();
            run.seconds = run.budget;
        }
        Some("inputs") => run.ended_by = "every input was tried".into(),
        _ => {}
    }
    Ok(())
}

/// Whether there is a fuzzer that sees which code an input reaches.
fn has_native(bench: &Bench) -> bool {
    let language = bench.target.spec.language;
    language == Language::Javascript || languages::driver(language).is_some() || bench.work.join("bin/native").is_file()
}

/// The fuzzer that the image or the project has, which chooses inputs by the code that they reach.
fn native(
    bench: &Bench,
    run: &mut Run,
    folder: &Path,
    cancel: &AtomicBool,
    candidates: &mut Vec<Candidate>,
    tell: Tell<'_>,
) -> Result<(), String> {
    let spec = &bench.target.spec;
    if !has_native(bench) {
        return Ok(());
    }
    let (go, node) = (spec.language == Language::Go, spec.language == Language::Javascript);
    let left = run.budget.saturating_sub(run.seconds).max(1);
    run.state = State::Running;
    let searched = languages::search_command(spec, bench.limits.memory_mb);
    let title = languages::driver(spec.language).map(|d| format!("the coverage of {}", d.title));
    let name = match &title {
        Some(title) => title.as_str(),
        None if go => "go test -fuzz",
        None if node => "the coverage of Node",
        None => "libFuzzer",
    };
    store::write_run(&bench.project, run)?;
    tell(run, &format!("{name} looks for inputs that reach new code"));
    let out = bench.out("native")?;
    for (number, seed) in bench.seeds.iter().enumerate() {
        let bytes = store::read_back(&seed.path, MOST_INPUT)?;
        let bytes = if go { go_corpus(&bytes, &spec.input) } else { bytes };
        let name = if node && !seed.given.is_empty() { format!("s{number}~{}", seed.given) } else { format!("s{number}") };
        write(&out.join("corpus").join(name), bytes)?;
    }
    std::fs::create_dir_all(out.join("failed")).map_err(|e| e.to_string())?;
    let script = if let Some(command) = &searched {
        // The helper changes the inputs, and the driver says which code each of them reached.
        let mut plan = bench.plan_of("search", command);
        bench.bases(&mut plan);
        plan.set("seconds", left).set("seed", run.seed).set("words", format!("/work/src/{}", spec.directory));
        plan.all("word_ending", languages::driver(spec.language).map_or(&[][..], |d| d.endings));
        write(&out.join("plan"), plan.text())?;
        format!("exec {} /out/plan 2>&1\n", container::HELPER)
    } else if go {
        let test = &spec.existing;
        format!(
            "mkdir -p /tmp/inputs /tmp/cache\ncp /out/corpus/* /tmp/inputs/ 2> /dev/null || true\ncd '/work/src/{}'\n\
             end=$(($(date +%s) + {left}))\nround=0\n\
             while [ $round -lt 20 ] && [ $(date +%s) -lt $end ]; do\n  round=$((round+1))\n  \
             /work/bin/native -test.run='^$' -test.fuzz='^{test}$' -test.fuzztime=$((end - $(date +%s)))s \
             -test.fuzzminimizetime=5s -test.parallel=2 -test.fuzzcachedir=/tmp/cache 2>&1 && break\n  \
             for f in /tmp/inputs/*; do\n    n=$(basename \"$f\")\n    \
             if [ ! -e \"/out/corpus/$n\" ]; then mv \"$f\" /out/failed/; fi\n  done\ndone\n",
            spec.directory
        )
    } else if node {
        // It ends when an input hangs or takes all memory, and that input is then the one in /tmp.
        let driver = templates::node(bench.limits.memory_mb).join(" ");
        format!(
            "end=$(($(date +%s) + {left}))\nround=0\nexport CHENNAI_INPUT_MS={} CHENNAI_ENDING='{ending}'\n\
             while [ $round -lt 60 ] && [ $(date +%s) -lt $end ]; do\n  round=$((round+1))\n  rm -rf /tmp/input\n  \
             {driver} '{}' --search /out/corpus /out/failed $((end - $(date +%s))) $(({} + round)) 2>&1 && break\n  \
             for f in /tmp/input/*; do if [ -f \"$f\" ]; then cp \"$f\" \"/out/failed/h$round~$(basename \"$f\")\"; fi; done\ndone\n",
            bench.limits.input_ms,
            templates::javascript_harness(spec),
            run.seed & 0x7fff_ffff,
            ending = spec.run.ending,
        )
    } else {
        format!(
            "mkdir -p /tmp/found\n/work/bin/native -fork=1 -ignore_crashes=1 -ignore_timeouts=1 -ignore_ooms=1 -seed={} \
             -max_total_time={left} -timeout={} -rss_limit_mb={} -artifact_prefix=/out/failed/ /tmp/found /out/corpus 2>&1 || true\n",
            run.seed.max(1) & 0x7fff_ffff,
            (bench.limits.input_ms / 1000).max(1),
            bench.limits.memory_mb / 2,
        )
    };
    write(&out.join("native.sh"), script)?;
    let mut did = Native { name: name.into(), ..Native::default() };
    // Each process counts from zero, and there is more than one where it ended early.
    let (mut counted, mut last) = (0, 0);
    let (start, spent, before) = (Instant::now(), run.seconds, run.native.clone().unwrap_or_default());
    let mut wrote = Instant::now();
    let (run_now, project) = (&mut *run, bench.project.as_path());
    let purpose = Purpose::Native { script: "/out/native.sh".into() };
    let (ended, output) = bench.container(&out).run(&purpose, Duration::from_secs(left + 60), cancel, |line| {
        if let Some((executions, coverage)) = native_line(line, go) {
            if executions < last {
                counted += last;
            }
            last = executions;
            did.executions = did.executions.max(counted + executions);
            did.coverage = coverage.or(did.coverage.take());
        }
        if wrote.elapsed() > Duration::from_millis(1500) {
            wrote = Instant::now();
            run_now.seconds = (spent + start.elapsed().as_secs()).min(run_now.budget);
            run_now.native = Some(Native { executions: before.executions + did.executions, ..did.clone() });
            run_now.updated = now();
            let _ = store::write_run(project, run_now);
            tell(run_now, &format!("{name}: {} inputs tried", did.executions));
        }
    })?;
    did.seconds = before.seconds + start.elapsed().as_secs();
    did.executions += before.executions;
    run.seconds = (spent + start.elapsed().as_secs()).min(run.budget);
    if let Ended::Disk(why) = ended {
        return Err(why);
    }
    let failed = store::files(&out.join("failed"))?;
    // It ends at once when one of the first inputs fails, and has counted none then.
    if did.executions == before.executions && failed.is_empty() && !cancel.load(Ordering::Relaxed) {
        run.notes.push(format!("{name} did not start: {}", last_lines(&output, 3)));
        return Ok(());
    }
    if !failed.is_empty() && run.seconds + 2 < run.budget && !cancel.load(Ordering::Relaxed) {
        run.ended_by = format!("{name} found failures so quickly that the run ended early");
    }
    run.native = Some(did);
    for (name, _) in failed.into_iter().take(60) {
        let Ok(bytes) = store::read_back(&out.join("failed").join(&name), MOST_INPUT) else { continue };
        let bytes = match spec.input.as_str() {
            "other" => Some(bytes),
            _ if go => existing::go_value(&String::from_utf8_lossy(&bytes)),
            _ => Some(bytes),
        };
        if let Some(bytes) = bytes {
            // What it is comes out when it is judged.
            let unknown = Ran { kept: String::new(), ..Ran::default() };
            candidates.push(Candidate::new(folder, &bytes, &format!("{} of {}", "an input", run.native.as_ref().map_or("", |n| &n.name)), &unknown, "")?.named(&if node || searched.is_some() { seen_name(&name) } else { String::new() }));
        }
    }
    Ok(())
}

fn go_corpus(bytes: &[u8], input: &str) -> Vec<u8> {
    let kind = match input {
        "bytes" => "[]byte",
        "string" => "string",
        _ => return bytes.to_vec(),
    };
    let inner: String = bytes.iter().map(|b| format!("\\x{b:02x}")).collect();
    format!("go test fuzz v1\n{kind}(\"{inner}\")\n").into_bytes()
}

/// The executions and the coverage that a line of a fuzzer tells.
pub fn native_line(line: &str, go: bool) -> Option<(u64, Option<String>)> {
    let digits = |text: &str| text.chars().take_while(char::is_ascii_digit).collect::<String>();
    if go {
        let after = line.split("execs: ").nth(1).filter(|_| line.starts_with("fuzz: elapsed"))?;
        let inputs = line.split("(total: ").nth(1).map(digits);
        return Some((digits(after).parse().ok()?, inputs.map(|n| format!("{n} inputs that each reach code of their own"))));
    }
    let executions = digits(line.strip_prefix('#')?).parse().ok()?;
    let edges = line.split("cov: ").nth(1).map(digits).filter(|n| !n.is_empty());
    Some((executions, edges.map(|n| format!("{n} places in the code were reached"))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_record_in_another_form_is_not_a_lost_one() {
        let expected = vec!["gem 1.2.3".to_string()];
        let json = "record {\"name\":\"gem\",\"version\":\"1.2.3\"}\nok\n";
        let missing = lost(Some(&expected), json);
        assert_eq!(missing, expected);
        assert!(!some_read(&expected, json));
        let why = other_form(&missing, json).expect("the forms differ");
        assert!(why.contains("gem 1.2.3") && why.contains("record {"), "{why}");
        // Nothing was printed, so the record is gone in every form.
        assert_eq!(other_form(&missing, "ok\n"), None);
        assert_eq!(other_form(&[], json), None);
        assert!(some_read(&expected, "record gem 1.2.3\nok\n"));
    }

    #[test]
    fn a_reader_gets_the_name_of_its_file() {
        for (name, seen) in [
            ("meson.build", "meson.build"),
            ("sample-9-Gemfile.lock", "Gemfile.lock"),
            ("sample-x.json", "sample-x.json"),
            ("blank-line~meson.build", "meson.build"),
            ("h3~package-lock.json", "package-lock.json"),
            ("a~..", ""),
            ("a~", ""),
            ("a b", ""),
            ("a~b/c", ""),
            ("", ""),
        ] {
            assert_eq!(seen_name(name), seen, "{name}");
        }
        let spec = |case: &str| Spec::read(&format!("name = \"a\"\nlanguage = \"javascript\"\nfile = \"a.js\"\n[[case]]\nfile = \"{case}\"\nabout = \"b\"\n"));
        for case in ["one", "blank-line~meson.build", "a~.gitmodules"] {
            assert!(spec(case).is_ok(), "{case}");
        }
        for case in ["", "~a", "a~", "a~..", "a~b/c", "a~b~c", "../a", "a b"] {
            assert!(spec(case).is_err(), "{case}");
        }
    }

    #[test]
    fn a_value_that_is_not_there_may_be_written_in_several_ways() {
        let expected = Some(vec!["app undefined null x".to_string()]);
        assert!(lost(expected.as_ref(), "record app - - x\nok\n").is_empty());
        assert_eq!(lost(expected.as_ref(), "record app 1.0 - x\nok\n").len(), 1);
        assert_eq!(lost(Some(&vec!["app 2.1.0".into()]), "record app -\nok\n").len(), 1);
    }

    #[test]
    fn a_record_may_repeat_the_word_of_the_harness() {
        let whole = vec!["record gem 1.2.3".to_string(), "record gem 1.2.3".to_string()];
        assert_eq!(lost(Some(&whole), "record gem 1.2.3\nrecord gem 1.2.3\nok\n"), Vec::<String>::new());
        assert_eq!(lost(Some(&whole), "record gem 1.2.3\nok\n").len(), 1);
        assert!(some_read(&whole, "record gem 1.2.3\nok\n"));
        // A record can begin with the word itself.
        assert!(lost(Some(&vec!["record label".into()]), "record record label\nok\n").is_empty());
    }

    #[test]
    fn a_case_that_expects_the_loss_it_tells_of_is_asked_about() {
        let case = |name: &str, about: &str, records: Option<Vec<String>>| Input {
            about: about.into(),
            name: name.into(),
            control: false,
            path: PathBuf::new(),
            records,
            accepted: None,
            signature: None,
            given: String::new(),
        };
        let tried = |name: &str, failed: Option<String>| Case { name: name.into(), about: String::new(), control: false, failed };
        let some = || Some(vec!["a".to_string()]);
        let inputs = [
            case("blank", "the gems after it are dropped without an error", some()),
            case("caps", "the version is lost", some()),
            case("plain", "a long name", some()),
            case("bare", "the rest is dropped", None),
        ];
        let all = [tried("blank", None), tried("caps", Some("1 records are missing".into())), tried("plain", None), tried("bare", None)];
        let said = expected_losses(&inputs, &all).unwrap();
        assert!(said.contains("blank: ") && !said.contains("caps: ") && !said.contains("plain: ") && !said.contains("bare: "), "{said}");
        assert_eq!(expected_losses(&inputs[1..], &all), None);
    }
}
