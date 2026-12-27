//! Atom CLI discovery and generation — the counterpart to [`super::generator`] for the `atom` tool.
//!
//! The `atom` CLI (from [`@appthreat/atom`](https://github.com/AppThreat/atom)) creates `.atom`
//! files with dependency tracking and data-flow information.  When no `.atom` file exists for a
//! project, chennai can offer to generate one on the fly: first producing a CycloneDX SBOM (via
//! cdxgen) and then passing it through the atom CLI with `--with-data-deps`.
//!
//! # Lookup order for the atom binary
//!
//! 1. `ATOM_CMD` environment variable
//! 2. `atom` on `PATH`
//!
//! # Auto-install
//!
//! When the tools are missing but `npm` is available, chennai can install all three packages
//! globally with a single `npm install -g --ignore-scripts` invocation.

use crate::shared::places;
use crate::shared::programs::RealPath;
use crate::shared::programs;
use crate::shared::run::{self, Errors, Launch, Tool};
use crate::shared::sandbox;
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

/// Filename used for the generated atom file.
pub const ATOM_FILENAME: &str = "app.atom";

/// Detect a source language from well-known marker files in `source_dir`, using a
/// priority-ordered waterfall (first match wins), modelled after cdxgen's `createXBom`.
///
/// Only languages with a dedicated atom CLI frontend are returned:
///
/// | Marker file(s)                              | Language tag |
/// |---------------------------------------------|--------------|
/// | `tsconfig.json` / `tslint.json`             | `ts`         |
/// | `package.json` / `yarn.lock` / `rush.json`  | `js`         |
/// | `Pipfile` / `poetry.lock` / `setup.py` / `pyproject.toml` / `*requirements*.txt` | `py` |
/// | `pom.xml` / `build.gradle` / `build.gradle.kts` / `gradle.lockfile` | `java` |
/// | `build.sbt` / `build.sc`                    | `scala`      |
/// | `composer.json` / `composer.lock`           | `php`        |
/// | `Gemfile` / `Gemfile.lock`                  | `rb`         |
/// | `CMakeLists.txt` / `CMakeCache.txt` / `configure` / `meson.build` | `cpp` |
///
/// Returns `None` when no marker is found.
pub fn detect_language(source_dir: &Path) -> Option<&'static str> {
    // TypeScript markers (checked before plain JS because tsconfig.json
    // co-exists with package.json in TypeScript projects).
    if has_any(source_dir, &["tsconfig.json", "tslint.json"]) {
        return Some("ts");
    }
    // JavaScript / Node.js
    if has_any(source_dir, &["package.json", "yarn.lock", "rush.json", "pnpm-lock.yaml"]) {
        return Some("js");
    }
    // Python (pipenv / poetry / pyproject / setup.py / requirements.txt)
    if has_any(source_dir, &["Pipfile", "poetry.lock", "setup.py", "pyproject.toml"]) {
        return Some("py");
    }
    if has_glob(source_dir, "*requirements*.txt") {
        return Some("py");
    }
    // Java (Maven / Gradle)
    if has_any(source_dir, &["pom.xml", "build.gradle", "build.gradle.kts", "gradle.lockfile", "settings.gradle"]) {
        return Some("java");
    }
    // Scala (SBT / Mill)
    if has_any(source_dir, &["build.sbt", "build.sc"]) {
        return Some("scala");
    }
    // PHP
    if has_any(source_dir, &["composer.json", "composer.lock"]) {
        return Some("php");
    }
    // Ruby
    if has_any(source_dir, &["Gemfile", "Gemfile.lock"]) {
        return Some("rb");
    }
    // C / C++
    if has_any(source_dir, &["CMakeLists.txt", "CMakeCache.txt", "configure", "meson.build", "conanfile.txt"]) {
        return Some("cpp");
    }

    None
}

/// The language to give atom for `source_dir`: the one that its build files name, or else the one of
/// most of its source files. atom refuses `all`, which stands for a project that has neither.
pub fn language_for(source_dir: &Path) -> &'static str {
    detect_language(source_dir).or_else(|| crate::scan::main_language(source_dir)).unwrap_or("all")
}

/// Return `true` when at least one of the `names` exists as a file in `dir`.
fn has_any(dir: &Path, names: &[&str]) -> bool {
    names.iter().any(|n| dir.join(n).exists())
}

/// Return `true` when a file matching the simple glob `pattern` exists in `dir`.
///
/// The pattern may contain `*` as a wildcard that matches any sequence of characters
/// (e.g. `*requirements*.txt` matches `requirements.txt` and `dev-requirements.txt`).
fn has_glob(dir: &Path, pattern: &str) -> bool {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return false,
    };
    // Split on `*` to isolate the literal parts.  Empty strings appear when the
    // pattern starts or ends with `*`, or when there are consecutive `*`s.
    let parts: Vec<&str> = pattern.split('*').collect();
    let prefixes_first = !pattern.starts_with('*');
    let suffixes_last = !pattern.ends_with('*');

    'next_entry: for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(name) = fname.to_str() else {
            continue;
        };
        // When the pattern does NOT start with `*`, the first literal must be a prefix.
        if prefixes_first && !name.starts_with(parts[0]) {
            continue;
        }
        // When the pattern does NOT end with `*`, the last literal must be a suffix.
        if suffixes_last && !name.ends_with(parts[parts.len() - 1]) {
            continue;
        }
        // Every non-empty literal part must appear in order inside the name.
        let non_empty: Vec<&str> = parts.iter().filter(|s| !s.is_empty()).copied().collect();
        let mut pos = 0usize;
        for literal in &non_empty {
            let Some(found) = name[pos..].find(literal) else {
                continue 'next_entry;
            };
            pos += found + literal.len();
        }
        return true;
    }
    false
}

// ---------------------------------------------------------------------------
// Discovery
// ---------------------------------------------------------------------------

/// Locate the `atom` CLI binary.
///
/// Checks, in order:
/// 1. `ATOM_CMD` environment variable
/// 2. `atom` on `PATH`
pub fn find_atom() -> Result<PathBuf, String> {
    if let Some(path) = programs::given("ATOM_CMD").or_else(|| programs::on_path("atom")) {
        return Ok(path);
    }

    Err(
        "atom CLI not found. Install it with: npm install -g @appthreat/atom@^4.0.13 @appthreat/atom-parsetools"
            .to_string(),
    )
}

/// Check whether `npm` is available on PATH.
pub fn find_npm() -> Option<PathBuf> {
    programs::on_path("npm")
}

// ---------------------------------------------------------------------------
// Auto-install
// ---------------------------------------------------------------------------

/// Automatically install the required npm packages globally.
///
/// Runs `npm install -g --ignore-scripts @cdxgen/cdxgen @appthreat/atom@^4.0.13
/// @appthreat/atom-parsetools`, and then the package of the sandbox engine for this machine. The
/// sandbox is optional, so chennai is set up without it when npm cannot install that one.
pub fn auto_install_npm() -> Result<(), String> {
    let npm = find_npm().ok_or_else(|| "npm not found on PATH".to_string())?;
    let install = |packages: &[&str]| {
        let status = Launch::new(Tool::Npm, &npm)
            .args(["install", "-g", "--ignore-scripts"])
            .args(packages)
            .stdout(std::process::Stdio::inherit())
            .stderr(Errors::Inherit)
            .status()
            .map_err(|e| format!("failed to run npm: {e}"))?;
        if status.success() { Ok(()) } else { Err(format!("npm install exited with {status}")) }
    };
    install(&["@cdxgen/cdxgen", "@appthreat/atom@^4.0.13", "@appthreat/atom-parsetools"])?;
    if let Some(engine) = crate::shared::sandbox::package_to_install() {
        match install(&[&engine]) {
            Ok(()) => crate::shared::sandbox::make_startable(),
            Err(why) => crate::shared::sandbox::say(
                "no engine",
                &format!("{engine} was not installed ({why}); `--sandbox` needs it, and everything else works without"),
            ),
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Atom generation
// ---------------------------------------------------------------------------

/// Where to open the atom that was just made at `atom`. When the sandbox refused something meanwhile,
/// the atom moves to the temp folder of this run, so that no later run takes it for a whole one.
pub fn unless_refused(atom: PathBuf) -> Result<PathBuf, String> {
    if sandbox::refusals().is_empty() {
        return Ok(atom);
    }
    let folder = run::temp_dir("atom").map_err(|e| format!("no folder for the atom: {e}"))?.keep();
    let moved = folder.join(ATOM_FILENAME);
    for (from, to) in [(left_out_path(&atom), left_out_path(&moved)), (atom, moved.clone())] {
        if from.is_file() {
            std::fs::copy(&from, &to).map_err(|e| format!("{}: {e}", to.display()))?;
            std::fs::remove_file(&from).map_err(|e| format!("{}: {e}", from.display()))?;
        }
    }
    Ok(moved)
}

/// Generate an atom file for the given source directory using the atom CLI.
///
/// The atom is generated with `--with-data-deps` to include data-flow information.
/// You **must** supply a `language` tag (e.g. `"js"`, `"py"`, `"java"`) — without it
/// the atom CLI refuses to run.  Use [`super::detect_language`] to auto-detect, or
/// pass `"all"` to let the atom CLI probe the source tree.
///
/// Returns the path to the generated `.atom` file.
///
/// # Arguments
/// * `source_dir` — The project source directory to analyse
/// * `output_path` — The desired path for the output `.atom` file
/// * `language` — Source language identifier (e.g. `"js"`, `"py"`, `"all"`)
/// * `reports` — The reports folder of the project, where its BOM is looked for first
pub fn generate_atom(source_dir: &Path, output_path: &Path, language: &str, reports: &Path) -> Result<PathBuf, String> {
    let atom_bin = find_atom()?;

    // In a sandbox atom is not given the project itself to write to, so an atom that belongs in its
    // root is made elsewhere and copied there.
    let absolute = |p: &Path| std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf());
    if sandbox::mode() != sandbox::Mode::Off
        && output_path.parent().is_some_and(|parent| absolute(source_dir).starts_with(absolute(parent)))
    {
        let work = run::temp_dir("atom").map_err(|e| format!("no folder for atom: {e}"))?;
        let staged = work.path().join(ATOM_FILENAME);
        let made = generate_atom(source_dir, &staged, language, reports);
        // The report of what was left out is there also when no atom is.
        for (from, to) in [(left_out_path(&staged), left_out_path(output_path)), (staged, output_path.to_path_buf())] {
            if from.symlink_metadata().is_ok_and(|m| m.is_file()) {
                run::copy_over(&from, &to).map_err(|e| format!("{}: {e}", to.display()))?;
            }
        }
        return made.map(|_| output_path.to_path_buf());
    }

    let _slot = crate::shared::slots::analyzer()?;

    // Ensure the parent directory exists.
    if let Some(parent) = output_path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create output dir {}: {e}", parent.display()))?;
    }

    // The SBOM tells atom which package a JavaScript or Python module comes from.
    let bom = super::uses::bom_for(source_dir, reports);
    // The npm launcher of atom names a php-parse that its packages do not hold, which gives an
    // atom without code. The one of atom-parsetools works.
    let parser = (language == "php" && crate::shared::environment::var_os("PHP_PARSER_BIN").is_none())
        .then(|| php_parser(&crate::shared::environment::var_os("PATH").unwrap_or_default(), source_dir))
        .flatten();
    let place = places::open(source_dir)?;
    // The sandbox can only grant what is there.
    let _ = std::fs::create_dir(&place.state);
    let cache = cache_dir(source_dir, language);
    // The number of files that atom dropped, and of all that it left out.
    let run = |mut command: Launch, output: &Path| -> Result<(usize, usize), String> {
        let report = left_out_path(output);
        for old in [output, &report] {
            if old.symlink_metadata().is_ok() {
                std::fs::remove_file(old).map_err(|e| format!("{}: {e}", old.display()))?;
            }
        }
        // atom keeps its caches below the state root.
        command.reads(source_dir).writes(&place.state);
        if let Some(parent) = output.parent() {
            command.writes(parent);
        }
        if let Some(bom) = &bom {
            command.arg("--bom-file").arg(bom).reads(bom);
        }
        if let Some(parser) = &parser {
            command.env("PHP_PARSER_BIN", parser);
        }
        // atom would start sbt or Maven, which run code that the project names and use the network.
        command.arg("--no-build-tools");
        match &cache {
            Some(cache) => {
                command.arg("--cache-dir").arg(cache);
            }
            // The other frontends write their caches into the project, wherever they are told.
            None if place.moved() => {
                command.arg("--no-ast-cache");
            }
            None => {}
        }
        command.args(["--with-data-deps", "--language", language, "--parse-report"]).arg(&report);
        command.unfinished(output).unfinished(&report);
        command.arg("--output").arg(output).arg(source_dir);
        let (status, cause) = watched(command)?;
        if !status.success() {
            return Err(format!("atom stopped with {status}{}", cause.map(|c| format!(": {c}")).unwrap_or_default()));
        }
        if !output.is_file() {
            return Err(format!("atom ended without writing {}", output.display()));
        }
        let left = left_out(output);
        Ok((left.values().filter(|why| why.dropped).count(), left.len()))
    };
    let first = run(Launch::new(Tool::Atom, &atom_bin), output_path);
    // The native program of atom can fail where the same version on the JVM does not. Both come with
    // the npm package.
    if first.as_ref().map_or(true, |(dropped, _)| *dropped > 0)
        && let Some(jvm) = jvm_atom(&atom_bin, source_dir)
    {
        match &first {
            Ok((_, n)) => crate::shared::remark(&format!("[atom] {n} file(s) were left out. Trying the Java version of atom...")),
            Err(e) => crate::shared::remark(&format!("[atom] {e}. Trying the Java version of atom...")),
        }
        // A folder of its own, because any `*.atom` beside the output is taken for a finished one.
        let folder = run::temp_dir_beside(output_path.parent().unwrap_or(Path::new(".")))
            .map_err(|e| format!("no folder for the Java version of atom: {e}"))?;
        let other = folder.path().join(ATOM_FILENAME);
        let second = run(jvm, &other);
        let better = match (&first, &second) {
            (Err(_), Ok(_)) => true,
            (Ok((_, before)), Ok((_, after))) => after < before,
            _ => false,
        };
        if better {
            for (from, to) in [(left_out_path(&other), left_out_path(output_path)), (other, output_path.to_path_buf())] {
                std::fs::rename(&from, &to).map_err(|e| format!("{}: {e}", to.display()))?;
            }
            return Ok(output_path.to_path_buf());
        }
    }
    if let Err(e) = first {
        // What a failed run wrote is not a whole atom.
        let _ = std::fs::remove_file(output_path);
        return Err(e);
    }

    // Give the JVM a moment to flush the atom file to disk.
    std::thread::sleep(std::time::Duration::from_millis(500));

    Ok(output_path.to_path_buf())
}

/// The folder for atom's cache, for the frontends that write it where `--cache-dir` says. The
/// JavaScript, TypeScript and Ruby frontends write to `.chen` of the project whatever it says.
fn cache_dir(source_dir: &Path, language: &str) -> Option<PathBuf> {
    if !matches!(language, "py" | "python" | "php" | "c" | "cpp") {
        return None;
    }
    let source_dir = std::path::absolute(source_dir).ok()?;
    crate::session::layout::ignore(&source_dir);
    let chen = places::state(&source_dir);
    let cache = places::cache(&source_dir);
    // atom uses the folder only when its parent is there, and nothing is to be written through a link.
    let linked = |p: &Path| p.symlink_metadata().is_ok_and(|m| m.file_type().is_symlink());
    (chen.is_dir() && !linked(&chen) && !linked(&cache)).then_some(cache)
}

/// Run a program, pass its messages on, and return the line that names what went wrong.
fn watched(mut command: Launch) -> Result<(std::process::ExitStatus, Option<String>), String> {
    let mut child = command
        // Stdout belongs to the JSON document of a run.
        .stdout(crate::shared::messages())
        .stderr(Errors::Piped)
        .spawn()
        .map_err(|e| format!("atom did not start: {e}"))?;
    let mut errors = BufReader::new(child.take_stderr().ok_or("atom has no output")?);
    let (mut line, mut cause) = (Vec::new(), None);
    while matches!(errors.read_until(b'\n', &mut line), Ok(n) if n > 0) {
        let text = String::from_utf8_lossy(&line);
        let text = text.trim();
        if cause.is_none() && !text.starts_with("WARNING") && !text.starts_with("at ") && crate::shared::names_an_error(text) {
            cause = Some(text.trim_start_matches("Exception in thread \"main\" ").chars().take(200).collect());
        }
        if !crate::shared::screen_in_use() {
            let _ = std::io::stderr().write_all(&line);
        }
        line.clear();
    }
    let status = child.wait().map_err(|e| format!("atom did not end: {e}"))?;
    Ok((status, cause))
}

/// Why atom left a file out.
pub struct LeftOut {
    /// atom read the code and could not use it. Otherwise the code could not be parsed.
    dropped: bool,
    pub why: String,
}

/// Where atom writes which files it left out of the atom at `output`.
pub fn left_out_path(output: &Path) -> PathBuf {
    output.with_extension("parse.json")
}

/// The files that atom left out of the atom at `output`.
pub fn left_out(output: &Path) -> BTreeMap<String, LeftOut> {
    let text = std::fs::read_to_string(left_out_path(output)).unwrap_or_default();
    let report: Value = serde_json::from_str(&text).unwrap_or_default();
    let records = report["records"].as_array().into_iter().flatten();
    records
        .filter_map(|r| {
            let outcome = r["outcome"].as_str()?;
            let why = r["message"].as_str().unwrap_or("no reason is given").to_string();
            let left = LeftOut { dropped: outcome == "dropped", why };
            // Of a partial file, the rest is in the atom.
            (outcome != "partial").then(|| Some((r["file"].as_str()?.to_string(), left)))?
        })
        .collect()
}

/// How many files the atom at `output` holds only a part of, because of errors in the code or in reading
/// it, with one of them and the reason.
pub fn read_in_part(output: &Path) -> Option<(usize, String, String)> {
    let text = std::fs::read_to_string(left_out_path(output)).ok()?;
    let report: Value = serde_json::from_str(&text).ok()?;
    let mut files = BTreeMap::new();
    for r in report["records"].as_array()?.iter().filter(|r| r["outcome"] == "partial") {
        files.insert(r["file"].as_str()?, r["message"].as_str().unwrap_or("no reason is given"));
    }
    // A reason with a line says more than one about macros.
    let (file, why) = files.iter().find(|(_, why)| why.contains("line")).or_else(|| files.iter().next())?;
    Some((files.len(), file.to_string(), why.to_string()))
}

/// The command for the Java version of atom that npm installs beside the native one at `atom`.
fn jvm_atom(atom: &Path, project: &Path) -> Option<Launch> {
    let project = project.real_path().ok()?;
    let real = atom.real_path().ok()?;
    let packages = [
        // The launcher is .../@appthreat/atom/index.js, and .../node_modules/.bin/atom.cmd or
        // .../atom.cmd beside node_modules on Windows.
        real.parent()?.join("../atom-jar"),
        real.parent()?.join("node_modules/@appthreat/atom-jar"),
        real.parent()?.join("../@appthreat/atom-jar"),
    ];
    let lib = packages.iter().find_map(|p| p.join("plugins").join("lib").real_path().ok())?;
    let java = crate::shared::environment::var_os("ATOM_JAVA_HOME")
        .or_else(|| crate::shared::environment::var_os("JAVA_HOME"))
        .map(|home| PathBuf::from(home).join("bin").join("java"))
        .and_then(|java| programs::startable(&java))
        .or_else(|| programs::on_path("java"))?;
    if [&lib, &java.real_path().ok()?].iter().any(|p| p.starts_with(&project)) {
        return None;
    }
    let mut command = Launch::new(Tool::Atom, &java);
    command.args(["-XX:MaxRAMPercentage=70", "-cp"]).arg(lib.join("*")).arg("io.appthreat.atom.Atom");
    // The package can be a link to a folder outside of node_modules.
    command.reads(&lib);
    Some(command)
}

/// Compute the default atom output path inside a source directory.
///
/// Uses [`ATOM_FILENAME`] as the file name (e.g. `app.atom`).
pub fn atom_output_path(source_dir: &Path) -> PathBuf {
    source_dir.join(ATOM_FILENAME)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// The `php-parse` of the atom-parsetools whose `phpastgen` is on `path`. A program of the project
/// itself is not used.
fn php_parser(path: &std::ffi::OsStr, project: &Path) -> Option<PathBuf> {
    let project = project.real_path().ok()?;
    for dir in std::env::split_paths(path).filter(|d| d.is_absolute()) {
        let Ok(program) = dir.join("phpastgen").real_path() else { continue };
        // A link leads into the package. On Windows npm writes a script next to it instead.
        let packages = [
            program.parent().map(Path::to_path_buf),
            Some(dir.join("node_modules/@appthreat/atom-parsetools")),
            Some(dir.join("../@appthreat/atom-parsetools")),
        ];
        for package in packages.into_iter().flatten() {
            let parser = package.join("plugins").join("bin").join("php-parse");
            if parser.is_file() && parser.real_path().is_ok_and(|p| !p.starts_with(&project)) {
                return Some(parser);
            }
        }
    }
    None
}

// ===========================================================================
// Tests
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_atom_output_path_default() {
        let dir = Path::new("/tmp/test-project");
        assert_eq!(atom_output_path(dir), dir.join("app.atom"));
    }

    #[test]
    fn test_atom_output_path_absolute() {
        let dir = Path::new("/home/user/projects/my-app");
        assert_eq!(atom_output_path(dir), dir.join("app.atom"));
    }

    #[test]
    fn test_which_returns_none_for_nonexistent() {
        assert!(
            programs::on_path("this-command-definitely-does-not-exist-12345xyz").is_none()
        );
    }

    #[test]
    fn the_php_parser_comes_from_the_tools_and_not_from_the_project() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().real_path().unwrap();
        let project = root.join("project");
        let install = |modules: &Path| {
            let parser = modules.join("@appthreat/atom-parsetools/plugins/bin/php-parse");
            for file in [&parser, &modules.join(".bin/phpastgen")] {
                std::fs::create_dir_all(file.parent().unwrap()).unwrap();
                std::fs::write(file, "").unwrap();
            }
            (modules.join(".bin"), parser.real_path().unwrap())
        };
        let (own, _) = install(&project.join("node_modules"));
        let (tools, parser) = install(&root.join("tools/node_modules"));

        let path = std::env::join_paths([Path::new("relative"), &own]).unwrap();
        assert_eq!(php_parser(&path, &project), None);
        let path = std::env::join_paths([own, tools]).unwrap();
        assert_eq!(php_parser(&path, &project).map(|p| p.real_path().unwrap()), Some(parser));
    }

    #[test]
    fn test_find_npm_returns_something_when_available() {
        if let Some(npm) = find_npm() {
            assert!(npm.is_file(), "npm path must be an actual file");
        }
        // If npm is not on PATH the test simply passes — the function
        // gracefully returns None.
    }

    #[test]
    fn test_find_atom_env_var_nonexistent_file() {
        // find_atom should fall through to PATH when ATOM_CMD points to a non-existent file.
        // This test only verifies no panic; the actual lookup depends on PATH state.
        // SAFETY: test-only environment mutation with immediate restore.
        unsafe { std::env::set_var("ATOM_CMD", "/nonexistent/path/to/atom"); }
        let _result = find_atom();
        unsafe { std::env::remove_var("ATOM_CMD"); }
    }

    #[test]
    fn test_auto_install_npm_fails_without_npm() {
        // Skip if npm is already on PATH (common in CI).
        if find_npm().is_some() {
            eprintln!("npm is available on this system; skipping 'not found' test");
            return;
        }
        let result = auto_install_npm();
        assert!(result.is_err(), "auto_install should fail without npm");
        assert!(
            result.unwrap_err().contains("npm not found"),
            "error message should mention npm not found"
        );
    }

    #[test]
    fn test_detect_language_js() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("package.json"), "{}").unwrap();
        assert_eq!(detect_language(dir.path()), Some("js"));
    }

    #[test]
    fn test_detect_language_ts() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("tsconfig.json"), "{}").unwrap();
        // TypeScript takes priority over JavaScript.
        std::fs::write(dir.path().join("package.json"), "{}").unwrap();
        assert_eq!(detect_language(dir.path()), Some("ts"));
    }

    #[test]
    fn test_detect_language_py() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("requirements.txt"), "").unwrap();
        assert_eq!(detect_language(dir.path()), Some("py"));
    }

    #[test]
    fn test_detect_language_py_pyproject() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("pyproject.toml"), "").unwrap();
        assert_eq!(detect_language(dir.path()), Some("py"));
    }

    #[test]
    fn test_detect_language_java() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("pom.xml"), "<project/>").unwrap();
        assert_eq!(detect_language(dir.path()), Some("java"));
    }

    #[test]
    fn test_detect_language_java_gradle() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("build.gradle"), "").unwrap();
        assert_eq!(detect_language(dir.path()), Some("java"));
    }

    #[test]
    fn test_detect_language_scala() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("build.sbt"), "").unwrap();
        assert_eq!(detect_language(dir.path()), Some("scala"));
    }

    #[test]
    fn test_detect_language_php() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("composer.json"), "{}").unwrap();
        assert_eq!(detect_language(dir.path()), Some("php"));
    }

    #[test]
    fn test_detect_language_ruby() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("Gemfile"), "").unwrap();
        assert_eq!(detect_language(dir.path()), Some("rb"));
    }

    #[test]
    fn test_detect_language_cpp() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("CMakeLists.txt"), "").unwrap();
        assert_eq!(detect_language(dir.path()), Some("cpp"));
    }

    #[test]
    fn test_detect_language_unknown() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(detect_language(dir.path()), None);
    }

    #[test]
    fn a_project_without_build_files_gets_the_language_of_its_files() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("record.c"), "int main(void) { return 0; }\n").unwrap();
        assert_eq!(language_for(dir.path()), "cpp");
        std::fs::write(dir.path().join("package.json"), "{}").unwrap();
        assert_eq!(language_for(dir.path()), "js");
    }

    #[test]
    fn test_has_any_true() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("foo.txt"), "").unwrap();
        assert!(has_any(dir.path(), &["foo.txt", "bar.txt"]));
    }

    #[test]
    fn test_has_any_false() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!has_any(dir.path(), &["nonexistent.a", "nonexistent.b"]));
    }

    #[test]
    fn test_has_glob_requirements() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("requirements.txt"), "").unwrap();
        assert!(has_glob(dir.path(), "*requirements*.txt"));
    }

    #[test]
    fn test_has_glob_dev_requirements() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("dev-requirements.txt"), "").unwrap();
        assert!(has_glob(dir.path(), "*requirements*.txt"));
    }

    #[test]
    fn test_has_glob_no_match() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!has_glob(dir.path(), "*requirements*.txt"));
    }

    #[test]
    fn test_generate_atom_fails_without_atom_binary() {
        // Skip if atom is already on PATH (common in CI environments).
        if find_atom().is_ok() {
            eprintln!("atom CLI is installed on this system; skipping 'not found' test");
            return;
        }
        // Use a minimal, isolated PATH to guarantee atom is not found.
        let tmp = tempfile::tempdir().unwrap();
        let result = generate_atom(tmp.path(), &tmp.path().join("test.atom"), "js", tmp.path());
        assert!(result.is_err());
        assert!(
            result.unwrap_err().contains("atom CLI not found"),
            "error must mention missing atom CLI"
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_java_version_takes_over_where_the_native_one_fails() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().real_path().unwrap();
        let program = |path: PathBuf, text: &str| {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            crate::test_program::write(&path, format!("#!/bin/sh\n{text}\n"));
            path
        };
        let native = program(root.join("node_modules/@appthreat/atom/index.js"), "exit 1");
        std::fs::create_dir_all(root.join("project")).unwrap();
        assert!(jvm_atom(&native, &root.join("project")).is_none(), "the package is not there");
        std::fs::create_dir_all(root.join("node_modules/@appthreat/atom-jar/plugins/lib")).unwrap();
        assert!(jvm_atom(&native, &root).is_none(), "it would come from the project");
        if programs::on_path("java").is_some() {
            let command = jvm_atom(&native, &root.join("project")).unwrap();
            assert!(command.parts().0.get_args().any(|a| a.to_string_lossy().ends_with("atom-jar/plugins/lib/*")));
            assert!(command.parts().2.iter().any(|read| read.ends_with("atom-jar/plugins/lib")));
        }

        let crash = "echo 'WARNING: Error soon' >&2; echo 'Exception in thread \"main\" java.lang.StackOverflowError' >&2; echo '  at x.Error' >&2; exit 3";
        let (status, cause) = watched(Launch::new(Tool::Atom, &program(root.join("crash"), crash))).unwrap();
        assert_eq!((status.code(), cause.as_deref()), (Some(3), Some("java.lang.StackOverflowError")));
    }

    #[test]
    fn files_that_atom_left_out_are_read_with_the_reason() {
        let dir = tempfile::tempdir().unwrap();
        let atom = dir.path().join("app.atom");
        assert!(left_out(&atom).is_empty());
        let record = |file: &str, outcome: &str| serde_json::json!({"file": file, "outcome": outcome, "message": "why"});
        let report = serde_json::json!({"records": [record("a", "dropped"), record("b", "unparsed"), record("c", "partial")]});
        std::fs::write(left_out_path(&atom), report.to_string()).unwrap();
        let found: Vec<_> = left_out(&atom).into_iter().map(|(file, l)| (file, l.dropped, l.why)).collect();
        assert_eq!(found, [("a".into(), true, "why".into()), ("b".into(), false, "why".into())]);
        assert_eq!(super::read_in_part(&atom), Some((1, "c".into(), "why".into())));
    }
}
