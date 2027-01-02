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
use crate::shared::programs;
use crate::shared::run::{self, Errors, Launch, Tool};
use crate::shared::sandbox;
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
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
        "atom CLI not found. Install it with: npm install -g @appthreat/atom@^4.0.15 @appthreat/atom-parsetools@^2.0.12"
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
/// Runs `npm install -g --ignore-scripts @cdxgen/cdxgen @appthreat/atom@^4.0.15
/// @appthreat/atom-parsetools@^2.0.12`, and then the package of the sandbox engine for this machine. The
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
    install(&["@cdxgen/cdxgen", "@appthreat/atom@^4.0.15", "@appthreat/atom-parsetools@^2.0.12"])?;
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
    generate(source_dir, output_path, language, reports, None)
}

/// The same with `atom reachables`, which also writes to `slices` where tagged input gets to. That needs the
/// SBOM: packages give the tags to what is called of them.
pub fn generate_with_reachables(source_dir: &Path, output_path: &Path, language: &str, reports: &Path, slices: &Path) -> Result<(), String> {
    let work = run::temp_dir("slices").map_err(|e| e.to_string())?;
    let made = work.path().join("reachables.json");
    generate(source_dir, output_path, language, reports, Some(&made))?;
    // atom writes none when it found no flow.
    let text = std::fs::read_to_string(&made).unwrap_or_else(|_| "[]".into());
    crate::agent::seal::write(slices, &text).map_err(|e| format!("{}: {e}", slices.display()))
}

fn generate(source_dir: &Path, output_path: &Path, language: &str, reports: &Path, slices: Option<&Path>) -> Result<PathBuf, String> {
    let atom_bin = find_atom()?;

    // In a sandbox atom is not given the project itself to write to, so an atom that belongs in its
    // root is made elsewhere and copied there.
    let absolute = |p: &Path| std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf());
    if sandbox::mode() != sandbox::Mode::Off
        && output_path.parent().is_some_and(|parent| absolute(source_dir).starts_with(absolute(parent)))
    {
        let work = run::temp_dir("atom").map_err(|e| format!("no folder for atom: {e}"))?;
        let staged = work.path().join(ATOM_FILENAME);
        let made = generate(source_dir, &staged, language, reports, slices);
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
    let place = places::open(source_dir)?;
    // The sandbox can only grant what is there.
    let _ = std::fs::create_dir(&place.state);
    let run = || -> Result<(), String> {
        let mut command = Launch::new(Tool::Atom, &atom_bin);
        // The name of the command comes before every option.
        if let Some(slices) = slices {
            command.arg("reachables").arg("--slice-outfile").arg(slices);
            command.writes(slices.parent().unwrap_or(slices));
        }
        let (output, report) = (output_path, left_out_path(output_path));
        for old in [output, &report] {
            if old.symlink_metadata().is_ok() {
                std::fs::remove_file(old).map_err(|e| format!("{}: {e}", old.display()))?;
            }
        }
        command.reads(source_dir).writes(&place.state);
        if let Some(parent) = output.parent() {
            command.writes(parent);
        }
        if let Some(bom) = &bom {
            command.arg("--bom-file").arg(bom).reads(bom);
        }
        // atom would start sbt or Maven, which run code that the project names and use the network.
        command.arg("--no-build-tools");
        let _cache = super::atom_cache::give(&mut command, source_dir)?;
        if slices.is_none() {
            command.arg("--with-data-deps");
        }
        command.args(["--language", language, "--parse-report"]).arg(&report);
        command.unfinished(output).unfinished(&report);
        command.arg("--output").arg(output).arg(source_dir);
        let (status, cause) = watched(command)?;
        if !status.success() {
            return Err(format!("atom stopped with {status}{}", cause.map(|c| format!(": {c}")).unwrap_or_default()));
        }
        if !output.is_file() {
            return Err(format!("atom ended without writing {}", output.display()));
        }
        Ok(())
    };
    if let Err(e) = run() {
        // What a failed run wrote is not a whole atom.
        let _ = std::fs::remove_file(output_path);
        return Err(e);
    }

    Ok(output_path.to_path_buf())
}

/// Generate the atom of a package of compiled classes. atom takes the ending of a file for its kind and
/// does not know every ending, so it gets a copy with one that it knows.
pub fn generate_package_atom(package: &Path, output_path: &Path, reports: &Path) -> Result<PathBuf, String> {
    const LANGUAGE: &str = "jar";
    if package.extension().is_some_and(|e| e == "jar" || e == "war") {
        return generate_atom(package, output_path, LANGUAGE, reports);
    }
    let fail = |e: std::io::Error| format!("{}: {e}", package.display());
    let folder = run::temp_dir("package").map_err(fail)?;
    let copy = folder.path().join("package.jar");
    std::fs::copy(package, &copy).map_err(fail)?;
    generate_atom(&copy, output_path, LANGUAGE, reports)
}

/// Run a program, pass its messages on, and return the line that names what went wrong.
fn watched(mut command: Launch) -> Result<(std::process::ExitStatus, Option<String>), String> {
    let mut child = command
        // Stdout belongs to the JSON document of a run.
        .stdout_as_messages()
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
            crate::shared::relay(&line);
        }
        line.clear();
    }
    let status = child.wait().map_err(|e| format!("atom did not end: {e}"))?;
    Ok((status, cause))
}

/// Where atom writes which files it left out of the atom at `output`.
pub fn left_out_path(output: &Path) -> PathBuf {
    output.with_extension("parse.json")
}

/// The files that atom left out of the atom at `output`, with the reason for each.
pub fn left_out(output: &Path) -> BTreeMap<String, String> {
    let text = std::fs::read_to_string(left_out_path(output)).unwrap_or_default();
    let report: Value = serde_json::from_str(&text).unwrap_or_default();
    let records = report["records"].as_array().into_iter().flatten();
    records
        .filter_map(|r| {
            let outcome = r["outcome"].as_str()?;
            let why = r["message"].as_str().unwrap_or("no reason is given").to_string();
            // Of a partial file, the rest is in the atom.
            (outcome != "partial").then(|| Some((r["file"].as_str()?.to_string(), why)))?
        })
        .collect()
}

/// How many files the atom at `output` holds only a part of, because of errors in the code or in reading
/// it, with one of them and the reason.
pub fn read_in_part(output: &Path) -> Option<(usize, String, String)> {
    let files = partial_files(output);
    // A reason with a line says more than one about macros.
    let (file, why) = files.iter().find(|(_, why)| why.contains("line")).or_else(|| files.iter().next())?;
    Some((files.len(), file.to_string(), why.to_string()))
}

/// The files that the atom at `output` holds only a part of, with the reason for each.
pub fn partial_files(output: &Path) -> BTreeMap<String, String> {
    let text = std::fs::read_to_string(left_out_path(output)).unwrap_or_default();
    let report: Value = serde_json::from_str(&text).unwrap_or_default();
    let records = report["records"].as_array().into_iter().flatten();
    records
        .filter(|r| r["outcome"] == "partial")
        .filter_map(|r| {
            let why = r["message"].as_str().unwrap_or("no reason is given");
            Some((r["file"].as_str()?.to_string(), why.to_string()))
        })
        .collect()
}

/// Compute the default atom output path inside a source directory.
///
/// Uses [`ATOM_FILENAME`] as the file name (e.g. `app.atom`).
pub fn atom_output_path(source_dir: &Path) -> PathBuf {
    source_dir.join(ATOM_FILENAME)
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
    fn the_line_that_names_what_stopped_atom_is_found() {
        let dir = tempfile::tempdir().unwrap();
        let crash = "echo 'WARNING: Error soon' >&2; echo 'Exception in thread \"main\" java.lang.StackOverflowError' >&2; echo '  at x.Error' >&2; exit 3";
        let program = dir.path().join("crash");
        crate::test_program::write(&program, format!("#!/bin/sh\n{crash}\n"));
        let (status, cause) = watched(Launch::new(Tool::Atom, &program)).unwrap();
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
        let found: Vec<_> = left_out(&atom).into_iter().collect();
        assert_eq!(found, [("a".into(), "why".into()), ("b".into(), "why".into())]);
        assert_eq!(super::read_in_part(&atom), Some((1, "c".into(), "why".into())));
    }
}
