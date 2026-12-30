use crate::shared::places;
use crate::bom::made;
use crate::bom::store::BomStore;
use crate::shared::offline;
use crate::shared::programs;
use crate::shared::run::{self, Errors, Launch, Tool};
use crate::shared::sandbox;
use std::path::{Path, PathBuf};

/// Known lifecycle phases for multi-phase BOM generation.
pub const LIFECYCLES: &[&str] = &["build", "postbuild"];

/// Find and load existing .cdx.json BOM files from a directory.
/// Returns a loaded BomStore if any BOMs are found.
pub fn find_existing_boms(dir: &Path) -> BomStore {
    let mut store = BomStore::new();
    if dir.exists() {
        let _ = store.load_path(dir);
    }
    store
}

/// Check if the output directory already has a BOM file matching our naming convention.
#[cfg(test)]
pub fn has_existing_bom(dir: &Path) -> bool {
    if !dir.exists() {
        return false;
    }
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return false,
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with("sbom-") && name.ends_with(".cdx.json") {
            return true;
        }
    }
    false
}

/// Detect the programming language for a given source directory.
/// Returns a short identifier suitable for BOM naming (e.g. "js", "py", "java").
///
/// Maven and Gradle build both Java and Kotlin, so a project they build is Kotlin when most of its
/// source files are.
pub fn detect_language(source_dir: &Path) -> Option<String> {
    let language = language_from_markers(source_dir);
    if matches!(language.as_deref(), None | Some("java")) && is_mostly_kotlin(source_dir) {
        return Some("kotlin".to_string());
    }
    language
}

/// Directories that hold dependencies, build output or version control data.
const SKIPPED_DIRS: [&str; 9] =
    [".git", "node_modules", "vendor", "target", "bin", "obj", ".chen", "dist", "build"];

/// Whether `dir` has more Kotlin than Java source files, leaving out tests.
fn is_mostly_kotlin(dir: &Path) -> bool {
    /// Enough to tell the two apart, and a bound on the time a huge tree takes.
    const MAX_ENTRIES: usize = 50_000;
    let (mut kotlin, mut java, mut seen) = (0, 0, 0);
    let mut pending = vec![dir.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            seen += 1;
            if seen > MAX_ENTRIES {
                return kotlin > java;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            // `file_type` does not follow links, so a link to a parent cannot loop.
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                let tests = name == "tests" || name.to_lowercase().ends_with("test");
                if !tests && !SKIPPED_DIRS.contains(&name.as_str()) {
                    pending.push(entry.path());
                }
            } else if name.ends_with(".kt") {
                kotlin += 1;
            } else if name.ends_with(".java") {
                java += 1;
            }
        }
    }
    kotlin > java
}

fn language_from_markers(source_dir: &Path) -> Option<String> {
    let markers = [
        ("package.json", "js"),
        ("yarn.lock", "js"),
        ("pnpm-lock.yaml", "js"),
        ("requirements.txt", "py"),
        ("Pipfile", "py"),
        ("pyproject.toml", "py"),
        ("poetry.lock", "py"),
        ("pom.xml", "java"),
        ("build.gradle", "java"),
        ("build.gradle.kts", "java"),
        ("settings.gradle", "java"),
        ("settings.gradle.kts", "java"),
        ("gradle.lockfile", "java"),
        ("Cargo.toml", "rust"),
        ("Cargo.lock", "rust"),
        ("go.mod", "go"),
        ("go.sum", "go"),
        ("Gemfile", "rb"),
        ("Gemfile.lock", "rb"),
        ("composer.json", "php"),
        ("composer.lock", "php"),
        ("DESCRIPTION", "r"),
        ("cran.log", "r"),
        ("packages.config", "dotnet"),
        ("*.csproj", "dotnet"),
        ("*.fsproj", "dotnet"),
        ("*.vbproj", "dotnet"),
        ("project.clj", "clj"),
        ("deps.edn", "clj"),
        ("shadow-cljs.edn", "cljs"),
        ("mix.exs", "elixir"),
        ("rebar.config", "erlang"),
        ("build.sbt", "scala"),
        ("build.sc", "scala"),
        ("swift.package", "swift"),
        ("Package.swift", "swift"),
        ("Podfile", "objc"),
        ("Cartfile", "objc"),
        ("cpanfile", "perl"),
        ("Makefile.PL", "perl"),
        ("BUILD", "bazel"),
        ("WORKSPACE", "bazel"),
        ("conanfile.py", "cpp"),
        ("conanfile.txt", "cpp"),
        ("vcpkg.json", "cpp"),
        ("CMakeLists.txt", "cpp"),
    ];

    for (marker, lang) in &markers {
        if let Some(ext) = marker.strip_prefix('*') {
            if has_file_with_extension(source_dir, ext) {
                return Some(lang.to_string());
            }
        } else if source_dir.join(marker).exists() {
            return Some(lang.to_string());
        }
    }

    // Fallback 1: a pre-generated analysis report in the directory implies its backend.
    for (report, lang) in [
        ("golem-report.json", "go"),
        ("rusi-report.json", "rust"),
        ("kosi-report.json", "kotlin"),
        ("dosai-dataflows.json", "dotnet"),
    ] {
        if source_dir.join(report).is_file() {
            return Some(lang.to_string());
        }
    }

    // Fallback 2: monorepos often keep build manifests in nested directories rather than
    // at the root. Do a shallow recursive search (skipping vendor/build dirs) for the strong
    // Go / Rust / .NET markers so these projects still route to the right backend.
    find_nested_language_marker(source_dir, 3)
}

/// Shallow recursive search for strong language markers (`go.mod`, `Cargo.toml`,
/// `*.sln` / `*.csproj` / `*.fsproj` / `*.vbproj`) up to `max_depth` directory levels.
/// Common dependency/build/VCS directories are skipped to keep this fast.
fn find_nested_language_marker(dir: &Path, max_depth: usize) -> Option<String> {
    if max_depth == 0 {
        return None;
    }
    let entries = std::fs::read_dir(dir).ok()?;
    let mut subdirs: Vec<std::path::PathBuf> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if SKIPPED_DIRS.contains(&name.as_ref()) {
                continue;
            }
            subdirs.push(path);
        } else if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            if name == "go.mod" {
                return Some("go".to_string());
            }
            if name == "Cargo.toml" {
                return Some("rust".to_string());
            }
            if name.ends_with(".sln")
                || name.ends_with(".csproj")
                || name.ends_with(".fsproj")
                || name.ends_with(".vbproj")
            {
                return Some("dotnet".to_string());
            }
        }
    }
    for sub in subdirs {
        if let Some(lang) = find_nested_language_marker(&sub, max_depth - 1) {
            return Some(lang);
        }
    }
    None
}

fn has_file_with_extension(dir: &Path, ext: &str) -> bool {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return false,
    };
    for entry in entries.flatten() {
        if let Some(name) = entry.file_name().to_str()
            && name.ends_with(ext) {
                return true;
        }
    }
    false
}

/// Determine the appropriate output filename for a BOM given a language and lifecycle phase.
/// Format: `sbom-<language>-<lifecycle>.cdx.json` or `sbom-<lifecycle>.cdx.json` if language is unknown.
pub fn bom_filename(language: Option<&str>, lifecycle: &str) -> String {
    match language {
        Some(l) => format!("sbom-{l}-{lifecycle}.cdx.json"),
        None => format!("sbom-{lifecycle}.cdx.json"),
    }
}

/// Generate a CycloneDX SBOM using cdxgen for the given source directory.
///
/// The output file is named `sbom-{language}-{lifecycle}.cdx.json` and placed in `output_dir`.
/// If the language cannot be detected, the file is named `sbom-{lifecycle}.cdx.json`.
/// Returns the path to the generated file on success.
///
/// # Arguments
/// * `source_dir` - The project source directory to analyze
/// * `output_dir` - The directory to write the BOM file into
/// * `lifecycle` - The lifecycle phase (e.g. "build", "postbuild")
/// * `language` - Optional detected language identifier
pub fn generate_bom(
    source_dir: &Path,
    output_dir: &Path,
    lifecycle: &str,
    language: Option<&str>,
) -> Result<PathBuf, String> {
    let filename = bom_filename(language, lifecycle);
    let output_path = std::path::absolute(output_dir.join(&filename)).map_err(|e| e.to_string())?;
    let source_dir = &std::path::absolute(source_dir).map_err(|e| e.to_string())?;

    // Ensure output directory exists
    std::fs::create_dir_all(output_dir)
        .map_err(|e| format!("failed to create output dir {}: {e}", output_dir.display()))?;

    // Check if cdxgen is available
    let cdxgen = find_cdxgen()?;

    let before = made::Before::of(output_dir);

    // In a sandbox cdxgen is not given the project itself to write to, so what belongs in its root
    // is made elsewhere and copied there.
    let absolute_output = std::path::absolute(output_dir).map_err(|e| e.to_string())?;
    if sandbox::mode() != sandbox::Mode::Off && source_dir.starts_with(&absolute_output) {
        let work = run::temp_dir("cdxgen").map_err(|e| format!("no folder for cdxgen: {e}"))?;
        generate_bom(source_dir, work.path(), lifecycle, language)?;
        for entry in std::fs::read_dir(work.path()).map_err(|e| e.to_string())?.flatten() {
            let noted = entry.file_name().to_string_lossy().starts_with(made::RECORD);
            if !noted && entry.file_type().is_ok_and(|kind| kind.is_file()) {
                let to = output_dir.join(entry.file_name());
                run::copy_over(&entry.path(), &to).map_err(|e| format!("{}: {e}", to.display()))?;
            }
        }
        before.note(output_dir);
        return Ok(output_path);
    }

    // Build cdxgen arguments
    let mut cmd = Launch::new(Tool::Cdxgen, &cdxgen);
    // The atom that cdxgen starts keeps its caches below the state root. The sandbox can only grant a
    // folder that is there.
    let chen = places::open(source_dir)?.state;
    let _ = std::fs::create_dir(&chen);
    cmd.reads(source_dir).writes(output_dir).writes(&chen).unfinished(&output_path);
    cmd.arg("--output")
        .arg(output_path.to_str().unwrap_or("bom.json"));

    // The tools cdxgen starts leave files in their working directory.
    cmd.current_dir(output_dir);

    // Add lifecycle if supported
    if let Some(lifecycle_val) = lifecycle_option(lifecycle) {
        cmd.arg("--lifecycle").arg(lifecycle_val);
    }

    // cdxgen starts go and cargo, which download nothing.
    offline::go(&mut cmd);
    offline::cargo(&mut cmd);

    // The project is not trusted, so its package manager is not started. The cryptography pass
    // gives the crypto role something to check.
    cmd.args(["--no-install-deps", "--include-crypto"]);

    cmd.arg(source_dir.to_str().unwrap_or("."))
        .stdout(std::process::Stdio::null())
        .stderr(Errors::Null);

    let (status, complaint) = cmd
        .status_and_complaint()
        .map_err(|e| format!("failed to execute cdxgen: {e}"))?;

    if !status.success() {
        return Err(format!(
            "cdxgen exited with {status}{}. Ensure the tool is properly installed with: npm install -g @cdxgen/cdxgen",
            complaint.map(|c| format!(": {c}")).unwrap_or_default()
        ));
    }

    // cdxgen ends well without the data-flow slices when atom could not do its part.
    if lifecycle == "build"
        && language.is_some_and(|l| SLICED.contains(&l))
        && sandbox::wraps(Tool::Cdxgen)
        && !has_slices(output_dir)
    {
        sandbox::refused(Tool::Cdxgen, "it wrote no data-flow slices".into());
    }
    before.note(output_dir);

    Ok(output_path)
}

/// The languages for which cdxgen has atom write data-flow slices.
const SLICED: &[&str] = &["java", "js", "py"];

fn has_slices(folder: &Path) -> bool {
    let entries = std::fs::read_dir(folder).into_iter().flatten().flatten();
    entries.into_iter().any(|e| e.file_name().to_string_lossy().ends_with("usages.slices.json"))
}

/// List the AI models, services and agent files of a project. cdxgen looks for them only when asked.
pub fn generate_ai_bom(source_dir: &Path, output: &Path) -> Result<(), String> {
    let output = &std::path::absolute(output).map_err(|e| e.to_string())?;
    let source_dir = std::path::absolute(source_dir).map_err(|e| e.to_string())?;
    let mut cmd = Launch::new(Tool::Cdxgen, &find_cdxgen()?);
    offline::go(&mut cmd);
    offline::cargo(&mut cmd);
    let status = cmd
        .reads(&source_dir)
        .writes(output.parent().unwrap_or(Path::new("/")))
        .current_dir(output.parent().unwrap_or(Path::new("/")))
        .args(["-t", "ai", "--no-install-deps", "--output"])
        .arg(output)
        .arg(source_dir)
        .stdout(std::process::Stdio::null())
        .stderr(Errors::Null)
        .status()
        .map_err(|e| format!("failed to execute cdxgen: {e}"))?;
    if status.success() && output.is_file() { Ok(()) } else { Err("cdxgen wrote no AI BOM".into()) }
}

fn lifecycle_option(lifecycle: &str) -> Option<&'static str> {
    match lifecycle {
        "build" => Some("build"),
        "postbuild" => Some("post-build"),
        _ => None,
    }
}

/// Combined logic: look for existing BOMs first, generate if none found.
/// Returns the loaded BomStore and whether generation was attempted.
#[cfg(test)]
pub fn ensure_bom(
    source_dir: Option<&Path>,
    reports_dir: Option<&Path>,
) -> (BomStore, bool) {
    // Priority 1: Check the reports directory for existing BOMs
    if let Some(rdir) = reports_dir {
        let store = find_existing_boms(rdir);
        if store.loaded {
            return (store, false);
        }
    }

    // Priority 2: Check the source directory for existing BOMs
    if let Some(sdir) = source_dir {
        let store = find_existing_boms(sdir);
        if store.loaded {
            return (store, false);
        }
    }

    // Priority 3: No existing BOMs — try to generate one
    if let Some(sdir) = source_dir {
        let language = detect_language(sdir);
        let out_dir = reports_dir.unwrap_or(sdir);

        // Try each lifecycle phase in order
        for lifecycle in LIFECYCLES {
            match generate_bom(sdir, out_dir, lifecycle, language.as_deref()) {
                Ok(path) => {
                    let mut store = BomStore::new();
                    match store.load_path(&path) {
                        Ok(_) => return (store, true),
                        Err(e) => {
                            eprintln!("Warning: failed to load generated BOM: {e}");
                            return (BomStore::new(), true);
                        }
                    }
                }
                Err(e) => {
                    eprintln!("Warning: cdxgen generation ({lifecycle}) failed: {e}");
                }
            }
        }
        (BomStore::new(), true)
    } else {
        (BomStore::new(), false)
    }
}

/// Locate the cdxgen binary. Checks, in order:
/// 1. `CDXGEN_CMD` environment variable
/// 2. `cdxgen` in PATH
/// 3. `node_modules/.bin/cdxgen` relative to the TUI binary
pub fn find_cdxgen() -> Result<PathBuf, String> {
    if let Some(path) = programs::given("CDXGEN_CMD").or_else(|| programs::on_path("cdxgen")) {
        return Ok(path);
    }

    if let Ok(exe) = std::env::current_exe()
        && let Some(parent) = exe.parent() {
            let candidates = [
                parent.join("node_modules").join(".bin").join("cdxgen"),
                parent.join("..").join("node_modules").join(".bin").join("cdxgen"),
            ];
            for c in &candidates {
                if let Some(program) = programs::startable(c) {
                    return Ok(program);
                }
            }
    }

    Err("cdxgen not found. Install it with: npm install -g @cdxgen/cdxgen".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_find_existing_boms_empty_dir() {
        let dir = tempfile::tempdir().unwrap();
        let store = find_existing_boms(dir.path());
        assert!(!store.loaded);
    }

    #[test]
    fn test_find_existing_boms_with_file() {
        let dir = tempfile::tempdir().unwrap();
        let bom_content = r#"{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[{"type":"library","name":"test","version":"1.0"}]}"#;
        std::fs::write(dir.path().join("sbom-js-build.cdx.json"), bom_content).unwrap();

        let store = find_existing_boms(dir.path());
        assert!(store.loaded);
        assert_eq!(store.total_components, 1);
    }

    #[test]
    fn test_has_existing_bom() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!has_existing_bom(dir.path()));

        std::fs::write(dir.path().join("sbom-js-build.cdx.json"), "{}").unwrap();
        assert!(has_existing_bom(dir.path()));
    }

    #[test]
    fn test_has_existing_bom_nonexistent_dir() {
        assert!(!has_existing_bom(Path::new("/nonexistent/path")));
    }

    #[test]
    fn test_ensure_bom_no_source() {
        let (store, generated) = ensure_bom(None, None);
        assert!(!store.loaded);
        assert!(!generated);
    }

    #[test]
    fn test_has_existing_bom_wrong_prefix() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("bom.json"), "{}").unwrap();
        assert!(!has_existing_bom(dir.path()));
    }

    #[test]
    fn test_bom_filename() {
        assert_eq!(bom_filename(Some("js"), "build"), "sbom-js-build.cdx.json");
        assert_eq!(bom_filename(Some("py"), "postbuild"), "sbom-py-postbuild.cdx.json");
        assert_eq!(bom_filename(None, "build"), "sbom-build.cdx.json");
    }

    #[test]
    fn test_detect_language_node() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("package.json"), "{}").unwrap();
        assert_eq!(detect_language(dir.path()).as_deref(), Some("js"));
    }

    #[test]
    fn test_detect_language_python() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("requirements.txt"), "").unwrap();
        assert_eq!(detect_language(dir.path()).as_deref(), Some("py"));
    }

    #[test]
    fn test_detect_language_unknown() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("README.md"), "# Project").unwrap();
        assert!(detect_language(dir.path()).is_none());
    }

    #[test]
    fn test_detect_language_java() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("pom.xml"), "<project/>").unwrap();
        assert_eq!(detect_language(dir.path()).as_deref(), Some("java"));
    }

    #[test]
    fn test_detect_language_rust() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("Cargo.toml"), "[package]").unwrap();
        assert_eq!(detect_language(dir.path()).as_deref(), Some("rust"));
    }

    #[test]
    fn test_detect_language_nested_go_monorepo() {
        // No root go.mod, but a nested module exists (common in microservice monorepos).
        let dir = tempfile::tempdir().unwrap();
        let nested = dir.path().join("services").join("api");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(nested.join("go.mod"), "module example.com/api").unwrap();
        assert_eq!(detect_language(dir.path()).as_deref(), Some("go"));
    }

    #[test]
    fn test_detect_language_kotlin() {
        let dir = tempfile::tempdir().unwrap();
        let write = |file: &str| {
            let path = dir.path().join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "").unwrap();
        };
        let detected = || detect_language(dir.path());
        write("settings.gradle.kts");
        write("app/src/main/java/A.java");
        write("app/src/test/kotlin/ATest.kt");
        write("app/src/test/kotlin/BTest.kt");
        write("app/build/generated/G.kt");
        write("app/build/generated/H.kt");
        assert_eq!(detected().as_deref(), Some("java"));
        write("app/src/main/kotlin/A.kt");
        assert_eq!(detected().as_deref(), Some("java"));
        write("app/src/main/kotlin/B.kt");
        assert_eq!(detected().as_deref(), Some("kotlin"));
        write("package.json");
        assert_eq!(detected().as_deref(), Some("js"));
    }

    #[test]
    fn test_detect_language_from_existing_report() {
        // A pre-generated backend report implies its language even with no source markers.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("golem-report.json"), "{}").unwrap();
        assert_eq!(detect_language(dir.path()).as_deref(), Some("go"));
    }

    #[test]
    fn test_ensure_bom_existing_in_source() {
        let dir = tempfile::tempdir().unwrap();
        let bom_content = r#"{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[{"type":"library","name":"test","version":"1.0"}]}"#;
        std::fs::write(dir.path().join("sbom-js-build.cdx.json"), bom_content).unwrap();

        let (store, generated) = ensure_bom(Some(dir.path()), None);
        assert!(store.loaded);
        assert_eq!(store.total_components, 1);
        assert!(!generated);
    }

    #[test]
    fn test_ensure_bom_checks_reports_before_source() {
        let reports = tempfile::tempdir().unwrap();
        let source = tempfile::tempdir().unwrap();

        std::fs::write(
            reports.path().join("sbom-py-build.cdx.json"),
            r#"{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[{"type":"library","name":"report-comp","version":"1.0"}]}"#,
        ).unwrap();
        std::fs::write(
            source.path().join("sbom-js-build.cdx.json"),
            r#"{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[{"type":"library","name":"source-comp","version":"2.0"}]}"#,
        ).unwrap();

        let (store, generated) = ensure_bom(Some(source.path()), Some(reports.path()));
        assert!(store.loaded);
        assert_eq!(store.components[0].name_display(), "report-comp");
        assert!(!generated);
    }
}
