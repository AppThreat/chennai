//! Which analyzer covers a project that has no atom, and loading or making its report.

pub mod current;

use crate::blint::{BlintCtx, BlintReports};
use crate::bom;
use crate::dosai::{self, DosaiCtx, DosaiReports};
use crate::golem::{self, GolemCtx};
use crate::kosi::{self, KosiCtx};
use crate::rusi::{self, RusiCtx};
use crate::shared::LoadedReport;
use crate::shared::backend::Backend;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

pub type BackendCtx = Box<dyn Backend>;

/// An analyzer that reads source code and writes a report chennai can load.
pub struct Analyzer {
    pub name: &'static str,
    /// The file that shows a directory holds a report of this analyzer.
    pub report: &'static str,
    /// Analyze the first directory and write the report into the second.
    run: fn(&Path, &Path) -> Result<(), String>,
    /// Open the report in a directory. The string is the source root.
    open: fn(&Path, String) -> Result<BackendCtx, String>,
}

const RUSI: Analyzer = Analyzer {
    name: "rusi",
    report: rusi::runner::RUSI_REPORT_FILENAME,
    run: |source, out| rusi::run_rusi(source, out).map(drop),
    open: |dir, source_root| {
        Ok(Box::new(RusiCtx {
            report: LoadedReport::from_file(&rusi::rusi_report_path(dir))?,
            source_root,
            callgraph_path: None,
            dataflow_path: None,
            memory: rusi::runner::memory_findings(dir),
        }))
    },
};

const GOLEM: Analyzer = Analyzer {
    name: "golem",
    report: golem::runner::GOLEM_REPORT_FILENAME,
    run: |source, out| golem::run_golem(source, out).map(drop),
    open: |dir, source_root| {
        Ok(Box::new(GolemCtx {
            report: LoadedReport::from_file(&golem::golem_report_path(dir))?,
            source_root,
            callgraph_path: None,
            dataflow_path: None,
        }))
    },
};

const DOSAI: Analyzer = Analyzer {
    name: "dosai",
    report: dosai::runner::DOSAI_DATAFLOWS_FILENAME,
    run: |source, out| dosai::run_dosai(source, out).map(drop),
    open: |dir, source_root| {
        let reports = DosaiReports::load(dir)?;
        Ok(Box::new(DosaiCtx {
            dataflows: reports.dataflows,
            methods: reports.methods,
            crypto: reports.crypto,
            source_root,
        }))
    },
};

const KOSI: Analyzer = Analyzer {
    name: "kosi",
    report: kosi::runner::KOSI_REPORT_FILENAME,
    run: |source, out| kosi::run_kosi(source, out).map(drop),
    open: |dir, _| {
        let path = dir.join(kosi::runner::KOSI_REPORT_FILENAME);
        Ok(Box::new(KosiCtx { report: LoadedReport::from_file(&path)? }))
    },
};

impl Analyzer {
    /// The analyzer of a language that [`bom::detect_language`] names, or `None` for a language
    /// that is analyzed as an atom.
    pub fn for_language(language: &str) -> Option<&'static Analyzer> {
        match language {
            "rust" => Some(&RUSI),
            "go" => Some(&GOLEM),
            "dotnet" => Some(&DOSAI),
            "kotlin" => Some(&KOSI),
            _ => None,
        }
    }

    pub fn run(&self, source_dir: &Path, reports_dir: &Path) -> Result<(), String> {
        (self.run)(source_dir, reports_dir)
    }

    /// The report in `reports_dir`, or else in `source_dir`, where a user may have put one.
    fn existing(&self, source_dir: &Path, reports_dir: &Path) -> Option<Result<BackendCtx, String>> {
        [reports_dir, source_dir]
            .into_iter()
            .find(|dir| dir.join(self.report).is_file())
            .map(|dir| self.open_in(dir, source_dir))
    }

    pub fn open_in(&self, dir: &Path, source_dir: &Path) -> Result<BackendCtx, String> {
        (self.open)(dir, source_dir.to_string_lossy().into_owned())
    }
}

/// The language to analyze without an atom: `None` when `path` is or holds an atom, or when the
/// language is one that atom covers. `binary` stands for an executable or an app package.
pub fn language_without_atom(path: &Path, source_dir: &Path) -> Option<String> {
    if path.is_file() {
        return is_binary_file(path).then(|| "binary".to_string());
    }
    if atom_in(path).is_some() {
        return None;
    }
    bom::detect_language(source_dir).filter(|l| Analyzer::for_language(l).is_some())
}

/// Whether a scan can be of the file `path` alone: an atom, a program or a package.
pub fn scans_by_itself(path: &Path) -> bool {
    let atom = has_extension(path, &["atom", "cpg"]) || path.file_name().is_some_and(|n| n == "cpg.bin");
    atom || is_artifact(path)
}

/// Whether `path` is a program or a package. Its reports have a folder of their own, while an atom
/// stands for the project that it was made of.
pub fn is_artifact(path: &Path) -> bool {
    is_package(path) || (path.is_file() && is_binary_file(path))
}

/// Whether `path` is a package of compiled classes, of which atom makes an atom.
pub fn is_package(path: &Path) -> bool {
    has_extension(path, &["jar", "war", "ear", "aar"]) && path.is_file()
}

fn has_extension(path: &Path, known: &[&str]) -> bool {
    path.extension().and_then(|e| e.to_str()).is_some_and(|e| known.iter().any(|k| e.eq_ignore_ascii_case(k)))
}

/// The first `.atom` file directly inside `dir`.
pub fn atom_in(dir: &Path) -> Option<PathBuf> {
    let entries = std::fs::read_dir(dir).ok()?;
    entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "atom"))
        .min()
}

/// Load a report that already exists. `source` is the project directory, or the binary itself.
pub fn load_existing(language: &str, source: &Path, reports_dir: &Path) -> Option<BackendCtx> {
    if language == "binary" {
        return load_blint_backend(source, reports_dir).map(|ctx| Box::new(ctx) as BackendCtx);
    }
    Analyzer::for_language(language)?.existing(source, reports_dir)?.ok()
}

/// Load the report of the language's analyzer, running the analyzer first when there is none.
/// Reports on binaries are only loaded.
pub fn load_or_run(language: &str, source: &Path, reports_dir: &Path) -> Result<BackendCtx, String> {
    load_or_run_after(language, source, reports_dir, None)
}

/// [`load_or_run`], where a report that is older than `written` does not count.
pub fn load_or_run_after(
    language: &str,
    source: &Path,
    reports_dir: &Path,
    written: Option<SystemTime>,
) -> Result<BackendCtx, String> {
    let Some(analyzer) = Analyzer::for_language(language) else {
        return load_existing(language, source, reports_dir).ok_or_else(|| {
            format!(
                "no blint report for {}; make one with: blint -i {} -o {}",
                source.display(),
                source.display(),
                reports_dir.display()
            )
        });
    };
    let stale = [reports_dir, source]
        .into_iter()
        .map(|dir| dir.join(analyzer.report))
        .find(|report| report.is_file())
        .is_some_and(|report| is_older(&report, written))
        // A module that was missing may be there now.
        || (analyzer.name == "golem" && golem::runner::lacks_modules(reports_dir));
    if !stale && let Some(existing) = analyzer.existing(source, reports_dir) {
        return existing;
    }
    analyzer.run(source, reports_dir)?;
    let opened = analyzer.open_in(reports_dir, source);
    if !crate::shared::sandbox::refusals().is_empty() {
        // The next run would take it for a whole one.
        let _ = std::fs::remove_file(reports_dir.join(analyzer.report));
    }
    opened
}

/// Whether `path` was written before `written`.
pub fn is_older(path: &Path, written: Option<SystemTime>) -> bool {
    let own = path.metadata().and_then(|m| m.modified()).ok();
    matches!((own, written), (Some(own), Some(written)) if own < written)
}

/// Load blint reports for a binary `artifact`, searching the artifact's own directory
/// first and then `reports_dir`. blint names its files after the full artifact filename
/// (including extension). Returns `None` if no metadata file is found.
fn load_blint_backend(artifact: &Path, reports_dir: &Path) -> Option<BlintCtx> {
    let base = artifact.file_name().and_then(|s| s.to_str())?;
    let parent = artifact.parent().unwrap_or(Path::new("."));
    for dir in [parent, reports_dir] {
        if dir.join(format!("{base}-metadata.json")).is_file()
            && let Ok(reports) = BlintReports::load(base, dir)
        {
            return Some(BlintCtx {
                reports,
                artifact_path: artifact.to_string_lossy().to_string(),
            });
        }
    }
    None
}

/// Determine whether `path` is a binary artifact that blint should analyze.
///
/// Recognizes known packaging/extension types first (APK/AAB/IPA, shared libraries,
/// PE/Mach-O, WASM), then falls back to sniffing magic bytes so that extension-less
/// native executables (the common case for ELF and Mach-O binaries) are detected too.
fn is_binary_file(path: &std::path::Path) -> bool {
    if let Some(ext) = path.extension().and_then(|e| e.to_str())
        && matches!(
            ext.to_lowercase().as_str(),
            "apk" | "aab" | "apkm" | "ipa" | "so" | "dll" | "dylib" | "exe" | "wasm" | "elf"
        )
    {
        return true;
    }
    has_binary_magic(path)
}

/// Sniff the leading bytes of `path` for known executable/object magic numbers:
/// ELF (`\x7fELF`), Mach-O (32/64-bit, both endiannesses, and fat binaries),
/// PE (`MZ`), and WebAssembly (`\0asm`).
fn has_binary_magic(path: &std::path::Path) -> bool {
    use std::io::Read;
    let mut file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(_) => return false,
    };
    let mut magic = [0u8; 4];
    if file.read_exact(&mut magic).is_err() {
        return false;
    }
    matches!(
        &magic,
        b"\x7fELF"                         // ELF
            | b"\xfe\xed\xfa\xce"          // Mach-O 32-bit (big-endian)
            | b"\xfe\xed\xfa\xcf"          // Mach-O 64-bit (big-endian)
            | b"\xce\xfa\xed\xfe"          // Mach-O 32-bit (little-endian)
            | b"\xcf\xfa\xed\xfe"          // Mach-O 64-bit (little-endian)
            | b"\xca\xfe\xba\xbe"          // Mach-O universal/fat
            | b"\x00asm"                   // WebAssembly
    ) || &magic[..2] == b"MZ" // PE/DOS executable
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn project(files: &[(&str, &str)]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for (name, content) in files {
            fs::write(dir.path().join(name), content).unwrap();
        }
        dir
    }

    #[test]
    fn languages_with_an_analyzer_need_no_atom() {
        for (files, language, analyzer) in [
            (["Cargo.toml", "main.rs"], "rust", "rusi"),
            (["go.mod", "main.go"], "go", "golem"),
            (["app.csproj", "Program.cs"], "dotnet", "dosai"),
            (["build.gradle.kts", "Main.kt"], "kotlin", "kosi"),
        ] {
            let dir = project(&files.map(|f| (f, "")));
            let detected = language_without_atom(dir.path(), dir.path());
            assert_eq!(detected.as_deref(), Some(language));
            assert_eq!(Analyzer::for_language(language).unwrap().name, analyzer);
        }
        for marker in ["pom.xml", "package.json", "pyproject.toml"] {
            let dir = project(&[(marker, "")]);
            assert_eq!(language_without_atom(dir.path(), dir.path()), None, "{marker}");
        }
    }

    #[test]
    fn an_atom_is_preferred_to_an_analyzer() {
        let dir = project(&[("build.gradle.kts", ""), ("Main.kt", ""), ("app.atom", "PK")]);
        assert_eq!(language_without_atom(dir.path(), dir.path()), None);
        assert_eq!(language_without_atom(&dir.path().join("app.atom"), dir.path()), None);
    }

    #[test]
    fn a_binary_needs_a_blint_report() {
        let dir = project(&[("app.apk", "PK")]);
        let apk = dir.path().join("app.apk");
        assert_eq!(language_without_atom(&apk, &apk).as_deref(), Some("binary"));
        let error = load_or_run("binary", &apk, dir.path()).err().unwrap();
        assert!(error.contains("blint -i"), "{error}");
    }

    #[test]
    fn reports_are_loaded_from_the_reports_directory_or_the_project() {
        let report = |version: &str| format!(r#"{{"tool":{{"name":"golem","version":"{version}"}}}}"#);
        let source = project(&[("golem-report.json", &report("1"))]);
        let empty = project(&[]);
        let backend = load_or_run("go", source.path(), empty.path()).unwrap();
        assert!(backend.summary().contains("golem v1"));
        let reports = project(&[("golem-report.json", &report("2"))]);
        let backend = load_or_run("go", source.path(), reports.path()).unwrap();
        assert!(backend.summary().contains("golem v2"));
        assert_eq!(backend.backend_name(), "golem");
        assert!(load_existing("go", empty.path(), empty.path()).is_none());
    }

    #[test]
    fn a_damaged_report_is_an_error() {
        let dir = project(&[("kosi-report.json", "{")]);
        assert!(load_or_run("kotlin", dir.path(), dir.path()).is_err());
        assert!(load_existing("kotlin", dir.path(), dir.path()).is_none());
    }
}
