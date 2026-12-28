//! Whether the analysis that is there is still about the code, and making it again when it is not.
//! `chennai scan` and the interfaces use the same analysis and the same stamp beside it, so that
//! none of them makes the other analyze again.
//!
//! Comparing reads the size and time of every file, so an interface does it beside its screen and
//! never before the first one.

use super::{Analyzer, BackendCtx, atom_in};
use crate::shared::places;
use crate::agent::markdown::visible;
use crate::agent::seal;
use crate::bom;
use crate::engine::Engine;
use crate::scan::files::{self, Made, Verdict};
use crate::scan::parts::{self, Inside, Part};
use crate::scan::run::results_of;
use crate::shared::programs::RealPath;
use std::path::{Path, PathBuf};
use sha2::{Digest, Sha256};
use std::time::UNIX_EPOCH;

/// What a session or a command has open, which says where its analysis is.
#[derive(Debug, Clone)]
pub struct Spec {
    /// The folder of the project.
    pub source: PathBuf,
    /// The package of compiled classes that is open by itself.
    pub package: Option<PathBuf>,
    /// Where `chennai scan` of this project writes.
    pub reports_dir: PathBuf,
    /// Whether the user named that folder, which may hold reports that they made.
    pub named_reports: bool,
    /// The language that an analyzer other than atom covers. `None` for atom.
    pub language: Option<String>,
    /// The atom that is open.
    pub atom: Option<PathBuf>,
    /// Whether the user named that atom, which is then not made again.
    pub named_atom: bool,
    /// The engine command, for opening a new atom.
    pub engine: Option<String>,
}

/// Whether the analysis is about the code as it is.
#[derive(Debug, PartialEq, Eq)]
pub enum State {
    Current,
    /// It is not, and why.
    Older(&'static str),
    /// It cannot be told, and why.
    Unknown(&'static str),
}

/// [`Spec`] with what was looked up about the project.
pub struct Subject<'a> {
    spec: &'a Spec,
    analyzer: Option<&'static Analyzer>,
    /// The folder that is analyzed.
    directory: PathBuf,
    part: Part,
}

/// The atom of a project: the named file, the one that chennai made in its reports folder, or one
/// that lies in the project. For a package it is only the one that chennai made of it.
pub fn existing_atom(path: &Path, reports_dir: &Path) -> Option<PathBuf> {
    let own = reports_dir.join(bom::atom_gen::ATOM_FILENAME);
    if super::is_package(path) {
        return Some(own).filter(|own| own.is_file() && files::stamped(reports_dir).is_some());
    }
    if path.is_file() {
        return Some(path.to_path_buf());
    }
    if own.is_file() && files::stamped(reports_dir).is_some() {
        return Some(own);
    }
    atom_in(path).or_else(|| own.is_file().then_some(own))
}

/// The report of the analyzer of `language` that is there, with the names of its files relative to
/// the project.
pub fn existing_report(language: &str, source: &Path, reports_dir: &Path) -> Option<BackendCtx> {
    let report = super::load_existing(language, source, reports_dir)?;
    let directory = files::stamped(reports_dir).map(|made| made.directory).unwrap_or_default();
    Some(match directory.as_str() {
        "" => report,
        _ => Box::new(Inside { report, directory }),
    })
}

/// The program that analyzes.
fn program_of(analyzer: Option<&Analyzer>) -> Option<PathBuf> {
    match analyzer.map(|a| a.name) {
        Some("golem") => crate::golem::runner::find_golem().ok(),
        Some("rusi") => crate::rusi::runner::find_rusi().ok(),
        Some("kosi") => crate::kosi::runner::find_kosi().ok(),
        Some("dosai") => crate::dosai::runner::find_dosai().ok(),
        _ => bom::find_atom().ok(),
    }
}

/// The part and its program, as far as a change of the program can be seen. Empty without one.
fn identity(part: &Part) -> String {
    let Some(program) = program_of(part.analyzer).and_then(|p| p.real_path().ok()) else { return String::new() };
    let state = program.metadata().ok().map(|m| {
        let time = m.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok());
        (m.len(), time.map_or(0, |t| t.as_nanos()))
    });
    // A package of npm can change behind a launcher that stays as it is.
    let version = program.ancestors().skip(1).take(3).find_map(|dir| {
        let manifest = std::fs::read_to_string(dir.join("package.json")).ok()?;
        serde_json::from_str::<serde_json::Value>(&manifest).ok()?["version"].as_str().map(String::from)
    });
    format!("{} {state:?} {}", program.display(), version.unwrap_or_default())
}

/// What the stamp of a part says, where `code` is [`files::code`] of the project and `reports_dir`
/// is the reports folder of the project.
pub(crate) fn made(source: &Path, reports_dir: &Path, part: &Part, code: &str) -> Made {
    // atom reads the BOM when it makes an atom and not when it opens one.
    let bom = part.analyzer.is_none().then(|| bom::uses::bom_for(source, reports_dir)).flatten();
    let bom = bom.and_then(|bom| std::fs::read(bom).ok());
    let bom = bom.map_or_else(String::new, |bom| format!(" bom {:x?}", Sha256::digest(bom).as_slice()));
    let folder = source.real_path().unwrap_or_else(|_| source.to_path_buf());
    Made {
        folder: folder.to_string_lossy().into_owned(),
        directory: part.directory.clone(),
        analyzer: identity(part),
        code: format!("{code} {}{bom}", part.title()),
    }
}

impl Spec {
    /// Where the analysis of `path` is, as the commands find it. `source` and `reports_dir` are
    /// what the user named, `language` is the one of another analyzer than atom, and `atom` is the
    /// atom that is open or to be made.
    pub fn of(
        path: &Path,
        source: Option<&Path>,
        reports_dir: Option<&Path>,
        language: Option<&str>,
        atom: Option<&Path>,
        engine: Option<&str>,
    ) -> Spec {
        let real = |p: &Path| p.real_path().unwrap_or_else(|_| p.to_path_buf());
        let package = super::is_package(path).then(|| real(path));
        let named_atom = language.is_none() && path.is_file() && package.is_none();
        let source = match source {
            Some(source) => real(source),
            // A named atom may lie in the reports folder of its project.
            None if path.is_file() => crate::session::layout::project_around(&real(path.parent().unwrap_or(path))),
            None => real(path),
        };
        Spec {
            // Without links, as the source and the atom are, so that the two can be compared.
            reports_dir: reports_dir.map_or_else(|| places::reports_of(path, &source), places::resolved),
            source,
            package,
            named_reports: reports_dir.is_some(),
            language: language.map(String::from),
            atom: atom.map(real),
            named_atom,
            engine: engine.map(String::from),
        }
    }

    /// What to say about a named atom that does not lie where chennai makes one.
    pub fn named_elsewhere(&self) -> Option<String> {
        let atom = self.atom.as_ref().filter(|_| self.named_atom)?;
        (atom.parent() != Some(self.reports_dir.as_path())).then(|| {
            let state = State::Unknown("chennai did not make it for you");
            sentence(&state, Some("you named this atom, which chennai does not write over")).unwrap_or_default()
        })
    }

    /// Look at the project, which reads the names of all its files.
    pub fn subject(&self) -> Subject<'_> {
        if self.package.is_some() {
            let reports_dir = self.reports_dir.clone();
            let part = Part { name: "the package", language: "jar", analyzer: None, directory: String::new(), reports_dir };
            return Subject { spec: self, analyzer: None, directory: self.source.clone(), part };
        }
        let analyzer = self.language.as_deref().and_then(Analyzer::for_language);
        let found = parts::parts(&self.source, &self.reports_dir).0.into_iter().find(|part| {
            part.analyzer.map(|a| a.name) == analyzer.map(|a| a.name) && (analyzer.is_some() || part.directory.is_empty())
        });
        let part = found.unwrap_or_else(|| Part {
            name: "the code",
            language: bom::atom_gen::language_for(&self.source),
            analyzer,
            directory: String::new(),
            reports_dir: self.reports_dir.clone(),
        });
        let directory = part.directory.split('/').filter(|d| !d.is_empty()).fold(self.source.clone(), |p, d| p.join(d));
        Subject { spec: self, analyzer, directory, part }
    }
}

impl Subject<'_> {
    /// Where the analysis of this part is.
    pub fn reports_dir(&self) -> &Path {
        &self.spec.reports_dir
    }

    /// What is analyzed: the package, or the folder of the project.
    fn input(&self) -> &Path {
        self.spec.package.as_deref().unwrap_or(&self.spec.source)
    }

    /// The state of the code, or `None` where there is too much of it.
    fn code(&self) -> Option<String> {
        match &self.spec.package {
            Some(package) => Some(files::code_of(package)),
            None => files::code(&self.spec.source, &self.spec.reports_dir),
        }
    }

    fn atom_path(&self) -> PathBuf {
        self.reports_dir().join(bom::atom_gen::ATOM_FILENAME)
    }

    fn results(&self) -> Vec<PathBuf> {
        match self.analyzer {
            Some(analyzer) => results_of(analyzer.name, self.reports_dir()),
            None => {
                let atom = self.atom_path();
                let left_out = bom::atom_gen::left_out_path(&atom);
                [atom].into_iter().chain(left_out.is_file().then_some(left_out)).collect()
            }
        }
    }

    /// Whether there is an analysis at all.
    pub fn exists(&self) -> bool {
        match self.analyzer {
            Some(analyzer) => [self.reports_dir(), &self.spec.source].iter().any(|d| d.join(analyzer.report).is_file()),
            None => self.spec.atom.as_ref().is_some_and(|a| a.is_file()) || self.atom_path().is_file(),
        }
    }

    pub fn state(&self) -> State {
        let Some(code) = self.code() else {
            return State::Unknown("the project has too many files to compare");
        };
        // An atom or a report that lies elsewhere than where chennai makes one has no stamp.
        let elsewhere = match self.analyzer {
            Some(analyzer) => !self.reports_dir().join(analyzer.report).is_file(),
            None => self.spec.atom.as_ref().is_some_and(|a| *a != self.atom_path()),
        };
        let verdict = match elsewhere {
            true => Verdict::Unknown,
            false => {
                let made = made(self.input(), self.reports_dir(), &self.part, &code);
                files::compare(&made, self.reports_dir(), &self.results())
            }
        };
        match verdict {
            Verdict::Current => State::Current,
            Verdict::Unknown if self.spec.named_atom || self.spec.named_reports => {
                State::Unknown("chennai did not make it for you")
            }
            Verdict::Unknown => {
                State::Older("this chennai did not make it: it came with the project or is from an earlier version")
            }
            Verdict::Moved => State::Older("it was made for the project in another folder"),
            Verdict::Code => State::Older("files have changed since it was made"),
            Verdict::Analyzer => State::Older("the analyzer has changed since it was made"),
            Verdict::Results => State::Older("its files have changed since it was made"),
        }
    }

    /// Why the analysis is not made again here, although it may be older.
    pub fn barrier(&self) -> Option<String> {
        if self.spec.named_atom {
            return Some("you named this atom, which chennai does not write over".into());
        }
        let stamped = files::stamped(self.reports_dir()).is_some();
        if self.spec.named_reports && self.exists() && !stamped {
            return Some("the folder that you named holds reports that chennai did not make".into());
        }
        let name = self.analyzer.map_or("atom", |a| a.name);
        program_of(self.analyzer).is_none().then(|| format!("{name} is not installed"))
    }

    /// Make the analysis. The one that is there stays when this fails.
    pub fn analyze(&self) -> Result<(), String> {
        let spec = self.spec;
        if places::holds(&spec.reports_dir) {
            seal::refuse_links(self.reports_dir())?;
        }
        let fail = |e: std::io::Error| format!("{}: {e}", self.reports_dir().display());
        std::fs::create_dir_all(self.reports_dir()).map_err(fail)?;
        let code = self.code();
        let made = code.map(|code| made(self.input(), self.reports_dir(), &self.part, &code));
        // Beside the reports, so that its files can be moved into place.
        let staging = crate::shared::run::temp_dir_beside(self.reports_dir()).map_err(fail)?;
        match self.analyzer {
            Some(analyzer) => analyzer.run(&self.directory, staging.path())?,
            None => {
                let atom = staging.path().join(bom::atom_gen::ATOM_FILENAME);
                let made = match &spec.package {
                    Some(package) => bom::atom_gen::generate_package_atom(package, &atom, self.reports_dir()),
                    None => bom::generate_atom(&spec.source, &atom, self.part.language, self.reports_dir()),
                };
                bom::atom_gen::unless_refused(made?)?;
            }
        }
        for entry in std::fs::read_dir(staging.path()).map_err(fail)?.flatten() {
            let to = self.reports_dir().join(entry.file_name());
            if to.symlink_metadata().is_ok_and(|m| m.is_dir()) {
                std::fs::remove_dir_all(&to).map_err(fail)?;
            }
            std::fs::rename(entry.path(), to).map_err(fail)?;
        }
        if self.analyzer.is_some_and(|a| a.name == "rusi") {
            crate::rusi::runner::forget_memory_safety(self.reports_dir());
        }
        // What was made with something missing is made again the next time.
        let whole = self.analyzer.is_none_or(|a| a.name != "golem" || !crate::golem::runner::lacks_modules(self.reports_dir()));
        if let Some(made) = made.filter(|_| whole && crate::shared::sandbox::refusals().is_empty()) {
            files::remember(&made, self.reports_dir(), &self.results());
        }
        Ok(())
    }

    /// Open the analysis that [`Subject::analyze`] made.
    pub fn open(&self) -> Result<Fresh, String> {
        let source = &self.spec.source;
        match self.analyzer {
            Some(analyzer) => {
                let report = analyzer.open_in(self.reports_dir(), &self.directory)?;
                Ok(Fresh::Report(match self.part.directory.as_str() {
                    "" => report,
                    inside => Box::new(Inside { report, directory: inside.to_string() }),
                }))
            }
            None => {
                let atom = self.atom_path();
                let source_text = source.to_string_lossy();
                let command = Engine::resolve_command(self.spec.engine.as_deref()).ok_or("the engine was not found")?;
                let (engine, summary) = crate::pool::atom(&atom, Some(&source_text), &command, &[source])?;
                Ok(Fresh::Atom(engine, summary, atom))
            }
        }
    }
}

/// The atom of the package that `spec` is about, which is made where there is none of the package as
/// it is now.
pub fn atom_of_package(spec: &Spec) -> Result<PathBuf, String> {
    let subject = spec.subject();
    let (atom, folder) = (subject.atom_path(), subject.reports_dir());
    if places::holds(folder) {
        seal::refuse_links(folder)?;
    }
    std::fs::create_dir_all(folder).map_err(|e| format!("{}: {e}", folder.display()))?;
    let _one = seal::lock_analysis(folder)?;
    if subject.state() == State::Current {
        return Ok(atom);
    }
    if !crate::shared::screen_in_use() {
        eprintln!("Analyzing {} with atom...", visible(&subject.input().display().to_string()));
    }
    subject.analyze()?;
    match atom.is_file() {
        true => Ok(atom),
        false => Err("the sandbox refused something to atom, so its atom is not used".into()),
    }
}

static ATOM_COPY: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// Use `atom`, a copy of an analysis of the code as it is, and analyze nothing that it holds. A run
/// that an interface started gets one, since the interface has the atom itself open and locked.
pub fn use_atom_copy(atom: PathBuf) {
    let _ = ATOM_COPY.set(atom);
}

pub fn atom_copy() -> Option<&'static Path> {
    ATOM_COPY.get().map(PathBuf::as_path)
}

/// The atom that the copy of an interface was made of, with when that file was made.
static COPIED: std::sync::OnceLock<(PathBuf, Option<std::time::SystemTime>)> = std::sync::OnceLock::new();

fn made_at(file: &Path) -> Option<std::time::SystemTime> {
    std::fs::metadata(file).and_then(|m| m.created()).ok()
}

/// Let the copy stand in for `atom` in an interface: for the first project that asks, which is the
/// one that the copy was made of. Returns whether it does.
pub(crate) fn stand_in_for(atom: &Path) -> bool {
    atom_copy().is_some() && COPIED.get_or_init(|| (atom.to_path_buf(), made_at(atom))).0 == atom
}

/// The copy that the engine opens in place of `atom`, until the analysis is made again.
pub(crate) fn copy_for(atom: &Path) -> Option<&'static Path> {
    let (copied, made) = COPIED.get()?;
    atom_copy().filter(|_| copied == atom && *made == made_at(atom))
}

/// A new analysis, open.
pub enum Fresh {
    Report(BackendCtx),
    Atom(std::sync::Arc<std::sync::Mutex<Engine>>, crate::model::Summary, PathBuf),
}

/// What is wrong with an analysis that is not current.
pub(crate) fn found(state: &State) -> Option<String> {
    match state {
        State::Current => None,
        State::Older(why) => Some(format!("This analysis is older than the code: {why}.")),
        State::Unknown(why) => Some(format!("This analysis could not be checked against the code: {why}.")),
    }
}

/// What to say about an analysis that stays as it is.
pub fn sentence(state: &State, barrier: Option<&str>) -> Option<String> {
    let found = found(state)?;
    Some(match barrier {
        Some(barrier) => format!("{found} It was not made again, because {barrier}."),
        None => format!("{found} `:analyze` makes it again."),
    })
}

/// What to say about an analysis that a command uses as it is, without making it again.
pub fn older(spec: &Spec) -> Option<String> {
    if let Some(note) = spec.named_elsewhere() {
        return Some(note);
    }
    let subject = spec.subject();
    if !subject.exists() {
        return None;
    }
    sentence(&subject.state(), None)
}

/// For a command that runs to its end: make the analysis again when it is older than the code, and
/// return what to say when it stays as it is. An analysis by another analyzer than atom that is
/// not there yet is made too.
pub fn bring_up_to_date(spec: &Spec) -> Option<String> {
    if let Some(note) = spec.named_elsewhere() {
        return Some(note);
    }
    let subject = spec.subject();
    let exists = subject.exists();
    let made_first = subject.analyzer.is_some() || spec.package.is_some();
    if !exists && (!made_first || subject.barrier().is_some()) {
        return None;
    }
    let _one = seal::lock_analysis(subject.reports_dir()).ok()?;
    let state = if exists { subject.state() } else { State::Older("there is none yet") };
    if state == State::Current {
        return None;
    }
    let barrier = subject.barrier();
    if barrier.is_some() || (exists && matches!(state, State::Unknown(_))) {
        return sentence(&state, barrier.as_deref());
    }
    let what = spec.package.as_ref().unwrap_or(&subject.directory);
    eprintln!("Analyzing {}...", visible(&what.display().to_string()));
    let failed = subject.analyze().err()?;
    let before = sentence(&state, None).unwrap_or_default();
    Some(format!("Analyzing the code again failed: {}. {before}", visible(&failed)))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A Go project with a report of golem that this chennai made for it.
    pub(crate) fn analyzed(root: &Path) -> Spec {
        std::fs::write(root.join("go.mod"), "module m\n").unwrap();
        std::fs::write(root.join("main.go"), "package main\n").unwrap();
        let spec = Spec::of(root, None, None, Some("go"), None, None);
        std::fs::create_dir_all(&spec.reports_dir).unwrap();
        std::fs::write(spec.reports_dir.join("golem-report.json"), "{}").unwrap();
        let subject = spec.subject();
        let code = files::code(&spec.source, &spec.reports_dir).unwrap();
        let made = made(&spec.source, &spec.reports_dir, &subject.part, &code);
        files::remember(&made, &spec.reports_dir, &subject.results());
        spec
    }

    #[test]
    fn an_analysis_is_older_when_the_code_changed_or_the_folder_moved() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("p");
        std::fs::create_dir(&root).unwrap();
        let spec = analyzed(&root);
        assert_eq!(spec.subject().state(), State::Current);

        std::fs::write(root.join("main.go"), "package main\n\nfunc main() {}\n").unwrap();
        assert_eq!(spec.subject().state(), State::Older("files have changed since it was made"));

        let moved = dir.path().join("q");
        std::fs::rename(&root, &moved).unwrap();
        let spec = Spec::of(&moved, None, None, Some("go"), None, None);
        assert_eq!(spec.subject().state(), State::Older("it was made for the project in another folder"));
    }

    #[test]
    fn a_report_made_by_hand_is_kept_and_said_to_be_unchecked() {
        let dir = tempfile::tempdir().unwrap();
        let (root, reports) = (dir.path().join("p"), dir.path().join("made-by-hand"));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&reports).unwrap();
        std::fs::write(reports.join("golem-report.json"), "{}").unwrap();
        let spec = Spec::of(&root, None, Some(&reports), Some("go"), None, None);
        let note = bring_up_to_date(&spec).unwrap();
        assert!(note.contains("could not be checked") && note.contains("chennai did not make"), "{note}");
        assert_eq!(std::fs::read_to_string(reports.join("golem-report.json")).unwrap(), "{}");
    }

    #[cfg(unix)]
    #[test]
    fn a_reports_folder_named_through_a_link_holds_the_atom_that_chennai_made() {
        let dir = tempfile::tempdir().unwrap();
        let (root, reports, link) = (dir.path().join("p"), dir.path().join("reports"), dir.path().join("link"));
        std::fs::create_dir(&root).unwrap();
        std::fs::create_dir(&reports).unwrap();
        std::os::unix::fs::symlink(dir.path(), &link).unwrap();
        std::fs::write(reports.join("app.atom"), "atom").unwrap();
        for named in [link.join("reports"), reports.clone()] {
            let atom = link.join("reports/app.atom");
            let spec = Spec::of(&atom, Some(&root), Some(&named), None, Some(&atom), None);
            assert_eq!(spec.named_elsewhere(), None);
        }
    }

    #[test]
    fn a_package_is_analyzed_by_itself_and_only_an_atom_that_chennai_made_of_it_counts() {
        let dir = tempfile::tempdir().unwrap();
        let jar = dir.path().join("app.jar");
        std::fs::write(&jar, "one").unwrap();
        let spec = Spec::of(&jar, None, None, None, None, None);
        assert_eq!(spec.package, Some(jar.real_path().unwrap()));
        assert!(!spec.named_atom && spec.reports_dir.parent().unwrap().ends_with(".chen/chennai-reports/files"));
        std::fs::create_dir_all(&spec.reports_dir).unwrap();
        std::fs::write(spec.reports_dir.join("app.atom"), "atom").unwrap();
        // It could have come with the project.
        assert_eq!(existing_atom(&jar, &spec.reports_dir), None);

        let subject = spec.subject();
        assert_eq!(subject.part.language, "jar");
        let made = made(subject.input(), &spec.reports_dir, &subject.part, &subject.code().unwrap());
        files::remember(&made, &spec.reports_dir, &subject.results());
        assert_eq!(subject.state(), State::Current);
        assert_eq!(existing_atom(&jar, &spec.reports_dir), Some(spec.reports_dir.join("app.atom")));
        // Another file beside it changes nothing, and another content does.
        std::fs::write(dir.path().join("a.py"), "x = 1").unwrap();
        assert_eq!(subject.state(), State::Current);
        std::fs::write(&jar, "another").unwrap();
        assert_eq!(subject.state(), State::Older("files have changed since it was made"));
    }

    #[test]
    fn a_named_atom_stays_and_the_one_of_chennai_comes_before_one_in_the_project() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let reports = root.join(".chen/chennai-reports");
        std::fs::create_dir_all(&reports).unwrap();
        let (theirs, own) = (root.join("app.atom"), reports.join("app.atom"));
        std::fs::write(&theirs, "theirs").unwrap();
        std::fs::write(&own, "own").unwrap();
        // Without a stamp nothing says that chennai made the one in the reports folder.
        assert_eq!(existing_atom(root, &reports), Some(theirs.clone()));
        let made = Made { folder: String::new(), directory: String::new(), analyzer: String::new(), code: String::new() };
        files::remember(&made, &reports, std::slice::from_ref(&own));
        assert_eq!(existing_atom(root, &reports), Some(own));

        let spec = Spec::of(&theirs, None, None, None, Some(&theirs), None);
        let note = bring_up_to_date(&spec).unwrap();
        assert!(note.contains("you named this atom"), "{note}");
    }
}
