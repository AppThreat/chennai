//! `chennai fuzz`: run one function or program of a project on many damaged inputs, and report what
//! fails again in a new process.
//!
//! A fuzz run executes the code of the project, which no scan does. It happens only when the person
//! gives `--allow-fuzz`, and only in a container without a network: see [`container`]. Nothing here
//! falls back to running without one, and no configuration, variable or project file turns it on.
//!
//! A *target* is a folder with a `target.toml` ([`spec`]), a harness that gives a file to the code, and
//! optionally a generator of valid files and files with one suspected defect each. `prepare` writes one
//! and a person can edit it. A *run* ([`run`]) builds it, checks the valid files first, mutates them,
//! and judges each failure in fresh processes ([`judge`]). What it found is kept as [`Run`].

pub mod advisory;
mod ask;
pub mod client;
pub mod container;
pub mod deps;
pub mod existing;
pub mod finding;
pub mod fix;
pub mod judge;
pub mod jars;
pub mod known;
pub mod languages;
pub mod hunt;
mod layers;
pub mod refute;
mod named;
pub mod nuget;
pub mod page;
pub mod prepare;
pub mod run;
pub mod runner;
pub mod spec;
pub mod store;
pub mod targets;
pub mod templates;
pub mod words;
#[cfg(test)]
mod tests;

use chennai_fuzz::failure::Kind;
use serde::{Deserialize, Serialize};

pub const SCHEMA: &str = "chennai.fuzz.run.v1";

/// Why a run was not made. The command line ends with status 2 for it.
pub const NOT_ALLOWED: &str = "A fuzz run executes the code of this project, in a container without a network. Allow it \
with --allow-fuzz.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum State {
    #[default]
    Building,
    Checking,
    Running,
    Judging,
    /// Stopped before its time was up. It goes on with `chennai fuzz resume`.
    Paused,
    Done,
    Stopped,
    Failed,
}

impl State {
    pub fn is_over(self) -> bool {
        matches!(self, State::Paused | State::Done | State::Stopped | State::Failed)
    }
}

/// What is known about a failure.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// It happened in each of three new processes.
    Confirmed,
    /// It happened in some of them.
    Flaky,
    /// It did not happen again.
    NotRepeated,
    /// It was not judged, because the run ended first.
    #[default]
    Candidate,
}

/// A frame of a stack, with the file relative to the project where it is in it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Place {
    pub function: String,
    pub file: String,
    pub line: Option<u32>,
    /// The package that the file is of, when it is not one of the project.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
}

/// A failure, and the input that causes it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Found {
    pub id: String,
    pub verdict: Verdict,
    /// The name of a [`Kind`].
    pub kind: String,
    /// One line in the words of the program.
    pub summary: String,
    pub cwe: String,
    pub signature: String,
    /// The code of the project and its packages on the stack, the innermost first.
    pub stack: Vec<Place>,
    /// Where the input came from, such as a case or the number of a mutation.
    pub origin: String,
    /// The input, relative to the folder of the run.
    pub input: String,
    /// The name of the file as the reader got it, where it had one.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    pub bytes: u64,
    /// The same failure with a smaller or less changed input.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimized: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimized_bytes: Option<u64>,
    /// How many of how many new processes failed in this way.
    pub repeated: (u32, u32),
    pub milliseconds: u64,
    pub memory_kb: u64,
    /// The end of what the program printed.
    pub output: String,
    /// The records that a reader left out without an error.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lost: Vec<String>,
    /// Whether the tool that owns the format accepts the file, by the word of who wrote the case.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted: Option<bool>,
    /// What came of trying to disprove it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review: Option<refute::Review>,
}

impl Found {
    pub fn kind(&self) -> Option<Kind> {
        Kind::parse(&self.kind)
    }

    /// The best input to repeat it with.
    pub fn best(&self) -> &str {
        self.minimized.as_deref().unwrap_or(&self.input)
    }

    pub fn corrupts_memory(&self) -> bool {
        matches!(self.cwe.as_str(), "CWE-416" | "CWE-415" | "CWE-787")
    }

    /// The place to name: where it failed. A hang is somewhere else each time that it is looked at, so
    /// for one it is the function that the project was entered by.
    pub fn place(&self) -> Option<&Place> {
        if self.kind == "hang" { self.stack.last() } else { self.stack.first() }
    }

    /// The same, in the code of the project.
    pub fn own_place(&self) -> Option<&Place> {
        let mut own = self.stack.iter().filter(|p| p.package.is_none());
        if self.kind == "hang" { own.next_back() } else { own.next() }
    }

    /// The package that failed, when it was not the project.
    pub fn package(&self) -> Option<&str> {
        self.place()?.package.as_deref()
    }
}

/// How a valid file, or a file with one suspected defect, was read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Case {
    pub name: String,
    pub about: String,
    /// A valid file, which has to be read without trouble before anything else counts.
    pub control: bool,
    /// `None` when it was read, or refused with an error, as it should be.
    /// The input of a failure that an earlier run confirmed has the id of that as its name.
    pub failed: Option<String>,
}

/// The failure of an earlier run that a case is an input of: the one that was made smaller has its id as
/// its name, and the first one has `-first` behind it.
pub fn id_of_case(name: &str) -> Option<&str> {
    let id = name.strip_suffix("-first").unwrap_or(name);
    let digits = id.strip_prefix("fuzz-")?;
    (digits.len() == 8 && digits.bytes().all(|b| b.is_ascii_hexdigit())).then_some(id)
}

/// What a fuzzer that the image or the project has did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Native {
    /// `go test -fuzz` or `libFuzzer`.
    pub name: String,
    pub executions: u64,
    pub seconds: u64,
    /// What it counts as coverage, in its own words.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage: Option<String>,
}

/// A run, as it is kept in `run.json` of its folder.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Run {
    pub schema: String,
    pub id: String,
    pub target: String,
    pub language: String,
    pub about: String,
    pub function: String,
    pub file: String,
    pub line: Option<u32>,
    pub state: State,
    /// What ended it, such as the time, or why it failed.
    pub ended_by: String,
    /// Seconds since 1970.
    pub started: i64,
    pub updated: i64,
    pub image: String,
    pub seed: u64,
    /// The first input that was not tried.
    pub next: u64,
    pub executions: u64,
    /// The time spent on inputs, and the time that there is for it.
    pub seconds: u64,
    pub budget: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native: Option<Native>,
    /// Batches that failed though none of their inputs did by itself.
    pub unstable: u64,
    /// What a valid input takes, in kilobytes.
    pub usual_kb: u64,
    /// What the program takes until it reads an input, in milliseconds.
    pub start_ms: u64,
    pub cases: Vec<Case>,
    pub results: Vec<Found>,
    /// What a reader has to know about what was not tested.
    pub notes: Vec<String>,
    /// Who wrote the harness: `chennai`, `model`, `person` or `project`.
    pub written_by: String,
    /// Who the attacker is, in the words of the person, or nothing for an outsider.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub attacker: String,
    /// What the person asked for, when they said it in their own words.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub request: String,
    /// The run is over, and its results are being reviewed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reviewing: bool,
}

impl Run {
    /// The failures of earlier runs whose input was tried again and does not fail in that way any more.
    pub fn repaired(&self) -> Vec<&str> {
        let fails = |id: &str| self.results.iter().any(|r| r.id == id);
        let over = matches!(self.state, State::Done | State::Stopped) && self.covered();
        let failed = |id: &str| self.cases.iter().any(|c| c.failed.is_some() && id_of_case(&c.name) == Some(id));
        let mut ids: Vec<&str> = self.cases.iter().filter(|_| over).filter_map(|c| id_of_case(&c.name)).collect();
        ids.dedup();
        ids.retain(|id| !fails(id) && !failed(id));
        ids
    }

    /// Whether a refuter is at work. One that was cut off says nothing for a long time.
    pub fn is_reviewed_now(&self) -> bool {
        self.reviewing && run::now() - self.updated < 15 * 60
    }

    pub fn confirmed(&self) -> impl Iterator<Item = &Found> {
        self.results.iter().filter(|r| r.verdict == Verdict::Confirmed)
    }

    /// Whether the code was reached at all. Without it an empty list of results says nothing.
    pub fn covered(&self) -> bool {
        self.executions + self.native.as_ref().map_or(0, |n| n.executions) > 0
            && self.cases.iter().all(|c| !c.control || c.failed.is_none())
    }
}

/// What a run may use. A target can ask for less and never for more.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub seconds: u64,
    pub input_ms: u64,
    pub memory_mb: u64,
    pub processors: u64,
    pub processes: u64,
    /// The work folder, with the build.
    pub disk_mb: u64,
    /// The inputs that are kept.
    pub corpus_mb: u64,
    pub build_seconds: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            seconds: 300,
            input_ms: 2000,
            memory_mb: 2048,
            processors: 2,
            processes: 256,
            disk_mb: 1024,
            corpus_mb: 256,
            build_seconds: 600,
        }
    }
}

/// A run stops when less than this is left on the disk.
pub const FREE_DISK_MB: u64 = 5 * 1024;
/// A failure that is called a hang still runs after this time.
pub const HANG_MS: u64 = 10_000;
/// Memory counts as a defect above this, and above a thousand times the input.
pub const MEMORY_KB: u64 = 256 * 1024;
pub const MEMORY_RATIO: u64 = 1000;
