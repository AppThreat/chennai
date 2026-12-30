//! dep-scan over the project: known vulnerabilities of its packages, memory safety of its native
//! code, and the transition to post-quantum cryptography.
//!
//! [`run`] starts the program beside the interface and only when it is asked for. [`kept`] is where
//! its results stay between sessions, and [`assess`] makes of them what the interfaces show.
//! [`table`] is that for the terminal.

pub mod assess;
pub mod kept;
pub mod run;
pub mod table;
#[cfg(all(test, unix))]
pub(crate) mod tests;

pub use assess::{Assessment, Part, PartKind, Row, State};
pub use run::Progress;

use crate::agent::markdown::visible;
use crate::shared::programs;
use std::path::PathBuf;

/// Names the program to start instead of looking for it.
pub const VARIABLE: &str = "DEPSCAN_CMD";
/// How to get it, as its documentation says.
pub const INSTALL: &str = "pip install owasp-depscan";
/// What starting it with the network means, for everywhere that it is offered.
pub const NETWORK: &str = "It uses the network to fetch the vulnerability database when there is none or it is \
    older than two days, which can be several gigabytes and take a while. The project itself is not shown to that step.";
/// The same in the few words of a list.
pub const NETWORK_SHORT: &str = "Vulnerabilities, memory safety, post-quantum. Fetches a large database when it is old";

/// What dep-scan is asked to look at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    Vulnerabilities,
    Reachability,
    Crypto,
    MemorySafety,
}

impl Check {
    pub const ALL: [Check; 4] = [Check::Vulnerabilities, Check::Reachability, Check::Crypto, Check::MemorySafety];

    /// The name that dep-scan has for it, on its command line and in what its doctor says.
    pub fn name(self) -> &'static str {
        match self {
            Check::Vulnerabilities => "vulnerabilities",
            Check::Reachability => "reachability",
            Check::Crypto => "crypto",
            Check::MemorySafety => "memory-safety",
        }
    }

    pub fn by_name(name: &str) -> Option<Check> {
        Check::ALL.into_iter().find(|c| c.name() == name)
    }

    /// How to get what the check needs besides dep-scan.
    pub fn remedy(self) -> &'static str {
        match self {
            Check::MemorySafety => "Install atom with `npm install -g @appthreat/atom`, then scan again.",
            _ => "Install cdxgen with `npm install -g @cdxgen/cdxgen`, then scan again.",
        }
    }
}

/// The program: the one that the user names, or else the one on `PATH` outside of the project.
pub fn find() -> Result<PathBuf, String> {
    programs::given("DEPSCAN_CMD")
        .or_else(|| programs::on_path("depscan"))
        .or_else(|| programs::on_path("dep-scan"))
        .ok_or_else(|| {
            format!(
                "dep-scan was not found. Install version 7 or later with `{INSTALL}` (Python 3.11 or later), or name \
                 the program with {VARIABLE}"
            )
        })
}

/// Untrusted text as one line that is safe to show.
fn line(text: &str) -> String {
    visible(&text.split_whitespace().collect::<Vec<_>>().join(" "))
}
