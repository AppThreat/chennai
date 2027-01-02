//! The plan for the helper in the container, and what it says.
//!
//! The helper is the crate `fuzz-runner`. Its plan is a file of lines `key value`. It answers with
//! lines whose parts are between tabs, with `\t`, `\n`, `\r` and `\\` written out in them:
//!
//! | line | parts |
//! |---|---|
//! | `ran` | the number of a file, and how it ended |
//! | `found` | the number of an input, and how it ended |
//! | `at` | the next input, the inputs done, the failures, and the batches that failed for no one input |
//! | `end` | `done`, `time`, `inputs`, `failures`, or `gone` when a failure did not happen again |
//! | `error` | why nothing was run |
//!
//! How a run ended is seven parts: the kind of the failure or `-`, its signature, its summary, the
//! exit status, the milliseconds, the kilobytes, and the name of what was kept of it in `/out`.
//!
//! The program under test cannot write these lines, but what it prints decides some of their parts. They
//! are data like all of its output.

use std::fmt::Write;

#[derive(Debug, Clone, Default)]
pub struct Plan(String);

impl Plan {
    pub fn new(mode: &str) -> Self {
        Plan(format!("mode {mode}\n"))
    }

    pub fn set(&mut self, key: &str, value: impl std::fmt::Display) -> &mut Self {
        let value = value.to_string().replace('\n', " ");
        let _ = writeln!(self.0, "{key} {value}");
        self
    }

    pub fn all<T: std::fmt::Display>(&mut self, key: &str, values: impl IntoIterator<Item = T>) -> &mut Self {
        for value in values {
            self.set(key, value);
        }
        self
    }

    pub fn text(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ran {
    pub number: u64,
    /// `None` when it did not fail.
    pub kind: Option<String>,
    pub signature: String,
    pub summary: String,
    pub exit: String,
    pub milliseconds: u64,
    pub kilobytes: u64,
    pub kept: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Said {
    Ran(Ran),
    Found(Ran),
    At { next: u64, done: u64, failing: u64, unstable: u64 },
    End(String),
    Error(String),
}

fn plain(part: &str) -> String {
    let mut out = String::new();
    let mut chars = part.chars();
    while let Some(c) = chars.next() {
        match (c, if c == '\\' { chars.next() } else { None }) {
            (_, Some('t')) => out.push('\t'),
            (_, Some('n')) => out.push('\n'),
            (_, Some('r')) => out.push('\r'),
            (_, Some(c)) => out.push(c),
            (c, None) => out.push(c),
        }
    }
    out
}

/// The name of a file that the helper keeps. Anything else is not one of its own.
fn is_kept(name: &str) -> bool {
    name.len() < 60 && !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

/// Read a line. One that is not of the protocol is `None`.
pub fn read(line: &str) -> Option<Said> {
    let parts: Vec<String> = line.split('\t').map(plain).collect();
    let number = |at: usize| parts.get(at)?.parse::<u64>().ok();
    Some(match parts.first()?.as_str() {
        word @ ("ran" | "found") if parts.len() == 9 && is_kept(&parts[8]) => {
            let ran = Ran {
                number: number(1)?,
                kind: Some(parts[2].clone()).filter(|k| k != "-"),
                signature: parts[3].clone(),
                summary: parts[4].clone(),
                exit: parts[5].clone(),
                milliseconds: number(6)?,
                kilobytes: number(7)?,
                kept: parts[8].clone(),
            };
            if word == "ran" { Said::Ran(ran) } else { Said::Found(ran) }
        }
        "at" => Said::At { next: number(1)?, done: number(2)?, failing: number(3)?, unstable: number(4)? },
        "end" => Said::End(parts.get(1)?.clone()),
        "error" => Said::Error(parts.get(1)?.clone()),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_of_the_helper() {
        let line = "found\t12\tpanic\tpanic|x|f\ta \\\\ b\\tc\t2\t5\t900\tm-12";
        let Some(Said::Found(ran)) = read(line) else { panic!() };
        assert_eq!((ran.number, ran.kind.as_deref(), ran.summary.as_str()), (12, Some("panic"), "a \\ b\tc"));
        let Some(Said::Ran(ran)) = read("ran\t0\t-\t\t\t0\t5\t900\t0-0") else { panic!() };
        assert_eq!(ran.kind, None);
        assert_eq!(read("end\ttime"), Some(Said::End("time".into())));
        for strange in ["", "ran", "found\t1\tx\t\t\t\t1\t1\t../../etc", "at\tx\t1\t1\t1", "hello\t1"] {
            assert_eq!(read(strange), None, "{strange}");
        }
    }

    #[test]
    fn a_value_cannot_add_a_line_to_the_plan() {
        let mut plan = Plan::new("each");
        plan.set("arg", "x\nmode mutate");
        assert_eq!(plan.text(), "mode each\narg x mode mutate\n");
    }
}
