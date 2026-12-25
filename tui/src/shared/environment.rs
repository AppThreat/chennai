//! The environment of chennai, with variables that were added while it runs.
//!
//! A desktop program that was not started from a terminal learns the `PATH` of the user after it
//! has started, when other threads run and the environment of the process cannot be changed. What
//! it learns is kept here, is seen by what looks for programs and settings, and is given to the
//! programs that chennai starts.

use std::ffi::{OsStr, OsString};
use std::process::Command;
use std::sync::OnceLock;

static ADDED: OnceLock<Vec<(OsString, OsString)>> = OnceLock::new();

/// Set the added variables. The first call is the one that counts.
pub fn add(variables: Vec<(OsString, OsString)>) {
    let _ = ADDED.set(variables);
}

fn added() -> &'static [(OsString, OsString)] {
    ADDED.get().map_or(&[], Vec::as_slice)
}

/// As [`std::env::var_os`].
pub fn var_os(name: impl AsRef<OsStr>) -> Option<OsString> {
    let name = name.as_ref();
    let found = added().iter().find(|(n, _)| n == name).map(|(_, value)| value.clone());
    found.or_else(|| std::env::var_os(name))
}

/// As [`std::env::var`], with nothing for a value that is not Unicode.
pub fn var(name: &str) -> Option<String> {
    var_os(name)?.into_string().ok()
}

/// As [`std::env::vars_os`].
pub fn vars_os() -> Vec<(OsString, OsString)> {
    merged(std::env::vars_os(), added())
}

fn merged(own: impl Iterator<Item = (OsString, OsString)>, added: &[(OsString, OsString)]) -> Vec<(OsString, OsString)> {
    let mut all: Vec<_> = own.filter(|(name, _)| !added.iter().any(|(n, _)| n == name)).collect();
    all.extend_from_slice(added);
    all
}

/// Give the added variables to `command`. What it sets or removes afterwards counts.
pub fn apply(command: &mut Command) {
    command.envs(added().iter().map(|(name, value)| (name, value)));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_added_variable_replaces_the_one_of_the_process() {
        let pair = |a: &str, b: &str| (OsString::from(a), OsString::from(b));
        let own = [pair("PATH", "/usr/bin"), pair("HOME", "/home/u")];
        let all = merged(own.into_iter(), &[pair("PATH", "/opt/bin"), pair("JAVA_HOME", "/opt/java")]);
        assert_eq!(all, [pair("HOME", "/home/u"), pair("PATH", "/opt/bin"), pair("JAVA_HOME", "/opt/java")]);
    }
}
