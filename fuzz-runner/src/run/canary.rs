//! A program and a file that only an input can name, to see what an input can do.
//!
//! The program `chennai-mark` is on the path of whatever is run. It notes that it ran, and does nothing
//! else. So when it ran, the input got a command executed, which no reading of text shows as well. A
//! file `/tmp/chennai-mark` exists only when the program under test wrote where its input said.

use std::fs;
use std::path::Path;

pub const NAME: &str = "chennai-mark";
const FOLDER: &str = "/tmp/.chennai/bin";
const RAN: &str = "/tmp/.chennai/ran";
const WRITTEN: &str = "/tmp/chennai-mark";

/// When this program was started by that name.
pub fn is_called() -> bool {
    let name = std::env::args_os().next().unwrap_or_default();
    if Path::new(&name).file_name().is_none_or(|n| n != NAME) {
        return false;
    }
    let _ = fs::write(RAN, "1");
    true
}

/// Lay it out. Without it nothing else changes, as on a system that lets no link be made.
#[cfg(target_os = "linux")]
pub fn lay_out() {
    let (Ok(own), Ok(())) = (std::env::current_exe(), fs::create_dir_all(FOLDER)) else { return };
    let _ = std::os::unix::fs::symlink(own, Path::new(FOLDER).join(NAME));
}

#[cfg(not(target_os = "linux"))]
pub fn lay_out() {}

/// The path of a program under test.
pub fn path() -> String {
    let path = std::env::var("PATH").unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".into());
    format!("{path}:{FOLDER}")
}

/// What an input did since this was last asked, in the words of a failed check.
pub fn seen() -> Option<String> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    if fs::remove_file(RAN).is_ok() {
        return Some("the input gets a command executed: the program chennai-mark ran".into());
    }
    let there = fs::symlink_metadata(WRITTEN).ok()?;
    let _ = if there.is_dir() { fs::remove_dir_all(WRITTEN) } else { fs::remove_file(WRITTEN) };
    Some("the input gets a file outside of its folder written: /tmp/chennai-mark".into())
}
