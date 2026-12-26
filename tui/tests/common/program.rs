//! Programs that a test writes and then starts.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

/// Write an executable file. Another process does it: a file that this one had open for writing can be
/// inherited by a program that a test beside it starts at that moment, and Linux does not start a file that
/// is open for writing ("Text file busy").
pub fn write(path: impl AsRef<Path>, text: impl AsRef<str>) {
    let mut child = Command::new("/bin/sh")
        .args(["-c", "/bin/cat > \"$0\" && /bin/chmod 755 \"$0\""])
        .arg(path.as_ref())
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(text.as_ref().as_bytes()).unwrap();
    assert!(child.wait().unwrap().success(), "{} was not written", path.as_ref().display());
}
