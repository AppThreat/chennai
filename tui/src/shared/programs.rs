//! Finding the programs that chennai starts, and naming files so that they understand the name.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Child;
#[cfg(windows)]
use std::process::{Command, Stdio};

/// What Windows can start, in the order in which it looks. npm writes three files for a program:
/// `atom` for a Unix shell, `atom.cmd` and `atom.ps1`. Only the second one starts here.
const WINDOWS_ENDINGS: [&str; 3] = ["exe", "cmd", "bat"];

/// The program that the environment variable `variable` names, if there is such a file.
pub fn given(variable: &str) -> Option<PathBuf> {
    startable(Path::new(&std::env::var_os(variable)?))
}

/// The program `name` in a folder of `PATH`. A relative folder would lead into the project.
pub fn on_path(name: &str) -> Option<PathBuf> {
    in_folders(&std::env::var_os("PATH")?, name, cfg!(windows))
}

/// The file that starts the program at `path`, which on Windows can have an ending that `path`
/// leaves out.
pub fn startable(path: &Path) -> Option<PathBuf> {
    startable_on(path, cfg!(windows))
}

fn in_folders(path: &OsStr, name: &str, windows: bool) -> Option<PathBuf> {
    std::env::split_paths(path)
        .filter(|dir| dir.is_absolute())
        .find_map(|dir| startable_on(&dir.join(name), windows))
}

fn startable_on(path: &Path, windows: bool) -> Option<PathBuf> {
    let has_ending = path.extension().is_some_and(|e| {
        WINDOWS_ENDINGS.iter().chain(&["com", "jar"]).any(|known| e.eq_ignore_ascii_case(known))
    });
    if !windows || has_ending {
        return path.is_file().then(|| path.to_path_buf());
    }
    WINDOWS_ENDINGS.iter().find_map(|ending| {
        let mut file = path.as_os_str().to_os_string();
        file.push(".");
        file.push(ending);
        Some(PathBuf::from(file)).filter(|f| f.is_file())
    })
}

/// Windows looks for a program in the current folder first, and that folder is often the project
/// that is analyzed. The launchers of npm start `node` that way. The variable turns this off for
/// every program that is started from here. Call it before there are threads.
pub fn keep_out_of_the_current_folder() {
    if cfg!(windows) {
        // SAFETY: no other thread runs yet.
        unsafe { std::env::set_var("NoDefaultCurrentDirectoryInExePath", "1") };
    }
}

/// End a program with what it has started. On Windows the engine and the tools of npm run behind a
/// batch file, and ending only that one would leave the program itself running.
pub fn end(child: &mut Child) {
    #[cfg(windows)]
    let _ = Command::new("taskkill")
        .args(["/T", "/F", "/PID", &child.id().to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = child.kill();
    let _ = child.wait();
}

pub trait RealPath {
    /// The absolute path without links. Unlike `canonicalize`, it has no `\\?\` in front on Windows
    /// where that is not needed, because many programs do not understand it.
    fn real_path(&self) -> std::io::Result<PathBuf>;
}

impl RealPath for Path {
    fn real_path(&self) -> std::io::Result<PathBuf> {
        dunce::canonicalize(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_starts_the_file_with_the_ending() {
        let dir = tempfile::tempdir().unwrap();
        for file in ["atom", "atom.cmd", "atom.ps1", "golem.exe", "golem.cmd", "kosi.jar", "only-unix"] {
            std::fs::write(dir.path().join(file), "").unwrap();
        }
        let path = std::env::join_paths([Path::new("relative"), dir.path()]).unwrap();
        let find = |name: &str, windows| {
            in_folders(&path, name, windows).map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
        };
        assert_eq!(find("atom", true).as_deref(), Some("atom.cmd"));
        assert_eq!(find("golem", true).as_deref(), Some("golem.exe"));
        assert_eq!(find("golem.cmd", true).as_deref(), Some("golem.cmd"));
        assert_eq!(find("kosi.jar", true).as_deref(), Some("kosi.jar"));
        assert_eq!(find("only-unix", true), None);
        assert_eq!(find("atom", false).as_deref(), Some("atom"));
        assert_eq!(find("golem", false), None);
    }

    #[test]
    fn a_folder_of_path_that_is_relative_is_left_out() {
        // The tests run in the folder of the crate.
        assert!(Path::new("src/main.rs").is_file());
        assert_eq!(in_folders(OsStr::new("src"), "main.rs", false), None);
    }

    /// What a batch file starts must not outlive it.
    #[cfg(windows)]
    #[test]
    fn a_program_behind_a_batch_file_is_ended_too() {
        let dir = tempfile::tempdir().unwrap();
        let late = dir.path().join("late");
        let inner = dir.path().join("inner.cmd");
        std::fs::write(&inner, format!("@ping -n 4 127.0.0.1 >nul\r\n@echo x>\"{}\"\r\n", late.display())).unwrap();
        let outer = dir.path().join("outer.cmd");
        std::fs::write(&outer, format!("@cmd /D /C \"{}\"\r\n", inner.display())).unwrap();
        let mut child = Command::new(&outer).stdout(Stdio::null()).spawn().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(700));
        end(&mut child);
        std::thread::sleep(std::time::Duration::from_secs(4));
        assert!(!late.exists());
    }

    #[test]
    fn a_real_path_is_one_that_other_programs_understand() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().real_path().unwrap();
        assert!(real.is_absolute() && !real.to_string_lossy().starts_with(r"\\?\"), "{real:?}");
    }
}
