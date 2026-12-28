//! Finding the programs that chennai starts, and naming files so that they understand the name.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

/// What Windows can start, in the order in which it looks. npm writes three files for a program:
/// `atom` for a Unix shell, `atom.cmd` and `atom.ps1`. Only the second one starts here.
const WINDOWS_ENDINGS: [&str; 3] = ["exe", "cmd", "bat"];

/// The program that the environment variable `variable` names, if there is such a file.
pub fn given(variable: &str) -> Option<PathBuf> {
    startable(Path::new(&super::environment::var_os(variable)?))
}

/// The program `name` in a folder of `PATH` outside of the analyzed project.
pub fn on_path(name: &str) -> Option<PathBuf> {
    // Without a project it is not known which folders may not give a program.
    super::context::current()?;
    let project = super::sandbox::project();
    let found = in_folders(&path_outside(project.as_deref())?, name, cfg!(windows));
    if let Some(first) = super::environment::var_os("PATH").and_then(|path| in_folders(&path, name, cfg!(windows)))
        && Some(&first) != found.as_ref()
    {
        let shown = crate::agent::markdown::visible(&first.display().to_string());
        super::sandbox::tell(name, format!("[chennai] {shown} is not used, because it lies in the analyzed project."));
    }
    found
}

/// The program `name` in a folder of `PATH` that lies in none of the folders `kept_out`.
pub fn on_path_outside(name: &str, kept_out: &[PathBuf]) -> Option<PathBuf> {
    let folders = std::env::split_paths(&std::env::var_os("PATH")?).collect();
    let folders = kept_out.iter().fold(folders, |left: Vec<PathBuf>, root| outside(left.into_iter(), Some(root)));
    in_folders(&std::env::join_paths(folders).ok()?, name, cfg!(windows))
}

/// The folder of the program `exe`, and for one inside a macOS application also the folder that
/// holds the application, where the other programs of a release are. When `exe` was started
/// through a link, such as one to the chennai inside chennai.app, those of its target follow.
pub fn own_folders(exe: &Path) -> Vec<PathBuf> {
    let mut out = folders_of(exe);
    if let Ok(real) = exe.real_path()
        && real != exe
    {
        for folder in folders_of(&real) {
            if !out.contains(&folder) {
                out.push(folder);
            }
        }
    }
    out
}

fn folders_of(exe: &Path) -> Vec<PathBuf> {
    let Some(own) = exe.parent() else { return Vec::new() };
    let mut out = vec![own.to_path_buf()];
    if own.ends_with("Contents/MacOS") {
        let application = own.ancestors().nth(2).filter(|a| a.extension().is_some_and(|e| e == "app"));
        out.extend(application.and_then(Path::parent).map(Path::to_path_buf));
    }
    out
}

/// The analyzer `name` that npm installs together with cdxgen, which is not on `PATH`.
pub fn beside_cdxgen(name: &str) -> Option<PathBuf> {
    super::context::current()?;
    let project = super::sandbox::project();
    let mut modules = super::sandbox::global_modules(project.as_deref());
    if let Some(cdxgen) = given("CDXGEN_CMD").or_else(|| on_path("cdxgen")) {
        // A link leads to .../@cdxgen/cdxgen/bin/cdxgen.js. On Windows a script lies beside
        // node_modules, or in node_modules/.bin.
        let real = cdxgen.real_path().ok();
        let package = real.as_deref().and_then(|file| file.ancestors().nth(2)).map(Path::to_path_buf);
        let scope = package.as_deref().and_then(Path::parent).and_then(Path::parent).map(Path::to_path_buf);
        let folder = cdxgen.parent().map(Path::to_path_buf);
        let own = package.map(|p| p.join("node_modules")).into_iter().chain(scope);
        let beside = folder.into_iter().flat_map(|f| [f.join("node_modules"), f.join("..")]);
        modules.splice(0..0, own.chain(beside));
    }
    let project = project.and_then(|p| p.real_path().ok());
    in_plugins(&modules, name).filter(|found| {
        found.real_path().is_ok_and(|real| !project.is_some_and(|p| real.starts_with(p)))
    })
}

/// The analyzer `name` in the plugins of cdxgen for this machine, below one of the folders `modules`.
fn in_plugins(modules: &[PathBuf], name: &str) -> Option<PathBuf> {
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    };
    // npm installs only the package for the C library of the machine.
    let systems: &[&str] = match std::env::consts::OS {
        "macos" => &["darwin"],
        "windows" => &["windows"],
        _ => &["linux", "linuxmusl"],
    };
    modules.iter().find_map(|folder| {
        let places = [folder.join("@cdxgen"), folder.join("@cdxgen/cdxgen/node_modules/@cdxgen")];
        places.iter().flat_map(|place| systems.iter().map(move |system| (place, system))).find_map(|(place, system)| {
            let plugins = place.join(format!("cdxgen-plugins-bin-{system}-{arch}")).join("plugins");
            let file = plugins.join(name).join(format!("{name}-{system}-{arch}{}", std::env::consts::EXE_SUFFIX));
            file.is_file().then_some(file)
        })
    })
}

/// `PATH` without the folders that are relative or lie in the project or in another project that is
/// open, whose programs are not the user's. `node_modules/.bin` of a project is often on it.
pub fn path_outside(project: Option<&Path>) -> Option<OsString> {
    let path = super::environment::var_os("PATH")?;
    let others = super::context::open_roots();
    let folders = outside(std::env::split_paths(&path), project);
    let folders = others.iter().fold(folders, |left, root| outside(left.into_iter(), Some(root)));
    std::env::join_paths(folders).ok()
}

pub(crate) fn outside(folders: impl Iterator<Item = PathBuf>, project: Option<&Path>) -> Vec<PathBuf> {
    let project = project.and_then(|p| p.real_path().ok());
    // Whoever analyzes the whole home folder has the programs of the user in it.
    let home = std::env::home_dir().and_then(|h| h.real_path().ok());
    let project = project.filter(|p| !home.is_some_and(|h| h.starts_with(p)));
    let inside = |dir: &Path| project.as_ref().is_some_and(|p| dir.real_path().is_ok_and(|d| d.starts_with(p)));
    folders.filter(|dir| dir.is_absolute() && !inside(dir)).collect()
}

/// The file that starts the program at `path`, which on Windows can have an ending that `path`
/// leaves out.
pub fn startable(path: &Path) -> Option<PathBuf> {
    startable_on(path, cfg!(windows))
}

pub(crate) fn in_folders(path: &OsStr, name: &str, windows: bool) -> Option<PathBuf> {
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
    fn a_project_that_holds_the_home_folder_keeps_the_programs_of_the_user() {
        let Some(home) = std::env::home_dir().and_then(|h| h.real_path().ok()) else { return };
        let own = home.join(".local/bin");
        for root in [home.as_path(), home.parent().unwrap_or(&home)] {
            assert_eq!(outside([own.clone()].into_iter(), Some(root)), std::slice::from_ref(&own));
        }
    }

    #[test]
    fn an_analyzer_is_found_in_the_plugins_that_npm_puts_beside_or_below_cdxgen() {
        let arch = if cfg!(target_arch = "aarch64") { "arm64" } else { "amd64" };
        let system = match std::env::consts::OS {
            "macos" => "darwin",
            other => other,
        };
        for below in ["@cdxgen", "@cdxgen/cdxgen/node_modules/@cdxgen"] {
            let dir = tempfile::tempdir().unwrap();
            let modules = [dir.path().join("empty"), dir.path().to_path_buf()];
            let folder = dir.path().join(below).join(format!("cdxgen-plugins-bin-{system}-{arch}/plugins/rusi"));
            std::fs::create_dir_all(&folder).unwrap();
            assert_eq!(in_plugins(&modules, "rusi"), None);
            let file = folder.join(format!("rusi-{system}-{arch}{}", std::env::consts::EXE_SUFFIX));
            std::fs::write(&file, "").unwrap();
            assert_eq!(in_plugins(&modules, "rusi").and_then(|f| f.real_path().ok()), file.real_path().ok());
            assert_eq!(in_plugins(&modules, "golem"), None);
        }
    }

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

    #[test]
    fn a_folder_of_path_in_the_project_is_left_out() {
        let project = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        let bin = project.path().join("node_modules/.bin");
        std::fs::create_dir_all(&bin).unwrap();
        let folders = || [bin.clone(), elsewhere.path().to_path_buf(), PathBuf::from("bin")].into_iter();
        assert_eq!(outside(folders(), Some(project.path())), [elsewhere.path()]);
        assert_eq!(outside(folders(), None).len(), 2);
        // The programs of the user can lie in the home folder that is analyzed.
        let home = std::env::home_dir().unwrap();
        assert_eq!(outside([home.join("bin")].into_iter(), Some(&home)), [home.join("bin")]);
    }

    #[test]
    fn a_program_in_an_application_has_the_folder_of_the_application_too() {
        let inside = Path::new("/opt/chennai/chennai.app/Contents/MacOS/chennai-gui");
        assert_eq!(own_folders(inside), [inside.parent().unwrap(), Path::new("/opt/chennai")]);
        assert_eq!(own_folders(Path::new("/opt/chennai/chennai-gui")), [Path::new("/opt/chennai")]);
    }

    #[test]
    fn a_real_path_is_one_that_other_programs_understand() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().real_path().unwrap();
        assert!(real.is_absolute() && !real.to_string_lossy().starts_with(r"\\?\"), "{real:?}");
    }
}
