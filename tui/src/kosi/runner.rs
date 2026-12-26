use crate::shared::programs;
use crate::shared::run::{Launch, Tool};
use std::path::{Path, PathBuf};
use std::process::Stdio;

pub const KOSI_REPORT_FILENAME: &str = "kosi-report.json";

/// Locate kosi: the `KOSI_CMD` environment variable, which may name the binary or the portable
/// jar, or else `kosi` on `PATH` or in the plugins of cdxgen.
pub fn find_kosi() -> Result<PathBuf, String> {
    let installed = || programs::on_path("kosi").or_else(|| programs::beside_cdxgen("kosi"));
    programs::given("KOSI_CMD").or_else(installed).ok_or_else(|| {
        "kosi CLI not found. Run `chennai setup`, or set KOSI_CMD."
            .to_string()
    })
}

/// The command that starts kosi. A jar needs a Java runtime.
pub fn command(kosi: &Path) -> Launch {
    if kosi.extension().is_none_or(|e| e != "jar") {
        return Launch::new(Tool::Kosi, kosi);
    }
    let java = crate::shared::environment::var_os("JAVA_HOME")
        .map(|home| {
            PathBuf::from(home).join("bin").join(format!("java{}", std::env::consts::EXE_SUFFIX))
        })
        .filter(|java| java.is_file())
        .unwrap_or_else(|| "java".into());
    let mut command = Launch::new(Tool::Kosi, &java);
    command.arg("-jar").arg(kosi);
    command
}

/// Analyze `source_dir` and write the report into `out_dir`.
///
/// Only the `resolved` backend builds a call graph and data-flow slices. `--endpoint-sources`
/// makes the parameters of HTTP handlers sources of untrusted input. The call graph holds only what
/// its roots reach, and a library or a web service has no `main`, so every function is a root.
pub fn run_kosi(source_dir: &Path, out_dir: &Path) -> Result<PathBuf, String> {
    let _slot = crate::shared::slots::analyzer()?;
    let kosi = find_kosi()?;
    std::fs::create_dir_all(out_dir)
        .map_err(|e| format!("failed to create output dir {}: {e}", out_dir.display()))?;
    let out_path = out_dir.join(KOSI_REPORT_FILENAME);

    let (status, complaint) = command(&kosi)
        .reads(source_dir)
        .writes(out_dir)
        .unfinished(&out_path)
        .arg("analyze")
        .arg("--dir")
        .arg(source_dir)
        .args(["--backend", "resolved", "--dataflow", "security", "--callgraph", "auto"])
        .args(["--roots", "all", "--endpoint-sources"])
        .arg("--out")
        .arg(&out_path)
        .stdout(Stdio::null())
        .stderr(crate::shared::messages())
        .status_and_complaint()
        .map_err(|e| format!("failed to execute kosi: {e}"))?;

    if !status.success() {
        // In a terminal kosi's message is above, and in an interface it is here.
        let said = complaint.map_or_else(|| "the message it printed says more".into(), |c| format!("it said: {c}"));
        return Err(format!(
            "kosi exited with {status}. It reads the classes of the JDK that JAVA_HOME names, and \
             cannot read a JDK newer than the ones it knows; {said}"
        ));
    }
    if !out_path.is_file() {
        return Err(format!("kosi completed but did not create {}", out_path.display()));
    }
    Ok(out_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_jar_is_started_with_java() {
        let args = |c: &Launch| c.parts().0.get_args().map(|a| a.to_owned()).collect::<Vec<_>>();
        let native = command(Path::new("/opt/kosi"));
        assert_eq!(native.parts().0.get_program(), "/opt/kosi");
        assert!(args(&native).is_empty());
        let jar = command(Path::new("/opt/kosi-portable.jar"));
        let java = Path::new(jar.parts().0.get_program()).file_stem().unwrap();
        assert_eq!(java, "java");
        assert_eq!(args(&jar), ["-jar", "/opt/kosi-portable.jar"]);
    }
}
