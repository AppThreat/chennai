//! `chennai scan` of a folder, as a program of its own, when the user asks for it.

use crate::shared::run::{self, Errors, Launch};
use crate::shared::sandbox;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

/// A scan that runs. Dropping it ends it.
pub struct Scan {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Scan {
    /// Start `program scan root`. `done` is called with what went wrong, if something did.
    pub fn start(program: &Path, root: PathBuf, done: impl FnOnce(Result<(), String>) + Send + 'static) -> Scan {
        let stop = Arc::new(AtomicBool::new(false));
        let (stopped, program) = (stop.clone(), program.to_path_buf());
        let thread = std::thread::spawn(move || done(scan(&program, &root, &stopped)));
        Scan { stop, thread: Some(thread) }
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

impl Drop for Scan {
    fn drop(&mut self) {
        self.stop();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn scan(program: &Path, root: &Path, stop: &AtomicBool) -> Result<(), String> {
    let fail = |e: std::io::Error| format!("the scan could not be run: {e}");
    let mut log = tempfile::tempfile().map_err(fail)?;
    let context = run::about(root);
    let mut launch = context.run(|| Launch::itself(program));
    launch.args(["--sandbox", sandbox::mode().name(), "scan"]).arg(root);
    // Standard output is the protocol, so nothing of the scan may reach it.
    launch.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Errors::File(log.try_clone().map_err(fail)?));
    let mut running = context.run(|| launch.spawn()).map_err(fail)?;
    loop {
        if let Some(status) = running.try_wait().map_err(fail)? {
            // 1 is for findings that `--fail-on` counts.
            if matches!(status.code(), Some(0 | 1)) {
                return Ok(());
            }
            run::sweep();
            break;
        }
        if stop.load(Ordering::SeqCst) {
            running.kill();
            // Its analyzers run in process groups of their own, which ending the scan does not reach.
            run::sweep();
            return Err("the scan was stopped".into());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let mut said = Vec::new();
    let end = log.seek(SeekFrom::End(0)).map_err(fail)?;
    log.seek(SeekFrom::Start(end.saturating_sub(16 * 1024))).map_err(fail)?;
    log.read_to_end(&mut said).map_err(fail)?;
    Err(crate::shared::complaint(&String::from_utf8_lossy(&said)).unwrap_or_else(|| "the scan failed".into()))
}

