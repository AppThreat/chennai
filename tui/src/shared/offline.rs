//! How the programs that chennai starts are kept from the network.

use super::run::{Launch, Tool};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Whether the help that `bin` prints for `args` names `flag`, which older versions may not know. Each
/// program is asked once in a run.
pub fn knows(tool: Tool, bin: &Path, args: &[&str], flag: &str) -> bool {
    static HELP: Mutex<BTreeMap<(PathBuf, String), String>> = Mutex::new(BTreeMap::new());
    let key = (bin.to_path_buf(), args.join(" "));
    let mut asked = HELP.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let help = match asked.get(&key) {
        Some(help) => help,
        None => {
            let Ok(o) = Launch::new(tool, bin).args(args).output() else { return false };
            let said = [o.stdout, o.stderr].map(|text| String::from_utf8_lossy(&text).into_owned()).concat();
            asked.entry(key).or_insert(said)
        }
    };
    help.contains(flag)
}

/// Keep Go from the network, whatever the settings of the user say. `GOPROXY=off` alone still lets it
/// fetch a module that `GOPRIVATE` names from its repository.
pub fn go(command: &mut Launch) {
    command.env("GOPROXY", "off").env("GOTOOLCHAIN", "local").env("GONOPROXY", "none").env("GOVCS", "*:off");
}

/// Keep Cargo and rustup from the network, also when the program that starts them has no flag for it.
pub fn cargo(command: &mut Launch) {
    command.env("CARGO_NET_OFFLINE", "true").env("RUSTUP_AUTO_INSTALL", "0");
}
