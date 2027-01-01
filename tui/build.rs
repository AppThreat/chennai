//! Puts the files of the coding-agent plugin into the program, so that `chennai setup agents` installs
//! the version that fits, without a network.
//!
//! It also gives the main thread on Windows the 8 MiB of stack that it has on Linux and macOS. The
//! default of 1 MiB is not enough to read the command line in a debug build.

use std::fmt::Write;
use std::path::{Path, PathBuf};

const STACK: u32 = 8 * 1024 * 1024;
/// What an agent reads of the plugin, relative to the repository. The evals are for developers.
const PLUGIN: [&str; 14] = [
    ".claude-plugin/marketplace.json",
    "agent-plugin/.claude-plugin",
    "agent-plugin/.mcp.json",
    "agent-plugin/.zcode-plugin",
    "agent-plugin/README.md",
    "agent-plugin/agents",
    "agent-plugin/gemini-extension.json",
    "agent-plugin/hooks",
    "agent-plugin/mcp.json",
    "agent-plugin/plugin.json",
    "agent-plugin/reference",
    "agent-plugin/skills",
    ".agents/plugins/marketplace.json",
    ".cursor-plugin/marketplace.json",
];

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    embed_plugin();
    embed_fuzz_runner();
    if std::env::var_os("CARGO_CFG_WINDOWS").is_none() {
        return;
    }
    let msvc = std::env::var("CARGO_CFG_TARGET_ENV").is_ok_and(|env| env == "msvc");
    let argument = if msvc { format!("/STACK:{STACK}") } else { format!("-Wl,--stack,{STACK}") };
    println!("cargo:rustc-link-arg-bins={argument}");
}

fn embed_plugin() {
    let root = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap()).join("..");
    let mut files = Vec::new();
    for name in PLUGIN {
        println!("cargo:rerun-if-changed={}", root.join(name).display());
        collect(&root, name, &mut files);
    }
    files.sort();
    let mut list = String::from("[\n");
    for name in files {
        let path = std::path::absolute(root.join(&name)).unwrap();
        writeln!(list, "    ({name:?}, include_str!({:?})),", path.to_str().unwrap()).unwrap();
    }
    list.push(']');
    let out = PathBuf::from(std::env::var_os("OUT_DIR").unwrap()).join("plugin_files.rs");
    std::fs::write(out, list).unwrap();
}

fn collect(root: &Path, name: &str, files: &mut Vec<String>) {
    let path = root.join(name);
    if path.is_dir() {
        for entry in std::fs::read_dir(path).unwrap() {
            collect(root, &format!("{name}/{}", entry.unwrap().file_name().to_str().unwrap()), files);
        }
    } else if [".md", ".json", ".mjs"].iter().any(|ending| name.ends_with(ending)) {
        files.push(name.to_string());
    }
}

/// The helper of `chennai fuzz`, which ci/fuzz-runner.sh builds. Without it chennai builds as well, and
/// `chennai fuzz run` says what is missing.
fn embed_fuzz_runner() {
    let root = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let dist = std::path::absolute(root.join("../fuzz-runner/dist")).unwrap();
    // A name that is not there would have this run for every build.
    if dist.is_dir() {
        println!("cargo:rerun-if-changed={}", dist.display());
    }
    let mut text = String::new();
    for processor in ["x86_64", "aarch64"] {
        let file = dist.join(format!("chennai-fuzz-runner-{processor}"));
        let value = if file.is_file() { format!("Some(include_bytes!({:?}))", file.to_str().unwrap()) } else { "None".into() };
        writeln!(text, "const RUNNER_{}: Option<&[u8]> = {value};", processor.to_uppercase()).unwrap();
    }
    let out = PathBuf::from(std::env::var_os("OUT_DIR").unwrap()).join("fuzz_runner.rs");
    std::fs::write(out, text).unwrap();
}
