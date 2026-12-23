//! Gives the main thread on Windows the 8 MiB of stack that it has on Linux and macOS. The default
//! of 1 MiB is not enough to read the command line in a debug build.

const STACK: u32 = 8 * 1024 * 1024;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var_os("CARGO_CFG_WINDOWS").is_none() {
        return;
    }
    let msvc = std::env::var("CARGO_CFG_TARGET_ENV").is_ok_and(|env| env == "msvc");
    let argument = if msvc { format!("/STACK:{STACK}") } else { format!("-Wl,--stack,{STACK}") };
    println!("cargo:rustc-link-arg-bins={argument}");
}
