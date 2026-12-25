//! `chennai-gui`, the desktop interface of chennai.

// Windows opens no console for it when it is started from the Explorer.
#![windows_subsystem = "windows"]

use clap::Parser;

fn main() -> std::process::ExitCode {
    // Before anything is said, so that `--help` and errors reach the terminal that started it.
    chennai::shared::console::attach_to_parent();
    let args = chennai_gui::args::Args::parse();
    match chennai_gui::app::run(args) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("chennai-gui: {why}");
            std::process::ExitCode::from(2)
        }
    }
}
