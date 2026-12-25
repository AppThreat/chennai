//! `chennai-gui`, the desktop interface of chennai.

use clap::Parser;

fn main() -> std::process::ExitCode {
    let args = chennai_gui::args::Args::parse();
    match chennai_gui::app::run(args) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("chennai-gui: {why}");
            std::process::ExitCode::from(2)
        }
    }
}
