mod shared;

use std::process::Command;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let name = args[1].clone();

    let line = format!("convert {name} out.png");
    let _ = Command::new("bash").arg("-c").arg(line).status(); // scan: command-injection

    let _ = Command::new("convert").arg(&name).arg("out.png").status();
}
