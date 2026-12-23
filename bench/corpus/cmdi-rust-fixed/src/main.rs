use std::env;
use std::process::Command;

fn render(name: &str, width: u32) -> std::io::Result<bool> {
    let input = format!("./{}", name.trim_start_matches('/'));
    let size = width.to_string();
    let status = Command::new("convert").args([input.as_str(), "-resize", &size, "out.png"]).status()?;
    Ok(status.success())
}

fn main() {
    let name = env::var("THUMB_NAME").unwrap_or_default();
    let width = env::args().nth(1).and_then(|w| w.parse().ok()).unwrap_or(200);
    match render(&name, width) {
        Ok(true) => println!("done"),
        _ => std::process::exit(1),
    }
}
