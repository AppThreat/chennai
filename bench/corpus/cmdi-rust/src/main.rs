use std::env;
use std::process::Command;

fn render(name: &str, width: u32) -> std::io::Result<bool> {
    let line = format!("convert {} -resize {} out.png", name, width);
    let status = Command::new("sh").arg("-c").arg(&line).status()?;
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
