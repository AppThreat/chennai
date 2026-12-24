//! A question of `--ask` on an atom is asked with the system prompt that the user gave. The engine
//! is a script and the model a listener of the test.
#![cfg(unix)]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

/// Listen as a model, hand over the first request and refuse it.
fn model() -> (String, mpsc::Receiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let (send, requests) = mpsc::channel();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let (mut read, mut piece) = (Vec::new(), [0; 8192]);
            while let Ok(n @ 1..) = stream.read(&mut piece) {
                read.extend_from_slice(&piece[..n]);
                let text = String::from_utf8_lossy(&read);
                let Some((head, body)) = text.split_once("\r\n\r\n") else { continue };
                let length = head
                    .lines()
                    .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:")?.trim().parse().ok());
                if length.is_none_or(|length: usize| body.len() >= length) {
                    break;
                }
            }
            send.send(String::from_utf8_lossy(&read).into_owned()).ok();
            let refusal = "HTTP/1.1 400 Bad Request\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}";
            stream.write_all(refusal.as_bytes()).ok();
        }
    });
    (url, requests)
}

#[test]
fn a_question_on_an_atom_is_asked_with_the_system_prompt_of_the_user() {
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name);
    std::fs::create_dir(path("project")).unwrap();
    std::fs::create_dir(path("home")).unwrap();
    std::fs::write(path("project/app.atom"), "").unwrap();
    std::fs::write(path("prompt.txt"), "Only say made-up words.").unwrap();
    let engine = "#!/bin/sh\nwhile read -r line; do echo '{\"ok\":true,\"data\":{}}'; done\n";
    std::fs::write(path("engine.sh"), engine).unwrap();
    std::fs::set_permissions(path("engine.sh"), std::fs::Permissions::from_mode(0o755)).unwrap();

    let (url, requests) = model();
    let mut chennai = Command::new(env!("CARGO_BIN_EXE_chennai"))
        .arg(path("project"))
        .args(["--ask", "what is in here?", "--engine"])
        .arg(path("engine.sh"))
        .arg("--system-prompt")
        .arg(path("prompt.txt"))
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", path("home"))
        .env("ANTHROPIC_API_KEY", "made-up")
        .env("ANTHROPIC_BASE_URL", url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let request = requests.recv_timeout(Duration::from_secs(60));
    chennai.kill().ok();
    chennai.wait().ok();
    let request = request.expect("the model is asked");
    assert!(request.contains("Only say made-up words."), "{request}");
    assert!(!request.contains("Open atom"), "{request}");
}
