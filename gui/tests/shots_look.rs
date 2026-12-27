//! Pictures of code, Markdown and patches in several themes, for looking at. They are made over
//! made-up projects, a model that is a server on this machine and a script in place of chennai:
//!
//! ```text
//! CHENNAI_GUI_SHOTS=/path/for/the/pictures cargo test --test shots_look -- --ignored
//! ```
//!
//! The Ghostty themes are those of this computer.

#![cfg(unix)]

mod support;

use chennai::agent::finding::Severity;
use chennai::config::Config;
use chennai::findings::Outcome;
use chennai::hub::Status;
use chennai_gui::app::{MIN, SIZE, app_sized};
use chennai_gui::state::findings::Tab;
use chennai_gui::state::settings::Theme;
use chennai_gui::state::themes::Places;
use chennai_gui::state::{Section, State};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use support::*;

const SCRIPT: &str = r#"#!/bin/sh
what=other
while [ $# -gt 0 ]; do
  case "$1" in scan|audit|patch) what=$1 ;; esac
  [ "$1" = --events ] && events=$2
  [ "$1" = --reports-dir ] && out=$2
  shift
done
say() { echo "$1" >> "$events"; }
echo "looking at the code" 
say '{"v":1,"event":"started","workflow":"'$what'","pid":1}'
if [ "$what" = patch ]; then
  mkdir -p "$out/patches/F"
  printf 'diff --git a/app.go b/app.go\n--- a/app.go\n+++ b/app.go\n@@ -1 +1 @@\n-old line\n+new\tline\n' > "$out/patches/F/fix.patch"
  printf 'The fix was checked.\n' > "$out/patches/F/patches.md"
  [ -e "$0.odd" ] && cp "$0.odd" "$out/patches/F/fix.patch"
else
  say '{"v":1,"event":"stage","name":"recon","state":"started"}'
  say '{"v":1,"event":"stage","name":"recon","state":"ended","seconds":3,"tokens":1200,"findings":2}'
  say '{"v":1,"event":"stage","name":"hunt","state":"started"}'
  say '{"v":1,"event":"usage","input_tokens":1000,"output_tokens":234,"weighted_tokens":1234}'
  [ -e "$0.partial" ] || read line
fi
status=done
if [ -e "$0.partial" ]; then
  status=partial
  printf '# Report\n\n## Coverage\n\nThe run is incomplete.\n\n- **Not assessed:** the Go code\n\n## Findings\n\nnone\n' > "$out/report.md"
fi
say '{"v":1,"event":"result","status":"'$status'","summary":""}'
"#;

const GO: &str = r#"package main

import (
	"database/sql"
	"net/http"
	"os/exec"
)

// pingHandler checks whether a host answers.
func pingHandler(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	if host == "" {
		http.Error(w, "host is required", http.StatusBadRequest)
		return
	}
	for attempt := 0; attempt < 3; attempt++ {
		// The shell reads the whole line, so the host can add a command of its own to what is run here.
		out, err := exec.Command("sh", "-c", "ping -c 1 "+host).CombinedOutput()
		if err == nil {
			w.Write(out)
			return
		}
	}
}

func userHandler(db *sql.DB) http.HandlerFunc {
	const limit = 25
	return func(w http.ResponseWriter, r *http.Request) {
		name := r.FormValue("name")
		rows, err := db.Query("SELECT id, name FROM users WHERE name = '" + name + "' LIMIT ?", limit)
		if err != nil {
			panic(err)
		}
		defer rows.Close()
	}
}
"#;

const ANSWER: &str = r#"## The host reaches a shell

The handler in `app.go:18` joins the query parameter into a command line. Whoever sends the request chooses the text that **sh** reads, so `;` or `$(...)` starts another program. See app.go:11 for where it enters.

### What to change

1. Call `ping` without a shell.
2. Refuse a host that starts with a dash.
   - Check it with `net.ParseIP` or a list of names.

> A list of allowed characters is safer than a list of refused ones.

| Place | Weakness | Severity | Proof |
| --- | --- | --- | --- |
| app.go:18 | Command injection | High | proven |
| app.go:31 | SQL injection | Medium | likely |

```go
if strings.HasPrefix(host, "-") {
    return errors.New("not a host")
}
out, err := exec.Command("ping", "-c", "1", "--", host).CombinedOutput() // no shell
```

```python
def ping(host: str) -> bytes:
    """Ask a host once."""
    return subprocess.run(["ping", "-c", "1", "--", host], check=True, capture_output=True).stdout
```

```java
ProcessBuilder ping = new ProcessBuilder("ping", "-c", "1", "--", host);
int code = ping.start().waitFor(); // 0 when it answers
```

```mermaid
flowchart LR
  A[Request] --> B[host]
  B --> C{checked?}
  C -->|no| D[sh -c]
  C -->|yes| E[ping]
```

---

That is the whole path.
"#;

const PATCH: &str = "diff --git a/app.go b/app.go\n--- a/app.go\n+++ b/app.go\n@@ -15,9 +15,12 @@ func pingHandler(w http.ResponseWriter, r *http.Request) {\n \t\treturn\n \t}\n+\tif strings.HasPrefix(host, \"-\") {\n+\t\thttp.Error(w, \"not a host\", http.StatusBadRequest)\n+\t}\n \tfor attempt := 0; attempt < 3; attempt++ {\n \t\t// The shell reads the whole line, so the host can add a command of its own to what is run here.\n-\t\tout, err := exec.Command(\"sh\", \"-c\", \"ping -c 1 \"+host).CombinedOutput()\n+\t\tout, err := exec.Command(\"ping\", \"-c\", \"1\", \"--\", host).CombinedOutput()\n \t\tif err == nil {\n \t\t\tw.Write(out)\n \t\t\treturn\n \t\t}\n \t}\n }\n";

fn piece(delta: serde_json::Value, finish: Option<&str>) -> String {
    let chunk = serde_json::json!({"choices": [{"index": 0, "delta": delta, "finish_reason": finish}]});
    format!("data: {chunk}\n\n")
}

fn answer(body: &str, stream: &mut TcpStream) -> std::io::Result<()> {
    stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n")?;
    let mut send = |line: String| stream.write_all(line.as_bytes()).and_then(|()| stream.flush());
    let request: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
    let read = request["messages"].as_array().is_some_and(|m| m.iter().any(|m| m["role"] == "tool"));
    let finish = |reason: &str| format!("{}data: [DONE]\n\n", piece(serde_json::json!({}), Some(reason)));
    if !read {
        let call = serde_json::json!({"tool_calls": [{"index": 0, "id": "call_1", "type": "function",
            "function": {"name": "read_file", "arguments": "{\"path\":\"app.go\",\"start\":9,\"end\":22}"}}]});
        send(piece(call, None))?;
        return send(finish("tool_calls"));
    }
    send(piece(serde_json::json!({"content": ANSWER}), None))?;
    send(finish("stop"))
}

/// A server that speaks as OpenAI does, and its address.
fn server() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream);
                let mut length = 0;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = value.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0; length];
                if reader.read_exact(&mut body).is_ok() {
                    let _ = answer(&String::from_utf8_lossy(&body), reader.get_mut());
                }
            });
        }
    });
    address
}

// Macros, as the type of the stepper has no name outside of Rune.
macro_rules! until {
    ($stepper:ident, $done:expr) => {{
        let done: fn(&rune::Runtime<State>) -> bool = $done;
        for turn in 0.. {
            $stepper.step_frame().unwrap();
            let rt = $stepper.runtime_mut();
            if turn > 2 && done(rt) {
                break;
            }
            assert!(turn < 4_000, "it did not happen");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }};
}

macro_rules! act {
    ($stepper:ident, $change:expr) => {{
        $stepper.runtime_mut().state.jobs.handle().unwrap().update($change);
        for _ in 0..6 {
            $stepper.step_frame().unwrap();
        }
    }};
}

macro_rules! shot {
    ($stepper:ident, $to:expr) => {{
        for _ in 0..60 {
            $stepper.step_frame().unwrap();
        }
        let picture = $stepper.read_rgba_buffer().unwrap();
        let png = rune::encode_png_rgba8(picture.width, picture.height, &picture.bytes).unwrap();
        std::fs::write($to, png).unwrap();
    }};
}

#[test]
#[ignore = "makes pictures; see the top of the file"]
fn write_the_pictures_of_the_look() {
    let shots = PathBuf::from(std::env::var_os("CHENNAI_GUI_SHOTS").expect("CHENNAI_GUI_SHOTS"));
    let only = std::env::var("CHENNAI_GUI_ONLY").unwrap_or_default();
    std::fs::create_dir_all(&shots).unwrap();
    let address = server();
    let themes = [
        ("light", Theme::Light, "", SIZE),
        ("dark", Theme::Dark, "", SIZE),
        ("modus-vivendi-tinted", Theme::System, "Modus Vivendi Tinted", SIZE),
        ("catppuccin-latte", Theme::System, "Catppuccin Latte", SIZE),
        ("rose-pine-dawn", Theme::System, "Rose Pine Dawn", SIZE),
        ("tokyonight", Theme::System, "TokyoNight", SIZE),
        ("gruvbox-dark", Theme::System, "Gruvbox Dark", SIZE),
        ("nord", Theme::System, "Nord", SIZE),
        ("dark-small", Theme::Dark, "", MIN),
        ("catppuccin-latte-small", Theme::System, "Catppuccin Latte", MIN),
    ];
    for (tag, theme, scheme, size) in themes {
        if !only.is_empty() && !only.split(',').any(|o| o == tag) {
            continue;
        }
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("shop");
        std::fs::create_dir(&root).unwrap();
        let mut project = scanned(&root);
        std::fs::write(root.join("app.go"), GO).unwrap();
        // The findings of the made-up project, at the lines of this file.
        let shell = [(11, "r.URL.Query().Get(\"host\")"), (18, "exec.Command(\"sh\", \"-c\", cmd)")];
        let sql = [(29, "r.FormValue(\"name\")"), (30, "db.Query(query)")];
        let findings = vec![
            finding("Untrusted input reaches a shell command", Severity::High, 18, &shell),
            finding("Untrusted input reaches a database query", Severity::Medium, 30, &sql),
        ];
        project.driver.app.finish_scan(Ok(Outcome { findings, left_out: Vec::new(), complete: true }));
        let (openai, model) = (Some("openai"), Some("made-up"));
        let config = Config::load_with_base_url(openai, model, model, Some(&address), true, None, false, None, None, None);
        let reports = root.join(".chen/chennai-reports");
        let mut core = chennai::app::App::new(None, "demo".into(), Default::default(), None);
        std::mem::swap(&mut core, &mut project.driver.app);
        core.enable_agent();

        let mut state = State::default();
        state.themes.places = Places::of_user();
        state.settings.theme = theme;
        state.settings.scheme = scheme.into();
        state.load_theme();
        assert_eq!(state.themes.problem, None);
        let mut stepper = app_sized(state, size).headless_stepper(Default::default()).unwrap();
        until!(stepper, |rt| rt.state.jobs.handle().is_some());
        core.waker = stepper.runtime_mut().state.waker.clone();
        project.driver = chennai::driver::Driver::new(core, config, Some(root.display().to_string()), reports);
        act!(stepper, move |s, tx| s.opened(project, tx));
        until!(stepper, |rt| rt.state.findings.doc.is_some());
        let to = |what: &str| shots.join(format!("{what}-{tag}.png"));
        act!(stepper, |s, tx| {
            s.toasts.clear();
            s.select_step(1, tx);
        });
        shot!(stepper, &to("findings"));
        act!(stepper, |s, tx| s.show_tab(Tab::Explanation, tx));
        until!(stepper, |rt| rt.state.findings.explanation.is_some());
        shot!(stepper, &to("explanation"));
        act!(stepper, |s, tx| s.show_tab(Tab::Evidence, tx));
        shot!(stepper, &to("evidence"));

        act!(stepper, |s, _| s.go(Section::Agent));
        click(stepper.runtime_mut(), "question");
        for c in "is it safe".chars() {
            press(stepper.runtime_mut(), rune::Key::Text(c.to_string()), Default::default());
        }
        press(stepper.runtime_mut(), rune::Key::Enter, Default::default());
        until!(stepper, |rt| {
            !rt.state.app().unwrap().agent_active && !rt.state.agent.transcript.answer_before(usize::MAX).is_empty()
        });
        shot!(stepper, &to("answer-end"));
        act!(stepper, |_, tx| tx.scroll_to("transcript", 0.0, 0.0));
        shot!(stepper, &to("answer"));
        act!(stepper, |s, _| (0..s.agent.transcript.blocks.len()).for_each(|i| s.toggle_block(i)));
        shot!(stepper, &to("tool"));

        let program = dir.path().join("run.sh");
        crate::support::program::write(&program, SCRIPT);
        std::fs::write(dir.path().join("run.sh.odd"), PATCH).unwrap();
        act!(stepper, move |s, tx| {
            s.hub.set_program(program);
            let mut template = s.hub.template().clone();
            template.config.enabled = true;
            s.hub.set_template(template);
            s.go(Section::Findings);
            s.patch_findings(tx);
        });
        until!(stepper, |rt| rt.state.workflows_here().any(|w| w.status == Status::Done));
        act!(stepper, |s, _| {
            s.toasts.clear();
            s.go(Section::Workflows);
        });
        click(stepper.runtime_mut(), "open-result");
        until!(stepper, |rt| has(rt, "shown-back") && !has(rt, "reading"));
        click(stepper.runtime_mut(), "patch-file-0");
        shot!(stepper, &to("patch"));

        act!(stepper, |s, tx| s.open_theme_picker(tx));
        until!(stepper, |rt| rt.state.themes.picker.as_ref().is_some_and(|p| !p.reading));
        shot!(stepper, &to("picker"));
    }
}
