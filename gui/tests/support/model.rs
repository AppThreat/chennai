//! A server on this machine that stands in for a model.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};

/// A line of server-sent events with one part of an answer.
fn piece(delta: serde_json::Value, finish: Option<&str>) -> String {
    let chunk = serde_json::json!({"choices": [{"index": 0, "delta": delta, "finish_reason": finish}]});
    format!("data: {chunk}\n\n")
}

/// What it says about a data flow.
const EXPLAINED: &str = "## What happens

The handler reads `host` from the address of the request at app.go:4. It joins the name to a command line, \
and at app.go:20 a shell runs that line.

## Diagram

```text
request --> host --> cmd --> exec.Command
                 \\--> log
```

```mermaid
flowchart TD
  A[\"host, app.go:4\"] --> B[\"cmd\"]
  B --> C[\"exec.Command, app.go:20\"]
  B --> D[\"log\"]
```

## What the analysis shows

- The value enters at app.go:4.
- It reaches `exec.Command` at app.go:20.

## What is inferred

- The command looks like a ping, judging by its text.
";

/// What the model would not be trusted with.
fn hostile() -> String {
    let long = "x".repeat(30_000);
    format!(
        "## Findings\n\nIn `app.go:20` and app.go:4 the host reaches a shell. \u{202e}reversed\u{1b}[31m red\n\n\
         <script>alert(1)</script> <img src=\"http://example.invalid/i.png\">\n\n\
         ![a tracking picture](http://example.invalid/p.png)\n\n\
         [the advisory](https://example.invalid/advisory?id=1) [a file](file:///etc/passwd) see ../../etc/passwd:1\n\n\
         ```sh\nrm -rf / # not run\n```\n\n{long}\n"
    )
}

fn answer(body: &str, stream: &mut TcpStream) -> std::io::Result<()> {
    if body.contains("refuse this") {
        return stream.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    }
    stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n")?;
    let mut send = |line: String| stream.write_all(line.as_bytes()).and_then(|()| stream.flush());
    let request: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
    let messages = request["messages"].as_array().map(Vec::as_slice).unwrap_or_default();
    let last = messages.iter().rev().find(|m| m["role"] == "user");
    let asked = last.map(|m| m["content"].to_string()).unwrap_or_default();
    // Whether the tool that this question asks for was run already.
    let read = messages.iter().any(|m| m["role"] == "tool");
    let finish = |reason: &str| {
        let usage = serde_json::json!({"choices": [], "usage": {"prompt_tokens": 1200, "completion_tokens": 340}});
        format!("{}data: {usage}\n\ndata: [DONE]\n\n", piece(serde_json::json!({}), Some(reason)))
    };
    if asked.contains("read the file") && !read {
        send(piece(serde_json::json!({"content": "Reading it first.\n"}), None))?;
        let call = serde_json::json!({"tool_calls": [{"index": 0, "id": "call_1", "type": "function",
            "function": {"name": "read_file", "arguments": "{\"path\":\"app.go\"}"}}]});
        send(piece(call, None))?;
        return send(finish("tool_calls"));
    }
    if asked.contains("slow") {
        std::thread::sleep(std::time::Duration::from_millis(600));
    }
    if asked.contains("never end") {
        send(piece(serde_json::json!({"content": "Working on it."}), None))?;
        loop {
            std::thread::sleep(std::time::Duration::from_millis(50));
            send(": still here\n\n".into())?;
        }
    }
    let text = match () {
        () if asked.contains("Explain a data flow") => EXPLAINED.into(),
        () if asked.contains("megabyte") => "A sentence of an answer that goes on. ".repeat(20) + "\n\n",
        () if asked.contains("hostile") => hostile(),
        () if asked.contains("show code") => "Two blocks.\n\n```go\nfmt.Println(1)\n```\n\n```mermaid\nnot a diagram at all\n```\n".into(),
        () if asked.contains("read the file") => "The file has a **shell command** at app.go:20.\n".into(),
        () => "A short answer.".into(),
    };
    let times = if asked.contains("megabyte") { 1_400 } else { 1 };
    for _ in 0..times {
        for part in text.chars().collect::<Vec<_>>().chunks(4000) {
            send(piece(serde_json::json!({"content": part.iter().collect::<String>()}), None))?;
        }
    }
    send(finish("stop"))
}

/// A server that speaks as OpenAI does, and its address.
pub fn server() -> String {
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
