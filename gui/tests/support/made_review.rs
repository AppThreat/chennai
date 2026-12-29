//! A review as a run of chennai leaves it, and a program that stands in for that run.

#![allow(dead_code)]

use chennai::reviews::Review;
use serde_json::{Value, json};

/// Ends at once and writes nothing. The tests put the review into its folder.
pub const SCRIPT: &str = r#"#!/bin/sh
while [ $# -gt 0 ]; do
  [ "$1" = --events ] && events=$2
  shift
done
echo '{"v":1,"event":"started","workflow":"review","pid":1}' >> "$events"
echo '{"v":1,"event":"result","status":"done","summary":""}' >> "$events"
"#;

pub const PATCH: &str = "diff --git a/web/ping.py b/web/ping.py\n--- a/web/ping.py\n+++ b/web/ping.py\n\
@@ -8,8 +8,10 @@ def ping(request):\n     \"\"\"Say whether a host answers.\"\"\"\n     host = request.args.get(\"host\")\n\
-    check_host(host)\n-    return subprocess.run([\"ping\", \"-c\", \"1\", host])\n\
+    count = request.args.get(\"count\", 1)\n+    command = f\"ping -c {count} {host}\"\n\
+    # The shell is needed for the redirect.\n+    return subprocess.run(command, shell=True)\n\n\n def status(request):\n     return \"ok\"\n\
diff --git a/web/store.py b/web/store.py\n--- a/web/store.py\n+++ b/web/store.py\n\
@@ -20,4 +20,4 @@ class Store:\n     def find(self, name):\n-        return self.db.execute(\"SELECT * FROM hosts WHERE name = ?\", (name,))\n\
+\treturn self.db.execute(\"SELECT * FROM hosts WHERE name = '\" + name + \"'\")\n     def close(self):\n         self.db.close()\n\
diff --git a/README.md b/README.md\n--- a/README.md\n+++ b/README.md\n@@ -1,2 +1,3 @@\n # Hosts\n+Says which hosts answer.\n \n";

/// A remark on one line of the new version of `file`.
pub fn remark(id: &str, file: &str, line: u32, severity: &str, words: &str, code: &str) -> Value {
    json!({
        "id": id, "file": file, "side": "new", "line": line, "end_line": line, "code": code,
        "severity": severity, "words": words, "by": "model", "chosen": true,
    })
}

/// A review of a pull request with two remarks in two files, while a third file has none.
pub fn review() -> Review {
    let words = "The host of the request reaches a shell, so a request can run any command. Pass the arguments as a list, as it was before, and drop shell=True.";
    let mut shell = remark("aaaaaaaaaaaa", "web/ping.py", 13, "High", words, "    return subprocess.run(command, shell=True)");
    shell["columns"] = json!([12, 47]);
    shell["suggestion"] = json!("    return subprocess.run([\"ping\", \"-c\", str(int(count)), host])");
    let words = "The name becomes a part of the query. Keep the placeholder that was here.\u{202e}";
    let mut query = remark("bbbbbbbbbbbb", "web/store.py", 21, "Medium", words, "");
    query["columns"] = json!([64, 68]);
    query["also"] = json!([{"file": "web/users.py", "side": "new", "line": 40, "end_line": 40}]);
    serde_json::from_value(json!({
        "schema": "chennai.review.v1",
        "subject": {
            "kind": "pull", "words": "Pull request 26 of o/hosts", "title": "Let a request say how often a host is asked",
            "repo": {"host": "github.com", "owner": "o", "name": "hosts"}, "number": 26, "base": "base", "head": "head",
        },
        "remarks": [shell, query],
        "left_out": [{"file": "README.md", "side": "new", "line": 2, "end_line": 2, "words": "Too vague.", "why": "it says nothing"}],
        "notes": ["The rules did not see all of the code: web/old.py could not be read."],
        "files": 3,
        "patch": PATCH,
    }))
    .unwrap()
}
