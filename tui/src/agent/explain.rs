//! `chennai explain`: a finding in words, from templates.
//!
//! Nothing here judges the finding. The text says where input enters, what happens to it on the
//! way, why the last call is dangerous, how such a weakness is usually fixed in the language of
//! the file, and what is left for a person to check.

use super::cwe::cwe_family;
use super::finding::{Confidence, Finding, Location};
use super::markdown::{clip, impact, reproduction_words, review_words, visible};
use super::proof::{FlowStep, ProofState};
use crate::scan::source::Sources;

const MAX_CODE: usize = 200;
/// The most places on a path that are listed. Those in the middle are left out first.
const MAX_STOPS: usize = 20;

/// Why the last call is dangerous, by CWE family.
const DANGER: &[(&str, &str)] = &[
    ("command-injection", "A shell reads characters such as ;, | and $( as commands of their own, so a value that contains them starts another program. A value that names the program, or that starts with a dash, can do harm without a shell."),
    ("sql-injection", "The database reads the whole text as one statement. A quote in the value ends the string that it was meant to stay in, and what follows is read as SQL."),
    ("xss", "A browser reads < and quotes in the value as markup, so the value can add a script that runs with the rights of the user who looks at the page."),
    ("code-injection", "The value is run as a program or a template, with all rights of this process."),
    ("crlf-injection", "A line break in the value starts a new line, which a reader takes for a header or a log entry of its own."),
    ("ldap-injection", "Parentheses and * have a meaning in an LDAP filter, so the value can change which entries match."),
    ("xxe", "An XML document can name external entities. A parser that loads them reads local files and calls other hosts for whoever wrote the document."),
    ("path-traversal", "A value with ../ leaves the intended directory, and an absolute path replaces it in many languages."),
    ("deserialization", "The data says which objects are made. Making them can run code before the program looks at the result."),
    ("ssrf", "The request comes from this server. A value that chooses the host reaches services that only the server can reach, such as the metadata service of a cloud."),
    ("open-redirect", "A link to this site can send its user to another one that looks the same."),
    ("weak-crypto", "The algorithm is too weak or too fast for what it protects here. A password that was hashed with a fast digest is found by trying."),
    ("weak-randomness", "The numbers follow from a small state. Whoever sees some of them can compute the others."),
    ("certificate-validation", "Without the check, anyone on the network can pose as the other side and read or change the traffic."),
    ("hardcoded-secret", "Everyone who has the code or the binary has the secret, and changing it needs a new release."),
    ("memory-bounds", "A write or read past the end of the buffer changes or reveals other memory of the process."),
    ("use-after-free", "The memory can belong to something else by now, so the access reads or changes foreign data."),
    ("CWE-74", "The value chooses which directory is asked and which object it returns. A server of the attacker can answer with an object whose loading runs code."),
    ("CWE-98", "The value chooses which file is run as a part of the program. An uploaded file, a log or a remote address can hold code."),
    ("CWE-643", "Quotes in the value end the text that it was meant to stay in, and the rest is read as part of the XPath expression."),
    ("CWE-347", "A token that is not verified can be written by anyone, with any name and any rights in it."),
    ("CWE-939", "Another app, or a link on a web page, can choose the page that the app shows in its own WebView, with the settings and the bridges of that view."),
    ("CWE-926", "Another app on the device can reach a part of the app that it was not meant to, and use it with the rights of the app."),
    ("CWE-749", "A page that is shown in the view can call into the app, or read what the app can read."),
    ("CWE-732", "Other apps on the device get more of the files of the app than they need."),
    ("CWE-319", "Whoever is on the network between the two sides can read what is sent, and change it."),
    ("CWE-530", "A backup holds the data of the app, and whoever gets the backup can read it."),
    ("CWE-340", "A value that is made from something others know can be worked out by them."),
    ("CWE-489", "The debugger of a web server runs code that a visitor types, and shows source and settings."),
    ("CWE-1204", "The same start value for two messages shows where they are equal, and with some modes reveals the key stream."),
];

/// An example of the usual repair, by CWE family and language.
const REPAIRS: &[(&str, &str, &str)] = &[
    ("command-injection", "python", "subprocess.run([\"ping\", \"-c\", \"1\", \"--\", host], check=True)"),
    ("command-injection", "javascript", "execFile('ping', ['-c', '1', '--', host], done)"),
    ("command-injection", "java", "new ProcessBuilder(\"ping\", \"-c\", \"1\", \"--\", host).start()"),
    ("command-injection", "kotlin", "ProcessBuilder(\"ping\", \"-c\", \"1\", \"--\", host).start()"),
    ("command-injection", "php", "exec('ping -c 1 -- ' . escapeshellarg($host), $lines)"),
    ("command-injection", "go", "exec.Command(\"ping\", \"-c\", \"1\", \"--\", host)"),
    ("command-injection", "rust", "Command::new(\"ping\").args([\"-c\", \"1\", \"--\", host]).status()"),
    ("command-injection", "csharp", "new ProcessStartInfo(\"ping\") { ArgumentList = { \"-c\", \"1\", \"--\", host } }"),
    ("sql-injection", "python", "cursor.execute(\"SELECT * FROM users WHERE name = ?\", (name,))"),
    ("sql-injection", "javascript", "db.query('SELECT * FROM users WHERE name = ?', [name], done)"),
    ("sql-injection", "java", "var s = c.prepareStatement(\"SELECT * FROM users WHERE name = ?\"); s.setString(1, name);"),
    ("sql-injection", "kotlin", "c.prepareStatement(\"SELECT * FROM users WHERE name = ?\").apply { setString(1, name) }"),
    ("sql-injection", "php", "$s = $pdo->prepare('SELECT * FROM users WHERE name = ?'); $s->execute([$name]);"),
    ("sql-injection", "go", "db.Query(\"SELECT * FROM users WHERE name = $1\", name)"),
    ("sql-injection", "rust", "sqlx::query(\"SELECT * FROM users WHERE name = $1\").bind(name)"),
    ("sql-injection", "csharp", "cmd.CommandText = \"SELECT * FROM users WHERE name = @name\"; cmd.Parameters.AddWithValue(\"@name\", name);"),
    ("xss", "python", "render_template(\"hello.html\", name=name)  # Jinja escapes the value"),
    ("xss", "javascript", "res.render('hello', { name })  // with a template engine that escapes"),
    ("xss", "java", "out.println(\"<h1>\" + Encode.forHtml(name) + \"</h1>\");  // OWASP Java Encoder"),
    ("xss", "php", "echo '<h1>' . htmlspecialchars($name, ENT_QUOTES) . '</h1>';"),
    ("xss", "go", "use html/template and not text/template or fmt"),
    ("xss", "csharp", "HtmlEncoder.Default.Encode(name)"),
    ("path-traversal", "python", "p = (BASE / name).resolve()\nif not p.is_relative_to(BASE): abort(404)"),
    ("path-traversal", "javascript", "const p = path.resolve(BASE, name)\nif (!p.startsWith(BASE + path.sep)) return res.sendStatus(404)"),
    ("path-traversal", "java", "Path p = BASE.resolve(name).normalize();\nif (!p.startsWith(BASE)) throw new NotFoundException();"),
    ("path-traversal", "kotlin", "val p = BASE.resolve(name).normalize()\nrequire(p.startsWith(BASE))"),
    ("path-traversal", "php", "$p = realpath(BASE . '/' . $name);\nif ($p === false || !str_starts_with($p, BASE . '/')) { http_response_code(404); exit; }"),
    ("path-traversal", "go", "root, err := os.OpenRoot(base)\nf, err := root.Open(name)"),
    ("path-traversal", "rust", "let p = base.join(name).canonicalize()?;\nif !p.starts_with(&base) { return Err(not_found()); }"),
    ("path-traversal", "csharp", "var p = Path.GetFullPath(Path.Combine(root, name));\nif (!p.StartsWith(root + Path.DirectorySeparatorChar)) return NotFound();"),
    ("deserialization", "python", "json.loads(data), or yaml.safe_load(data)"),
    ("deserialization", "javascript", "JSON.parse(data)"),
    ("deserialization", "java", "new ObjectMapper().readValue(data, Order.class), without default typing"),
    ("deserialization", "php", "json_decode($data, true), or unserialize($data, ['allowed_classes' => false])"),
    ("deserialization", "csharp", "JsonSerializer.Deserialize<Order>(data)"),
    ("ssrf", "python", "if urlsplit(url).hostname not in ALLOWED_HOSTS: abort(400)"),
    ("ssrf", "javascript", "if (!ALLOWED_HOSTS.has(new URL(url).hostname)) return res.sendStatus(400)"),
    ("ssrf", "go", "u, err := url.Parse(raw)\nif err != nil || !allowed[u.Hostname()] { http.Error(w, \"\", 400); return }"),
    ("open-redirect", "python", "return redirect(url_for(\"home\"))  # or look the target up in a table"),
    ("xxe", "python", "etree.XMLParser(resolve_entities=False, no_network=True)"),
    ("xxe", "java", "factory.setFeature(\"http://apache.org/xml/features/disallow-doctype-decl\", true);"),
    ("ldap-injection", "python", "ldap.filter.filter_format(\"(uid=%s)\", [name])"),
    ("ldap-injection", "php", "ldap_escape($name, '', LDAP_ESCAPE_FILTER)"),
    ("CWE-916", "python", "hashlib.scrypt(password, salt=salt, n=2**15, r=8, p=1)"),
    ("CWE-916", "javascript", "crypto.scryptSync(password, salt, 64)"),
    ("CWE-916", "php", "password_hash($password, PASSWORD_DEFAULT)"),
    ("weak-randomness", "python", "secrets.token_urlsafe(32)"),
    ("weak-randomness", "javascript", "crypto.randomBytes(32).toString('hex')"),
    ("weak-randomness", "java", "new SecureRandom().nextBytes(token)"),
    ("weak-randomness", "php", "bin2hex(random_bytes(32))"),
    ("weak-randomness", "go", "crypto/rand: rand.Text()"),
    ("weak-randomness", "csharp", "RandomNumberGenerator.GetHexString(32)"),
    ("CWE-327", "java", "Cipher.getInstance(\"AES/GCM/NoPadding\")"),
    ("CWE-327", "javascript", "crypto.createCipheriv('aes-256-gcm', key, nonce)"),
    ("CWE-347", "python", "jwt.decode(token, key, algorithms=[\"ES256\"])"),
    ("memory-bounds", "c", "snprintf(line, sizeof(line), \"%s\", name)"),
];

fn language(file: &str) -> &'static str {
    match file.rsplit('.').next().unwrap_or("") {
        "py" => "python",
        "js" | "mjs" | "cjs" | "ts" | "tsx" | "jsx" | "vue" => "javascript",
        "java" | "jsp" => "java",
        "kt" | "kts" => "kotlin",
        "php" => "php",
        "go" => "go",
        "rs" => "rust",
        "cs" => "csharp",
        "c" | "h" | "cc" | "cpp" | "hpp" => "c",
        _ => "",
    }
}

/// The usual repair. The CWE itself goes before its family, because a weak password hash and a weak
/// cipher are one family with two repairs.
fn repair(cwe: &str, file: &str) -> Option<&'static str> {
    let family = cwe_family(cwe);
    let language = language(file);
    let of = |kind: &str| REPAIRS.iter().find(|(k, l, _)| *k == kind && *l == language).map(|r| r.2);
    of(&cwe.trim().to_ascii_uppercase()).or_else(|| of(&family))
}

fn at(file: &str, line: Option<u32>) -> String {
    line.map_or_else(|| file.to_string(), |line| format!("{file}:{line}"))
}

/// Whose input a source is, from the name that the analyzer gives it.
pub fn whose(tag: &str) -> &'static str {
    use crate::scan::Input;
    match crate::scan::input(tag) {
        Input::Remote => "It is sent by whoever calls the program, for example in a request.",
        Input::Model => "It is the answer of a language model, which follows whatever text got into its prompt.",
        Input::Local => "It is typed by the person who runs the program.",
        Input::Settings => "It is set by the person who installs the program.",
        _ => "Where the value comes from before this place is not known.",
    }
}

/// The steps of the path on one line of code.
#[derive(Clone, Copy)]
pub struct Stop<'a> {
    pub first: &'a FlowStep,
    pub last: &'a FlowStep,
}

pub fn stops(steps: &[FlowStep]) -> Vec<Stop<'_>> {
    let mut stops: Vec<Stop> = Vec::new();
    for step in steps {
        match stops.last_mut() {
            Some(stop) if (&stop.first.file, stop.first.line) == (&step.file, step.line) => stop.last = step,
            _ => stops.push(Stop { first: step, last: step }),
        }
    }
    stops
}

/// What happens to the value at a stop between the two ends.
pub fn happens(stop: &Stop<'_>, before: &Stop<'_>, code: &str) -> String {
    let method = stop.first.method.rsplit(['.', ':']).next().unwrap_or("");
    let moved = stop.first.method != before.first.method && !method.is_empty();
    let quoted = code.contains(['"', '\'', '`']);
    let joined = quoted && [" + ", " . ", "f\"", "f'", "${", "$\"", "%s", ".format(", "format!("].iter().any(|s| code.contains(s));
    let what = if joined { "it is put into a text" } else { "it is passed on" };
    if moved { format!("in {method}, {what}") } else { what.into() }
}

/// Why the weakness is dangerous.
pub fn danger(f: &Finding) -> &'static str {
    danger_of(f.cwe.as_deref().unwrap_or("")).unwrap_or(impact(f.cwe.as_deref()))
}

/// Why a weakness of this CWE is dangerous, when there is a text about it.
pub fn danger_of(cwe: &str) -> Option<&'static str> {
    let family = cwe_family(cwe);
    DANGER.iter().find(|(k, _)| *k == cwe || *k == family).map(|d| d.1)
}

/// An example of the usual repair in the language of the file.
pub fn repair_of(f: &Finding) -> Option<&'static str> {
    repair(f.cwe.as_deref().unwrap_or(""), &f.sink.file)
}

/// What is left for a person to check.
pub fn to_check(f: &Finding) -> String {
    if f.proof.state == ProofState::Matched {
        return "Only a pattern or a name fits here. Check that the rule read the code correctly, whether someone you do not \
                trust can choose a value that matters there, and whether the code runs in production."
            .into();
    }
    if f.proof.state != ProofState::Proven || f.proof.witness.as_ref().is_none_or(|w| w.steps.len() < 2) {
        return "Check whether the code runs in production and whether the value there needs protection.".into();
    }
    let source = if f.confidence == Confidence::Low {
        "whether someone you do not trust can choose the value"
    } else {
        "whether someone you do not trust can reach the first place"
    };
    format!("The path exists. Check {source}, and whether the value is checked at a place that the path does not show.")
}

/// What a line of an explanation is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The id and the title of the finding.
    Title,
    /// Its weakness, severity and confidence.
    Summary,
    Heading,
    Text,
    Code,
    Blank,
}

/// A line of an explanation, with its control characters made visible.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub kind: Kind,
    /// The spaces before the text.
    pub indent: usize,
    pub text: String,
}

#[derive(Default)]
struct Lines(Vec<Line>);

impl Lines {
    fn push(&mut self, kind: Kind, indent: usize, text: impl AsRef<str>) {
        self.0.push(Line { kind, indent, text: visible(text.as_ref()) });
    }

    fn heading(&mut self, text: &str) {
        self.push(Kind::Heading, 0, text);
    }

    fn text(&mut self, indent: usize, text: impl AsRef<str>) {
        self.push(Kind::Text, indent, text);
    }

    fn code(&mut self, text: impl AsRef<str>) {
        self.push(Kind::Code, 7, text);
    }

    fn blank(&mut self) {
        self.push(Kind::Blank, 0, "");
    }
}

pub fn explain(finding: &Finding, root: Option<&str>) -> String {
    let id = &finding.id;
    let how = format!("chennai triage accept {id}, or chennai triage dismiss {id} --reason \"...\"");
    explain_with(finding, root, &how)
}

/// [`explain`], where `how` says how a decision is recorded.
pub fn explain_with(finding: &Finding, root: Option<&str>, how: &str) -> String {
    let lines = explanation(finding, root, how);
    let spaced = |line: &Line| format!("{:indent$}{}", "", line.text, indent = line.indent);
    lines.iter().map(spaced).collect::<Vec<_>>().join("\n")
}

/// The lines of [`explain_with`], for an interface that shows each kind in its own way.
pub fn explanation(finding: &Finding, root: Option<&str>, how: &str) -> Vec<Line> {
    explanation_from(finding, &mut Sources::new(root), how)
}

/// [`explanation`] with the code as `sources` has it.
pub(crate) fn explanation_from(finding: &Finding, sources: &mut Sources, how: &str) -> Vec<Line> {
    let mut code_at = |file: &str, line: Option<u32>, or: &str| {
        let code = line.map(|l| sources.statement_at(file, l)).filter(|c| !c.trim().is_empty());
        let code = code.unwrap_or_else(|| or.to_string());
        clip(&code.split_whitespace().collect::<Vec<_>>().join(" "), MAX_CODE)
    };
    let f = finding;
    let cwe = f.cwe.as_deref().unwrap_or("");
    let mut out = Lines::default();
    out.push(Kind::Title, 0, format!("{}: {}", f.id, f.title));
    let class = if cwe.is_empty() { String::new() } else { format!("{cwe}, ") };
    out.push(Kind::Summary, 0, format!("{class}severity {:?}, confidence {:?}", f.severity, f.confidence));
    if crate::findings::found_by_audit(f) {
        out.push(Kind::Summary, 0, "An audit found this. The rules do not report it.");
    } else if crate::findings::found_by(f) == Some("fuzz") {
        out.push(Kind::Summary, 0, "A fuzz run found this: an input makes the code fail each time.");
        if let Some(command) = f.reproduction.as_ref().and_then(|r| r.command.as_deref()) {
            out.push(Kind::Summary, 0, format!("To repeat it: {command}"));
        }
    }
    out.blank();

    let steps = f.proof.witness.as_ref().map(|w| w.steps.as_slice()).unwrap_or(&[]);
    let path = stops(steps);
    match path.as_slice() {
        [first, middle @ .., last] => {
            out.heading("How the value gets there");
            let tag = f.source.tag.as_deref().unwrap_or("");
            out.text(2, format!("1. {}  input enters", at(&first.first.file, first.first.line)));
            out.code(code_at(&first.first.file, first.first.line, &first.first.code));
            out.text(5, whose(tag));
            let hidden = middle.len().saturating_sub(MAX_STOPS);
            let mut before = first;
            for (n, stop) in middle.iter().enumerate() {
                if (MAX_STOPS / 2..MAX_STOPS / 2 + hidden).contains(&n) {
                    if n == MAX_STOPS / 2 {
                        out.text(5, format!("{hidden} more place(s) are left out here"));
                    }
                } else {
                    let code = code_at(&stop.first.file, stop.first.line, &stop.last.code);
                    let what = happens(stop, before, &code);
                    out.text(2, format!("{}. {}  {what}", n + 2, at(&stop.first.file, stop.first.line)));
                    out.code(&code);
                }
                before = stop;
            }
            out.text(2, format!("{}. {}  the dangerous call", path.len(), at(&last.last.file, last.last.line)));
            out.code(code_at(&last.last.file, last.last.line, &last.last.code));
        }
        _ => {
            out.heading("Where it is");
            out.text(2, at(&f.sink.file, f.sink.line));
            let code = code_at(&f.sink.file, f.sink.line, path.first().map_or("", |s| s.last.code.as_str()));
            if !code.is_empty() {
                out.code(code);
            }
        }
    }
    let list = |places: &[Location]| {
        let shown: Vec<String> = places.iter().take(10).map(|l| at(&l.file, l.line)).collect();
        let more = places.len().saturating_sub(10);
        shown.join(", ") + &if more > 0 { format!(" and {more} more") } else { String::new() }
    };
    if !f.other_sources.is_empty() {
        out.text(2, format!("Input also comes from {}.", list(&f.other_sources)));
    }
    out.blank();

    out.heading("Why it is dangerous");
    out.text(2, danger(f));
    out.blank();

    let repair = repair_of(f);
    if f.remediation.is_some() || repair.is_some() {
        out.heading("How it is usually fixed");
        if let Some(remediation) = &f.remediation {
            out.text(2, remediation);
        }
        if let Some(repair) = repair {
            out.text(2, "For example:");
            repair.lines().for_each(|line| out.code(line));
        }
        out.blank();
    }

    out.heading("What is known");
    let reason = f.proof.reason.trim_end_matches('.');
    let reason = if reason.is_empty() { String::new() } else { format!(" {reason}.") };
    out.text(2, format!("Proof: {}.{reason}", f.proof.state.words()));
    out.text(2, format!("Review: {}.", review_words(f)));
    if let Some(reproduction) = &f.reproduction {
        out.text(2, format!("Reproduction: {}. {}.", reproduction_words(f), reproduction.reason.trim_end_matches('.')));
        for run in &reproduction.runs {
            out.text(4, format!("{}.", run.words()));
        }
    }
    if let Some(triage) = &f.triage {
        out.text(2, format!("Decision: {}.", triage.words()));
    } else if !f.reviewed() || f.disputed() {
        out.text(2, to_check(f));
        out.text(2, format!("Then record it: {how}"));
    }
    out.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::export::tests::finding;

    #[test]
    fn a_path_is_told_in_order() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("in.py"), "q = request.args[\"q\"]\ntext = \"SELECT \" + q\n").unwrap();
        std::fs::write(dir.path().join("db.py"), "\n\ncursor.execute(\n  text)\n").unwrap();
        let mut f = finding("Untrusted input reaches SQL", "db.py", 3, ProofState::Proven);
        f.source.tag = Some("framework-input".into());
        let steps = &mut f.proof.witness.as_mut().unwrap().steps;
        let again = FlowStep { code: "q".into(), ..steps[0].clone() };
        steps.insert(1, FlowStep { line: Some(2), code: "text".into(), ..again.clone() });
        steps.insert(1, again);
        steps[3].method = "Db.run".into();
        let text = explain(&f, dir.path().to_str());
        let order = [
            "1. in.py:1  input enters", "sent by whoever calls", "2. in.py:2  it is put into a text",
            "text = \"SELECT \" + q", "3. db.py:3  the dangerous call", "cursor.execute( text)",
            "read as SQL", "(name,)", "chennai triage accept",
        ];
        let mut from = 0;
        for part in order {
            let at = text[from..].find(part).unwrap_or_else(|| panic!("no {part} after {from} in\n{text}"));
            from += at;
        }
        assert!(!text.contains("4. "));
        // Without the project, the code of the report is shown.
        assert!(explain(&f, None).contains("request.args"));
    }

    #[test]
    fn a_weakness_without_a_path_names_its_place() {
        let mut f = finding("A password is hashed", "a.php", 4, ProofState::NotAssessed);
        f.cwe = Some("CWE-916".into());
        let text = explain(&f, None);
        assert!(text.contains("Where it is\n  a.php:4") && text.contains("password_hash"), "{text}");
        assert!(!text.contains("The path exists"));
    }

    #[test]
    fn code_cannot_write_to_the_terminal() {
        let mut f = finding("t", "a.py", 1, ProofState::Proven);
        f.proof.witness.as_mut().unwrap().steps[1].code = "x\u{1b}[2J\nFAKE".into();
        let text = explain(&f, None);
        assert!(!text.contains('\u{1b}') && !text.contains("\nFAKE"), "{text:?}");
    }

    #[test]
    fn every_rule_has_a_reason() {
        let missing: Vec<_> = crate::scan::rule_classes()
            .filter(|(_, cwe)| !DANGER.iter().any(|(k, _)| k == cwe || *k == cwe_family(cwe)))
            .collect();
        assert!(missing.is_empty(), "{missing:?}");
    }

    #[test]
    fn the_whole_text_is_the_lines_with_their_indentation() {
        let mut f = finding("Untrusted input reaches SQL", "db.py", 3, ProofState::Proven);
        f.source.tag = Some("framework-input".into());
        f.other_sources = vec![Location { file: "o.py".into(), line: Some(7), tag: None }];
        f.remediation = Some("Bind the value.".into());
        let expected = [
            "F-74750952ae79a70e: Untrusted input reaches SQL",
            "CWE-89, severity High, confidence Confirmed",
            "",
            "How the value gets there",
            "  1. in.py:1  input enters",
            "       q = request.args[\"q\"]",
            "     It is sent by whoever calls the program, for example in a request.",
            "  2. db.py:3  the dangerous call",
            "       run(q)",
            "  Input also comes from o.py:7.",
            "",
            "Why it is dangerous",
            "  The database reads the whole text as one statement. A quote in the value ends the string that it was meant to stay in, and what follows is read as SQL.",
            "",
            "How it is usually fixed",
            "  Bind the value.",
            "  For example:",
            "       cursor.execute(\"SELECT * FROM users WHERE name = ?\", (name,))",
            "",
            "What is known",
            "  Proof: proven. why.",
            "  Review: not reviewed (no refuter ran).",
            "  The path exists. Check whether someone you do not trust can reach the first place, and whether the value is checked at a place that the path does not show.",
            "  Then record it: chennai triage accept F-74750952ae79a70e, or chennai triage dismiss F-74750952ae79a70e --reason \"...\"",
        ];
        assert_eq!(explain(&f, None), expected.join("\n"));
        let lines = explanation(&f, None, "");
        let code: Vec<&str> = lines.iter().filter(|l| l.kind == Kind::Code).map(|l| l.text.as_str()).collect();
        assert_eq!(code, ["q = request.args[\"q\"]", "run(q)", "cursor.execute(\"SELECT * FROM users WHERE name = ?\", (name,))"]);
        assert_eq!(lines.iter().filter(|l| l.kind == Kind::Heading).count(), 4);
    }
}
