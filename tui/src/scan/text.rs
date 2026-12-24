//! What the text of the project's files shows, where no analyzer looks: keys and passwords that are
//! written into the code, committed private keys, and templates.

use super::files;
use super::source::without_comments;
use crate::agent::shell::confine_path;
use crate::shared::facts::Fact;
use regex::Regex;
use std::path::Path;
use std::sync::LazyLock;

/// Larger files are data or generated.
const MAX_BYTES: u64 = 1024 * 1024;
/// Longer lines are generated.
const MAX_LINE: usize = 1000;
/// The most places of templates to name.
const MAX_PLACES: usize = 20;
/// The endings of files with a private key.
const KEYS: &[&str] = &["pem", "key", "p8"];
/// The endings of templates that are not a language of an analyzer.
const TEMPLATES: &[&str] = &[
    "html", "htm", "ejs", "pug", "jade", "hbs", "handlebars", "mustache", "twig", "jinja", "jinja2", "j2",
    "erb", "haml", "jsp", "jspx", "ftl", "vm", "cshtml", "razor", "tmpl", "gohtml",
];

/// A name whose value is a key, whatever it looks like.
const KEY: &str = r"(?:secret_?key|jwt_?(?:secret|key|passw(?:or)?d)|pepper|(?:signing|sign|encryption|crypto|hmac|aes|session)_?(?:key|secret)|cookie_?secret|(?:client|token|app|refresh|access)_?secret|private_?key|secret)";
/// A name whose value can also be a label or a word.
const WORD: &str = r"(?:passw(?:or)?d|passwd|pwd|salt|api_?key|access_?key(?:_?id)?|auth_?token|token|credentials?)";

/// `name = "value"` in the forms of the languages, with the name, its kind and the value.
static ASSIGNED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r#"(?i)(?:^|[^a-z0-9])[a-z0-9_]*?(?:(?P<key>{KEY})|(?P<word>{WORD}))s?["'\]]{{0,2}}\s*(?::\s*[\w<>&' ]+?\s*=|:=|=>|=|:)\s*(?:new\s+)?(?:[\w.]*(?:encode|decode|bytes|from|spec|string|keyfor)\(\s*)*(?:\[\]byte\()?[bru@]?["'`](?P<value>[^"'`]+)["'`]"#
    ))
    .unwrap()
});
/// The same in a file of properties.
static PROPERTY: LazyLock<Regex> = LazyLock::new(|| {
    let (key, word) = (KEY.replace("_?", "[_.-]?"), WORD.replace("_?", "[_.-]?"));
    Regex::new(&format!(r"(?i)^\s*[\w.-]*?(?:(?P<key>{key})|(?P<word>{word}))\s*=\s*(?P<value>\S+)\s*$")).unwrap()
});
/// A private key as text in the code.
static PRIVATE_KEY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"["'`]-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----\s*(?:\\[rn])+[A-Za-z0-9+/]{4}"#).unwrap());
/// Calls that get their key as text.
static KEY_ARGUMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:\bcookieParser\(|\bdefine\(\s*["']\w*(?:SECRET|KEY|PASSWORD)\w*["']\s*,|\bcreateHmac\([^,()]+,|\bjwt\.(?:encode|sign|verify)\([^,()]+,)\s*b?["'](?P<value>[^"']+)["']"#).unwrap()
});
/// A name that ends with `key`. Only a value that looks random makes it a secret.
static OTHER_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)[a-z0-9_]*keys?\s*(?::\s*\w+\s*)?=\s*(?:[\w.]+\(\)?\.?)*\s*b?["'](?P<value>[A-Za-z0-9+/_-]{20,}={0,2})["']"#).unwrap()
});
/// Where the value comes from outside of the code.
static OUTSIDE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)environ|getenv|process\.env|\benv\(|getproperty|config\.get|\bget_?secret|vault").unwrap()
});
static NO_SECRET: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)example|placeholder|x{4}|\*{3}|dummy|sample|redacted|<|\$\{|\{\{|%\(|%s").unwrap());
/// How templates write a value as it is.
static UNESCAPED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\|\s*(?:safe|raw)\b|\{\{\{|<%-\s*[^\s i]|<%==|th:utext|\{!!|Html\.Raw\(|v-html=|autoescape\s+(?:false|off)|\.html_safe|<%=?\s*(?:raw\b|request\.)|\?no_esc",
    )
    .unwrap()
});

/// What the files show, and sentences on what was not looked at.
#[derive(Default)]
pub struct Texts {
    pub facts: Vec<Fact>,
    pub notes: Vec<String>,
}

fn extension(file: &str) -> &str {
    file.rsplit_once('.').map_or("", |(_, end)| end)
}

/// Whether the value under a name is a secret. `sure` says that the name is one of a key.
fn is_secret(value: &str, sure: bool) -> bool {
    let has = |test: fn(char) -> bool| value.chars().any(test);
    let is_name = value.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
    let is_place = value.starts_with(['/', '$', '.']) || value.contains("://") || value.matches('/').count() > 1 && !sure;
    if NO_SECRET.is_match(value) || has(char::is_whitespace) || is_place || value.len() > 500 {
        return false;
    }
    if sure {
        // The name of a variable or a header is no key.
        value.len() >= 4 && !(is_name && !has(|c| c.is_ascii_digit())) && !value.eq_ignore_ascii_case("secret_key")
    } else {
        !value.to_lowercase().contains("your") && value.len() >= 8 && has(|c| c.is_ascii_digit()) && has(|c| c.is_ascii_alphabetic()) && !is_name
    }
}

/// The line numbers in `text` with a key or a password, and whether the name is one of a key.
pub fn secrets(text: &str, file: &str) -> Vec<(u32, bool)> {
    let is_property = extension(file) == "properties";
    let pattern = if is_property { &PROPERTY } else { &ASSIGNED };
    let mut found = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let is_key = PRIVATE_KEY.is_match(line);
        if line.len() > MAX_LINE && !is_key || OUTSIDE.is_match(line) || is_property && line.trim_start().starts_with('#') {
            continue;
        }
        let code = if is_property { line.to_string() } else { without_comments(line, file) };
        let hit = pattern.captures_iter(&code).find_map(|c| {
            let sure = c.name("key").is_some();
            is_secret(&c["value"], sure).then_some(sure)
        });
        let is_random = |v: &str| {
            let has = |test: fn(&char) -> bool| v.chars().any(|c| test(&c));
            has(char::is_ascii_digit) && has(char::is_ascii_uppercase) && has(char::is_ascii_lowercase)
        };
        let begins = !is_property && PRIVATE_KEY.is_match(&code);
        let argument = || KEY_ARGUMENT.captures(&code).filter(|c| is_secret(&c["value"], true));
        let other = || OTHER_KEY.captures(&code).filter(|c| is_random(&c["value"]) && is_secret(&c["value"], false));
        let hit = if begins || argument().is_some() { Some(true) } else { hit.or_else(|| other().map(|_| false)) };
        if let Some(sure) = hit {
            found.push((i as u32 + 1, sure));
        }
    }
    found
}

/// Look through the files of the project.
pub fn read(root: &Path, reports_dir: &Path) -> Texts {
    let mut texts = Texts::default();
    let (mut templates, mut places) = (0, Vec::new());
    for file in files::own_files(root, reports_dir) {
        let end = extension(&file).to_lowercase();
        let (is_key, is_template) = (KEYS.contains(&end.as_str()), TEMPLATES.contains(&end.as_str()));
        if !is_key && !is_template && end != "properties" && !files::is_source(&file) {
            continue;
        }
        let Ok(path) = confine_path(root, &file) else { continue };
        if !path.metadata().is_ok_and(|m| m.is_file() && m.len() <= MAX_BYTES) {
            continue;
        }
        let Ok(bytes) = std::fs::read(path) else { continue };
        let text = String::from_utf8_lossy(&bytes);
        if is_template {
            templates += 1;
            let lines = text.lines().enumerate().filter(|(_, l)| l.len() <= MAX_LINE && UNESCAPED.is_match(l));
            places.extend(lines.map(|(i, _)| format!("{file}:{}", i + 1)));
        } else if is_key {
            let begins = text.lines().position(|l| l.starts_with("-----BEGIN") && l.contains("PRIVATE KEY"));
            texts.facts.extend(begins.map(|i| Fact {
                rule: "private-key-in-project".into(),
                cwe: Some("CWE-321".into()),
                severity: "high".into(),
                unsure: false,
                title: "A private key is stored with the code".into(),
                line: Some(i as u32 + 1),
                advice: Some("Make a new key, keep it out of the repository, and read it from a secret store.".into()),
                reference: file.clone(),
                file: file.clone(),
            }));
        } else {
            texts.facts.extend(secrets(&text, &file).into_iter().map(|(line, sure)| Fact {
                rule: "hardcoded-secret".into(),
                cwe: Some("CWE-798".into()),
                severity: if sure { "high" } else { "medium" }.into(),
                unsure: !sure,
                title: if sure { "A key is written into the code" } else { "A password or token may be written into the code" }.into(),
                file: file.clone(),
                line: Some(line),
                advice: Some("Change the value, and read the new one from the environment or a secret store.".into()),
                reference: format!("{file}:{line}"),
            }));
        }
    }
    if templates > 0 {
        let mut note = format!("{templates} template(s) of pages were not analyzed.");
        if !places.is_empty() {
            let more = places.len().saturating_sub(MAX_PLACES);
            places.truncate(MAX_PLACES);
            let more = if more > 0 { format!(" and {more} more") } else { String::new() };
            note.push_str(&format!(
                " These lines write a value without escaping it, and nobody looked at where it comes from: {}{more}.",
                places.join(", ")
            ));
        }
        texts.notes.push(note);
    }
    texts
}

#[cfg(test)]
mod tests {
    use super::{read, secrets};

    #[test]
    fn keys_in_code_are_found_and_labels_are_not() {
        let found = |file: &str, line: &str| secrets(line, file).first().map(|(_, sure)| *sure);
        for (file, line) in [
            ("a.py", "app.secret_key = 'abcd'"),
            ("a.py", "app.config['SECRET_KEY'] = 'random'"),
            ("a.js", "module.exports = { cookieSecret: 'session_cookie_secret_key_here' }"),
            ("a.java", "  private static final String JWT_SECRET = \"123456\";"),
            ("a.php", "define('SECRET_KEY', 'aB3dE6');"),
            ("a.py", "app.secret_key = 'your_secret_key_here'  # needed"),
            ("a.js", "app.use(cookieParser('kekse'))"),
            ("a.js", "crypto.createHmac('sha256', 'pa4qacea4VK9').update(data)"),
            ("a.java", "String JWT_PASSWORD = TextCodec.BASE64.encode(\"victory\");"),
            ("a.go", "var signingKey = []byte(\"hello123\")"),
            ("a.properties", "jsc.accessKey.secret=XW8d9x7"),
        ] {
            assert_eq!(found(file, line), Some(true), "{line}");
        }
        assert_eq!(found("a.kt", "val password = \"Shopuser123\""), Some(false));
        let key = "byte[] KEYS = java.util.Base64.getDecoder().decode(\"kPH+bIxk5D2deZiIxcaaaA==\");";
        assert_eq!(found("a.java", key), Some(false));
        let key = format!("const privateKey = '-----BEGIN RSA {} KEY-----\\r\\nMIIC", "PRIVATE");
        assert_eq!(found("a.ts", &key), Some(true));
        for (file, line) in [
            ("a.js", "const key = 'settings_page_title_of_the_form'"),
            ("a.py", "SECRET_KEY = os.environ.get('SECRET_KEY', 'abcdef123')"),
            ("a.py", "SECRET_KEY = 'SECRET_KEY'"),
            ("a.js", "const labels = { password: 'Your password1 please' }"),
            ("a.js", "password: 'password'"),
            ("a.ts", "bannerCookieKey = 'banner_status1'"),
            ("a.ts", "RESET_PASSWORD: \"api/v2/user/reset-password\","),
            ("a.ts", "typeInto('#password', 'ncc-1701')"),
            ("a.java", "var secretKey = formData.getFirst(\"secretKey\");"),
            ("a.js", "token: tokens[0]"),
            ("a.py", "# secret_key = 'abcdef'"),
            ("a.java", "@Value(\"${jwt.secret}\") String secret;"),
            ("a.properties", "app.password=${DB_PASSWORD}"),
            ("a.properties", "#jwt.secret=abcdef1"),
        ] {
            assert_eq!(found(file, line), None, "{line}");
        }
    }

    #[test]
    fn private_keys_and_templates_are_read() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        // In two parts, so that nobody takes this file for one with a key.
        let key = format!("-----BEGIN RSA {} KEY-----\nabc\n", "PRIVATE");
        std::fs::create_dir_all(root.join("tests")).unwrap();
        std::fs::write(root.join("server.key"), &key).unwrap();
        std::fs::write(root.join("tests/server.key"), &key).unwrap();
        std::fs::write(root.join("public.pem"), "-----BEGIN PUBLIC KEY-----\n").unwrap();
        std::fs::write(root.join("a.html"), "<p>{{ a }}</p>\n<p>{{ b | safe }}</p>\n<%- include('x') %>\n").unwrap();
        let texts = read(root, &root.join("reports"));
        assert_eq!(texts.facts.iter().map(|f| f.file.as_str()).collect::<Vec<_>>(), ["server.key"]);
        assert_eq!(texts.notes.len(), 1);
        assert!(texts.notes[0].starts_with("1 template(s)") && texts.notes[0].ends_with(": a.html:2."), "{:?}", texts.notes);
    }
}
