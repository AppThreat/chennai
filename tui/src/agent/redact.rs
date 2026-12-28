//! Removing secrets from text that chennai shows or writes.
//!
//! This is the only place that does it. The agent loop uses [`redact_secrets`] on error messages,
//! and [`super::report`] passes every string of a report through it, so `report.json`, `--json`,
//! the Markdown forms and the exports agree. Fingerprints are computed from the code on disk
//! before any of this and are never rewritten.
//!
//! What is matched: the values of this process's secret environment variables, private keys,
//! token formats with a recognisable prefix, passwords inside URLs, and values assigned to names
//! such as `password` or `api_key`. Code that only reads or names a secret is left as it is.

use regex::{Captures, Regex};
use serde_json::Value;
use std::sync::LazyLock;

/// What a removed secret is replaced with.
const MARK: &str = "***redacted***";

/// Remove secrets from a string before it is shown to the user or written to a report.
pub fn redact_secrets(s: &str) -> String {
    redact_with(s, &load_secret_env_values())
}

/// Apply [`redact_secrets`] to every string of a JSON document. Keys are left alone.
pub fn redact_value(value: &mut Value) {
    fn walk(value: &mut Value, env: &[String]) {
        match value {
            Value::String(s) => {
                let redacted = redact_with(s, env);
                if redacted != *s {
                    *s = redacted;
                }
            }
            Value::Array(items) => items.iter_mut().for_each(|v| walk(v, env)),
            Value::Object(map) => map.values_mut().for_each(|v| walk(v, env)),
            _ => {}
        }
    }
    walk(value, &load_secret_env_values());
}

/// [`redact_value`] for the input of a tool, where the name of a field can say that its value is a
/// secret which has no form of its own.
pub fn redact_input(value: &mut Value) {
    const NAMES: [&str; 10] = [
        "password", "passwd", "secret", "apikey", "accesskey", "privatekey", "secretkey", "accesstoken", "authtoken",
        "credentials",
    ];
    fn walk(value: &mut Value) {
        match value {
            Value::Array(items) => items.iter_mut().for_each(walk),
            Value::Object(map) => {
                for (name, value) in map {
                    let name: String = name.chars().filter(char::is_ascii_alphanumeric).collect();
                    let secret = NAMES.iter().any(|n| name.to_ascii_lowercase().ends_with(n));
                    match value {
                        Value::String(s) if secret && !s.is_empty() => *s = MARK.to_string(),
                        value => walk(value),
                    }
                }
            }
            _ => {}
        }
    }
    walk(value);
    redact_value(value);
}

fn redact_with(s: &str, env_values: &[String]) -> String {
    let mut out = s.to_string();
    for value in env_values {
        if value.len() >= 8 && out.contains(value.as_str()) {
            out = out.replace(value.as_str(), MARK);
        }
    }
    for (pattern, replacement) in TOKENS.iter() {
        if pattern.is_match(&out) {
            out = pattern.replace_all(&out, *replacement).into_owned();
        }
    }
    out = BEARER.replace_all(&out, redact_bearer).into_owned();
    out = URL_PASSWORD.replace_all(&out, redact_url_password).into_owned();
    out = QUOTED.replace_all(&out, redact_quoted).into_owned();
    out = PARAMETER.replace_all(&out, redact_unquoted).into_owned();
    out = ENV_LINE.replace_all(&out, redact_unquoted).into_owned();
    out = CONFIG_LINE.replace_all(&out, redact_config).into_owned();
    out
}

/// Whether an environment variable holds a secret, by a known suffix of its name in any case. A
/// value that is a path, such as that of an askpass program, is not a secret.
pub fn is_secret_variable(name: &str, value: &str) -> bool {
    let suffixes = [
        "token", "tokens", "key", "keys", "api_key_secret", "apikey", "pass", "password",
        "passwd", "secret", "secrets", "cred", "creds", "credential", "credentials",
    ];
    let lower = name.to_ascii_lowercase();
    !value.starts_with('/') && suffixes.iter().any(|s| lower.ends_with(s))
}

/// The values of the environment variables that hold a secret.
fn load_secret_env_values() -> Vec<String> {
    crate::shared::environment::vars_os()
        .into_iter()
        .filter_map(|(name, value)| Some((name.into_string().ok()?, value.into_string().ok()?)))
        .filter(|(name, value)| is_secret_variable(name, value))
        .map(|(_, value)| value)
        .collect()
}

fn regex(pattern: &str) -> Regex {
    Regex::new(pattern).expect("a valid built-in pattern")
}

/// Secrets that are recognisable on their own.
static TOKENS: LazyLock<Vec<(Regex, &str)>> = LazyLock::new(|| {
    [
        // A private key in PEM form, to its end marker or else to the end of the text.
        (
            r"(?s)(-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----).*?(-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|\z)",
            "${1}***redacted***${2}",
        ),
        (r"\bsk-[A-Za-z0-9_-]{8,}", "sk-***redacted***"),
        (r"\b(sk|rk)_(live|test)_[A-Za-z0-9]{16,}", "${1}_${2}_***redacted***"),
        (r"\b(AKIA|ASIA)[0-9A-Z]{16}\b", "${1}***redacted***"),
        (r"\b(gh[pousr]_)[A-Za-z0-9]{30,}", "${1}***redacted***"),
        (r"\bgithub_pat_[A-Za-z0-9_]{30,}", "github_pat_***redacted***"),
        (r"\bglpat-[A-Za-z0-9_-]{20,}", "glpat-***redacted***"),
        (r"\b(xox[abposr])-[A-Za-z0-9-]{10,}", "${1}-***redacted***"),
        (
            r"(https://hooks\.slack\.com/services/)[A-Za-z0-9/]{20,}",
            "${1}***redacted***",
        ),
        (r"\bAIza[0-9A-Za-z_-]{35}", "AIza***redacted***"),
        (r"\bnpm_[A-Za-z0-9]{36}", "npm_***redacted***"),
        (r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{20,}", "pypi-***redacted***"),
        (r"\bSG\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{40,}", "SG.***redacted***"),
        // A JSON Web Token.
        (
            r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{8,}",
            "eyJ***redacted***",
        ),
    ]
    .into_iter()
    .map(|(pattern, replacement)| (regex(pattern), replacement))
    .collect()
});

static BEARER: LazyLock<Regex> =
    LazyLock::new(|| regex(r"(?i)\b(bearer|basic)([ \t]+)([A-Za-z0-9._~+/=-]{16,})"));

fn redact_bearer(c: &Captures) -> String {
    // A word after `Basic` or `Bearer` in prose has no digit in it.
    if c[3].bytes().any(|b| b.is_ascii_digit()) {
        format!("{}{}{MARK}", &c[1], &c[2])
    } else {
        c[0].to_string()
    }
}

static URL_PASSWORD: LazyLock<Regex> = LazyLock::new(|| {
    regex(r#"([A-Za-z][A-Za-z0-9+.-]*://[^\s/:@'"`]*:)([^\s/@'"`]+)@"#)
});

fn redact_url_password(c: &Captures) -> String {
    if is_placeholder(&c[2]) {
        c[0].to_string()
    } else {
        format!("{}{MARK}@", &c[1])
    }
}

/// The words in a name that mean its value is a secret.
const SECRET_WORDS: &str =
    "password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential";

/// A name, an optional type or closing quote or bracket, an assignment or comparison, and a
/// string literal: `password = "x"`, `"apiKey": "x"`, `const TOKEN: &str = "x"`.
static QUOTED: LazyLock<Regex> = LazyLock::new(|| {
    regex(&format!(
        r#"(?i)(?P<name>[A-Za-z0-9_.-]*(?:{SECRET_WORDS})[A-Za-z0-9_-]*)(?P<mid>["']?\]?(?:\s*:\s*&?'?[A-Za-z0-9_<>\[\]]+)?\s*(?:===|!==|==|!=|:=|=>|=|:|,)\s*[bruf]?)(?P<value>"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|`[^`\n]*`)"#
    ))
});

/// Endings of a name that make it describe a secret instead of holding one.
const DESCRIBING: [&str; 16] = [
    "field", "name", "param", "header", "url", "uri", "path", "file", "prompt", "label", "regex",
    "pattern", "type", "env", "id", "endpoint",
];

fn redact_quoted(c: &Captures) -> String {
    let whole = c[0].to_string();
    let name = c["name"].to_ascii_lowercase();
    // `get("password", "x")` passes a default, but `("token", "refresh")` is often a list of
    // names, so a comma counts only for a value that looks generated.
    let after_comma = c["mid"].trim_start_matches(['"', '\'', ']']).trim_start().starts_with(',');
    let quoted = &c["value"];
    let value = &quoted[1..quoted.len() - 1];
    if value.len() < 3
        || value.contains(' ')
        || value == MARK
        || is_placeholder(value)
        || DESCRIBING.iter().any(|end| name.ends_with(end))
        // A path, an address or the working directory that `pwd` often names.
        || value.starts_with('/')
        || value.starts_with("./")
        || value.starts_with("http")
        || names_itself(&name, value)
        || (after_comma && !looks_generated(value))
        || (only_a_token(&name) && value.len() < 16 && !looks_generated(value))
        // Code compares names with words far more often than with a password.
        || (compared(&c["mid"]) && value.bytes().all(|b| b.is_ascii_alphabetic() || b == b'_'))
    {
        return whole;
    }
    let quote = &quoted[..1];
    format!("{}{}{quote}{MARK}{quote}", &c["name"], &c["mid"])
}

/// Parsers and lexers call many things a token that are not secrets.
fn only_a_token(name: &str) -> bool {
    let secret = ["password", "passwd", "pwd", "passphrase", "secret", "key", "credential", "auth",
        "access", "refresh", "api"];
    name.contains("token") && !secret.iter().any(|word| name.contains(word))
}

fn compared(mid: &str) -> bool {
    mid.contains("==") || mid.contains("!=")
}

/// `password=x` in a query string or a connection string.
static PARAMETER: LazyLock<Regex> = LazyLock::new(|| {
    regex(&format!(
        r#"(?i)(?P<name>[?&;](?:{SECRET_WORDS}|client_secret|access_token|auth_token|Password|Pwd))(?P<mid>=)(?P<value>[^&;\s"'`]{{3,}})"#
    ))
});

/// `DB_PASSWORD=x`, the form of an environment file or a shell command.
static ENV_LINE: LazyLock<Regex> = LazyLock::new(|| {
    regex(
        r#"(?m)(?P<name>(?:^|[ \t])[A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|APIKEY|ACCESS_KEY|PRIVATE_KEY))(?P<mid>=)(?P<value>[^\s"'`$({<][^\s"'`;]{2,})"#,
    )
});

fn redact_unquoted(c: &Captures) -> String {
    let value = &c["value"];
    // A call, a constant or a dotted name is code that reads the secret.
    let code = value.contains('(')
        || matches!(value, "None" | "null" | "nil" | "true" | "false")
        || (value.contains('.') && value.bytes().all(|b| !b.is_ascii_digit()));
    if code || is_placeholder(value) || value == MARK {
        c[0].to_string()
    } else {
        format!("{}{}{MARK}", &c["name"], &c["mid"])
    }
}

/// `password: x` on a line of a configuration file.
static CONFIG_LINE: LazyLock<Regex> = LazyLock::new(|| {
    regex(&format!(
        r"(?im)^(?P<name>[ \t]*(?:- )?[A-Za-z0-9_.-]*(?:{SECRET_WORDS}))(?P<mid>:[ \t]+)(?P<value>[A-Za-z0-9!@#%^&*+=_~-]{{8,}})[ \t]*$"
    ))
});

fn redact_config(c: &Captures) -> String {
    if looks_generated(&c["value"]) {
        format!("{}{}{MARK}", &c["name"], &c["mid"])
    } else {
        c[0].to_string()
    }
}

/// Long enough, with letters and digits, so not a word or a type name.
fn looks_generated(value: &str) -> bool {
    value.len() >= 8
        && value.bytes().any(|b| b.is_ascii_digit())
        && value.bytes().any(|b| b.is_ascii_alphabetic())
        && !matches!(value, "password1" | "Password1")
}

/// A value that stands for another one: `${PASS}`, `%s`, `<password>`, `{}`, `****`.
fn is_placeholder(value: &str) -> bool {
    value.starts_with('$')
        || value.starts_with('%')
        || value.starts_with('{')
        || value.starts_with('<')
        || value.bytes().all(|b| matches!(b, b'*' | b'x' | b'X' | b'.' | b'-' | b'_'))
}

/// `PASSWORD = "password"` or `api_key: "API_KEY"` names the thing.
fn names_itself(name: &str, value: &str) -> bool {
    let plain = |s: &str| -> String {
        s.chars().filter(char::is_ascii_alphanumeric).map(|c| c.to_ascii_lowercase()).collect()
    };
    let value = plain(value);
    value.is_empty()
        || plain(name).ends_with(&value)
        || matches!(value.as_str(), "password" | "passwd" | "secret" | "token" | "apikey")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clean(s: &str) -> String {
        redact_with(s, &[])
    }

    #[test]
    fn known_token_formats_are_removed() {
        // The samples are put together here so that no scanner takes this file for a leak.
        let samples = [
            format!("sk-{}", "abcdefghij1234567890"),
            format!("sk_live_{}", "4eC39HqLyjWZpL4VbXq2"),
            format!("AKIA{}", "IOSFODNN7EXAMPLE"),
            format!("ghp_{}", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"),
            format!("github_pat_{}", "11ABCDEFG0abcdefghij_klmnopqrstuvwxyz0123"),
            format!("glpat-{}", "abcdefgh12345678ijkl"),
            format!("xoxb-{}", "123456789012-abcdefABCDEF"),
            format!("AIza{}", "SyA1234567890abcdefghijklmnopqrstuv"),
            format!("npm_{}", "abcdefghij1234567890abcdefghij123456"),
            format!("eyJ{}", "hbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.dQw4w9WgXcQabc"),
        ];
        for secret in samples {
            let text = format!("connect(\"{secret}\")");
            let out = clean(&text);
            assert!(!out.contains(&secret), "{out}");
            assert!(out.starts_with("connect(\"") && out.ends_with("\")"), "{out}");
        }
    }

    #[test]
    fn private_keys_are_removed_with_their_lines() {
        let key = format!(
            "a\n-----BEGIN RSA {k}-----\nMIIEowIBAAKCAQEA\nabc\n-----END RSA {k}-----\nb",
            k = "PRIVATE KEY"
        );
        let out = clean(&key);
        assert!(!out.contains("MIIEow"), "{out}");
        assert!(out.starts_with("a\n-----BEGIN") && out.ends_with("-----\nb"), "{out}");
        let cut = format!("-----BEGIN {}-----\nMIIEow", "OPENSSH PRIVATE KEY");
        assert!(!clean(&cut).contains("MIIEow"));
    }

    #[test]
    fn assigned_and_embedded_passwords_are_removed() {
        for (text, secret) in [
            (r#"password = "hunter2!x""#, "hunter2"),
            (r#"self.db_password='s3cr3tpw'"#, "s3cr3tpw"),
            (r#"{"apiKey": "9f8e7d6c5b4a"}"#, "9f8e7d6c5b4a"),
            (r#"const TOKEN: &str = "zz91kd03ms";"#, "zz91kd03ms"),
            (r#"cfg["client_secret"] := `q1w2e3r4`"#, "q1w2e3r4"),
            (r#"if password == "letmein99" {"#, "letmein99"),
            (r#"os.environ.get("DB_PASSWORD", "pr0dpassw0rd")"#, "pr0dpassw0rd"),
            ("postgres://admin:s3cretpw@db:5432/app", "s3cretpw"),
            ("GET /login?user=a&password=qwerty12", "qwerty12"),
            ("Server=db;User=sa;Password=Str0ngPw;", "Str0ngPw"),
            ("export DB_PASSWORD=hunter2hunter", "hunter2hunter"),
            ("  password: c0rrecthorse", "c0rrecthorse"),
            ("Authorization: Bearer abcdef0123456789abcdef", "abcdef0123456789abcdef"),
        ] {
            let out = clean(text);
            assert!(!out.contains(secret), "{text} -> {out}");
            assert!(out.contains(MARK), "{out}");
            assert_eq!(clean(&out), out, "redacting twice changes {text}");
        }
    }

    #[test]
    fn ordinary_code_is_left_alone() {
        for text in [
            r#"password = request.args.get("password")"#,
            r#"token = get_token(user)"#,
            r#"api_key = os.environ["API_KEY"]"#,
            r#"PASSWORD_FIELD = "password""#,
            r#"token_url = "https://example.com/oauth/token""#,
            r#"secret_name = "prod-db""#,
            r#"password_error = "Password is required""#,
            r#"query = "SELECT * FROM users WHERE password = '" + pw + "'""#,
            r#"grant(("token", "refresh"))"#,
            r#"if token == "else" { depth += 1 }"#,
            r#"next_token = "identifier""#,
            r#"pwd = "/var/lib/app""#,
            r#"if password == "undefined" {"#,
            "for (;token=next();) {}",
            "TOKEN=read_token()",
            "API_KEY=process.env.API_KEY",
            r#"log.info("token expired, basic authentication_required")"#,
            r#"url = f"postgres://{user}:{password}@{host}/db""#,
            "redis://user:${REDIS_PASSWORD}@cache:6379",
            "DB_PASSWORD=$DB_PASSWORD",
            "TOKEN=$(cat token.txt)",
            "  password: String",
            "let tokens: Vec<Token> = lexer.collect();",
            "the risk-assessment task-runner",
            "sk-ab",
            "std::fs::read(path)?",
        ] {
            assert_eq!(clean(text), text);
        }
    }

    #[test]
    fn secret_environment_values_are_removed() {
        let env = vec!["s3cr3t-t0k3n-value".to_string(), "abc".to_string()];
        let out = redact_with("connect with s3cr3t-t0k3n-value and abc", &env);
        assert_eq!(out, "connect with ***redacted*** and abc");
    }

    #[test]
    fn the_environment_is_read_for_secret_values() {
        // SAFETY: the variable is read by no other test.
        unsafe { std::env::set_var("_CHENNAI_REDACT_TEST_TOKEN", "s3cr3t-fr0m-env") };
        let out = redact_secrets("uses s3cr3t-fr0m-env");
        unsafe { std::env::remove_var("_CHENNAI_REDACT_TEST_TOKEN") };
        assert_eq!(out, "uses ***redacted***");
    }

    #[test]
    fn documents_are_redacted_in_every_string() {
        let mut doc = serde_json::json!({
            "a": [{"code": "password = \"hunter22\""}],
            "fingerprint": "v1:0123456789abcdef0123456789abcdef",
        });
        redact_value(&mut doc);
        assert_eq!(doc["a"][0]["code"], "password = \"***redacted***\"");
        assert_eq!(doc["fingerprint"], "v1:0123456789abcdef0123456789abcdef");
    }

    #[test]
    fn a_field_that_is_named_as_a_secret_is_redacted_in_the_input_of_a_tool() {
        let mut input = serde_json::json!({"db": {"dbPassword": "Sup3rSecretValue99"}, "path": "app.py", "key": "name"});
        redact_input(&mut input);
        assert_eq!(input, serde_json::json!({"db": {"dbPassword": MARK}, "path": "app.py", "key": "name"}));
    }
}
