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
/// The most places to name in one sentence.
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
    Regex::new(r"(?i)\benviron\s*[.\[(]|getenv|process\.env|\benv\(|getproperty|config\.get|\bget_?secret|\bvault\w*(\.|->|::)\w+\(").unwrap()
});
/// Where C# takes an old version away, or compares with one.
static NOT_SET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(~[^;]*|[=!]=\s*(\w+\.)*)\b(SslProtocols|SecurityProtocolType)\.|&=").unwrap()
});
static NO_SECRET: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)example|placeholder|x{4}|\*{3}|dummy|sample|redacted|<|\$\{|\{\{|%\(|%s|^(utf-?(8|16)|ascii|latin-?1)$").unwrap());
/// How templates write a value as it is.
static UNESCAPED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\|\s*(?:safe|raw)\b|\{\{\{|<%-\s*[^\s i]|<%==|th:utext|\{!!|Html\.Raw\(|v-html=|autoescape\s+(?:false|off)|\.html_safe|<%=?\s*(?:raw\b|request\.)|\?no_esc",
    )
    .unwrap()
});

/// A setting that the text of a statement shows, for calls that the analyzer of the language does not list.
struct Setting {
    rule: &'static str,
    cwe: &'static str,
    severity: &'static str,
    title: &'static str,
    endings: &'static [&'static str],
    code: &'static str,
    advice: &'static str,
}

const NO_CHECK: &str = "The certificate of the other side is not checked";
const CHECK: &str = "Leave the check on, and add the authority of the certificate to the trusted ones.";
const OLD_TLS: &str = "TLS is set to a version that is no longer safe";
const USE_TLS: &str = "Allow only TLS 1.2 and 1.3.";

const SETTINGS: &[Setting] = &[
    Setting {
        rule: "certificate-check-off", cwe: "CWE-295", severity: "high", title: NO_CHECK, advice: CHECK,
        endings: &["rs"],
        code: r"\bdanger_accept_invalid_(certs|hostnames)\(\s*true\s*\)|\bSslVerifyMode::NONE\b",
    },
    Setting {
        rule: "certificate-check-off", cwe: "CWE-295", severity: "high", title: NO_CHECK, advice: CHECK,
        endings: &["py"],
        code: r"\.verify_mode\s*=\s*(ssl\.)?CERT_NONE\b|\bcert_reqs\s*=\s*['\x22]?(ssl\.)?CERT_NONE\b|\.check_hostname\s*=\s*False\b",
    },
    Setting {
        rule: "certificate-check-off", cwe: "CWE-295", severity: "high", title: NO_CHECK, advice: CHECK,
        endings: &["rb"],
        code: r"\bVERIFY_NONE\b|\bverify:\s*false\b",
    },
    Setting {
        rule: "certificate-check-off", cwe: "CWE-295", severity: "high", title: NO_CHECK, advice: CHECK,
        endings: &["c", "cc", "cpp", "cxx"],
        code: r"\bSSL_(CTX_)?set_verify\([^,]+,\s*SSL_VERIFY_NONE\b|\bCURLOPT_SSL_VERIFY(PEER|HOST)\s*,\s*(0L?|false)\b",
    },
    Setting {
        rule: "certificate-check-off", cwe: "CWE-295", severity: "high", title: NO_CHECK, advice: CHECK,
        endings: &["kt", "java"],
        code: r"\bNoopHostnameVerifier\b.*[;)]|\bTrustAllStrategy\(|(?i:hostnameVerifier)\s*[({=].*(->|return)\s*true\b|\bhandler\??\.proceed\(\)",
    },
    Setting {
        rule: "certificate-check-off", cwe: "CWE-295", severity: "high", title: NO_CHECK, advice: CHECK,
        endings: &["cs"],
        code: r"\b(Server(Certificate(Custom)?ValidationCallback)|RemoteCertificateValidationCallback)\b.*(=>\s*true\b|delegate\b.*return\s+true\b)|\bDangerousAcceptAnyServerCertificateValidator\b",
    },
    Setting {
        rule: "unsafe-type-handling", cwe: "CWE-502", severity: "medium",
        title: "The JSON can name the type of the object that is made from it",
        advice: "Leave TypeNameHandling at None, or allow only a fixed list of types with a SerializationBinder.",
        endings: &["cs"],
        code: r"\bTypeNameHandling\s*=\s*(Newtonsoft\.Json\.)?TypeNameHandling\.(All|Auto|Objects|Arrays)\b",
    },
    Setting {
        rule: "xml-dtd-allowed", cwe: "CWE-611", severity: "medium",
        title: "An XML parser is set to read document type definitions",
        advice: "Keep DtdProcessing at Prohibit and XmlResolver at null.",
        endings: &["cs"],
        code: r"\bDtdProcessing\s*=\s*DtdProcessing\.Parse\b|\bProhibitDtd\s*=\s*false\b|\bXmlResolver\s*=\s*new\s+XmlUrlResolver\b",
    },
    Setting {
        rule: "sql-text-put-together", cwe: "CWE-89", severity: "medium",
        title: "The text of a raw SQL statement may be put together from values",
        advice: "Pass the values as parameters, or use FromSqlInterpolated or ExecuteSqlInterpolated.",
        endings: &["cs"],
        code: r#"\b(FromSqlRaw|SqlQueryRaw|ExecuteSqlRaw(Async)?)\s*(<[^>]*>)?\(\s*(\$@?"[^"]*\{[a-zA-Z_]|@?\$"[^"]*\{[a-zA-Z_]|"[^"]*"\s*\+\s*[a-z_])|\b(FromSql|ExecuteSqlCommand(Async)?)\s*(<[^>]*>)?\(\s*"[^"]*"\s*\+\s*[a-z_]"#,
    },
    Setting {
        rule: "webview-file-access", cwe: "CWE-749", severity: "medium",
        title: "Pages from files may read other files and sites in a WebView",
        advice: "Leave the access from file addresses off, and serve the files of the app with WebViewAssetLoader.",
        endings: &["kt", "java"],
        code: r"\b(setAllowUniversalAccessFromFileURLs|setAllowFileAccessFromFileURLs)\s*\(\s*true\b|\ballow(UniversalAccess|FileAccess)FromFileURLs\s*=\s*true\b",
    },
    Setting {
        rule: "world-accessible-file", cwe: "CWE-732", severity: "medium",
        title: "Every app can read or write a file of this app",
        advice: "Use MODE_PRIVATE, and share a file through a FileProvider.",
        endings: &["kt", "java"],
        code: r"\bMODE_WORLD_(READABLE|WRITEABLE)\b",
    },
    Setting {
        rule: "foreign-code-loaded", cwe: "CWE-94", severity: "high",
        title: "Code of another app is loaded without a check of who wrote it",
        advice: "Do not load code of other apps. When it is needed, check the signature of the package first.",
        endings: &["kt", "java"],
        code: r"\bCONTEXT_INCLUDE_CODE\b.*\bCONTEXT_IGNORE_SECURITY\b|\bCONTEXT_IGNORE_SECURITY\b.*\bCONTEXT_INCLUDE_CODE\b",
    },
    Setting {
        rule: "hardcoded-secret", cwe: "CWE-798", severity: "medium",
        title: "A password may be written into the code",
        advice: "Change the password, and keep what proves who someone is out of the code.",
        endings: &["kt", "java"],
        code: r#"(?i)\b\w*(creds|credentials|passwords)(\[\s*"[^"]+"\s*\]\s*=\s*|\.put\(\s*"[^"]+"\s*,\s*)"[^"\s]{4,}""#,
    },
    Setting {
        rule: "old-tls-version", cwe: "CWE-327", severity: "medium", title: OLD_TLS, advice: USE_TLS,
        endings: &["js", "jsx", "mjs", "cjs", "ts", "tsx"],
        code: r"\b(minVersion|maxVersion)['\x22]?\s*:\s*['\x22]TLSv1(\.1)?['\x22]|\bsecureProtocol['\x22]?\s*:\s*['\x22](SSLv[23]|TLSv1(_1)?)_",
    },
    Setting {
        rule: "old-tls-version", cwe: "CWE-327", severity: "medium", title: OLD_TLS, advice: USE_TLS,
        endings: &["cs", "vb"],
        code: r"\b(SslProtocols|SecurityProtocolType)\.(Ssl2|Ssl3|Tls|Tls11)\b",
    },
    Setting {
        rule: "old-tls-version", cwe: "CWE-327", severity: "medium", title: OLD_TLS, advice: USE_TLS,
        endings: &["kt"],
        code: r"\bSSLContext\.getInstance\(\s*\x22(SSLv[23]|TLSv1(\.1)?)\x22|\bTlsVersion\.(SSL_3_0|TLS_1_[01])\b",
    },
    Setting {
        rule: "old-tls-version", cwe: "CWE-327", severity: "medium", title: OLD_TLS, advice: USE_TLS,
        endings: &["rs"],
        code: r"\bmin_(tls|proto|protocol)_version\(.*\b(TLS_1_[01]|Tlsv1[01]|TLS1(_1)?|SSL3)\b",
    },
    Setting {
        rule: "short-key", cwe: "CWE-326", severity: "medium", title: "A key is made that is too short",
        advice: "Use at least 3072 bits for a new key of RSA, or a key on the curve P-256 or X25519.",
        endings: &[],
        code: concat!(
            r"\bkey_size\s*=\s*(512|768|1024)\b|\bmodulusLength['\x22]?\s*:\s*(512|768|1024)\b",
            r"|\bprivate_key_bits['\x22]\s*=>\s*(512|768|1024)\b|\b(RSA|DSA)(::RSA)?\.(generate|Create|new)\(\s*(512|768|1024)\b",
            r"|\b(RSA|DSA)CryptoServiceProvider\(\s*(512|768|1024)\b|\bRSA_generate_key(_ex)?\([^;]*\b(512|768|1024)\b",
            r"|\bset_rsa_keygen_bits\([^,]+,\s*(512|768|1024)\b|(?i:\b(kpg|keygen|keyPairGenerator|generator|keyGen|gen|g))\.initialize\(\s*(512|768|1024)\b",
        ),
    },
];

/// Ways to agree on a key that a quantum computer can undo.
static CLASSIC_EXCHANGE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"\bKeyAgreement\.getInstance\(\s*\x22(?i:ECDH|DH|DiffieHellman|X25519|X448|XDH)|\bcreate(ECDH|DiffieHellman(Group)?)\(",
        r"|\.exchange\(\s*ec\.ECDH\(|\bX(25519|448)PrivateKey\.generate\(|\becdh\.(P256|P384|P521|X25519)\(\)",
        r"|\bEphemeralSecret::random|\bECDiffieHellman\.Create\(|\bcurve25519\.(X25519|ScalarMult|ScalarBaseMult)\(",
        r"|\bsodium_crypto_(box|kx)\w*\(|\bcrypto_(box|kx)_\w+\(|\bECDH_compute_key\(|\bEVP_PKEY_derive\(",
    ))
    .unwrap()
});

/// What the files show, and sentences on what was not looked at.
#[derive(Default)]
pub struct Texts {
    pub facts: Vec<Fact>,
    pub notes: Vec<String>,
    /// Some files were not looked at: all of them when there are too many, or those that cannot be read.
    pub incomplete: bool,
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

fn first_of(places: &[String]) -> String {
    let more = places.len().saturating_sub(MAX_PLACES);
    let shown = places.iter().take(MAX_PLACES).cloned().collect::<Vec<_>>().join(", ");
    if more > 0 { format!("{shown} and {more} more") } else { shown }
}

/// The line numbers in `text` with a key or a password, and whether the name is one of a key.
pub fn secrets(text: &str, file: &str) -> Vec<(u32, bool)> {
    let is_property = extension(file) == "properties";
    let pattern = if is_property { &PROPERTY } else { &ASSIGNED };
    let mut found = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let is_key = PRIVATE_KEY.is_match(line);
        if line.len() > MAX_LINE && !is_key || is_property && line.trim_start().starts_with('#') {
            continue;
        }
        let code = if is_property { line.to_string() } else { without_comments(line, file) };
        if OUTSIDE.is_match(&code) {
            continue;
        }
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
    let (mut templates, mut places, mut exchanges) = (0, Vec::new(), Vec::new());
    let settings: Vec<(&Setting, Regex)> =
        SETTINGS.iter().filter_map(|s| Some((s, Regex::new(s.code).ok()?))).collect();
    let Some(files) = files::own_files(root, reports_dir) else {
        texts.incomplete = true;
        texts.notes.push(
            "The project has too many files, so none was searched for keys, passwords, settings of TLS and templates.".into(),
        );
        return texts;
    };
    let (mut large, mut long, mut unread) = (Vec::new(), Vec::new(), Vec::new());
    for file in files {
        let end = extension(&file).to_lowercase();
        let (is_key, is_template) = (KEYS.contains(&end.as_str()), TEMPLATES.contains(&end.as_str()));
        if !is_key && !is_template && end != "properties" && !files::is_source(&file) {
            continue;
        }
        let Ok(path) = confine_path(root, &file) else { continue };
        let Ok(metadata) = path.metadata() else { continue };
        if metadata.is_file() && metadata.len() > MAX_BYTES {
            large.push(file);
            continue;
        }
        if !metadata.is_file() {
            continue;
        }
        let Ok(bytes) = std::fs::read(path) else {
            unread.push(file);
            continue;
        };
        let text = String::from_utf8_lossy(&bytes);
        if !is_key {
            let is_long = |(_, line): &(usize, &str)| line.len() > MAX_LINE;
            long.extend(text.lines().enumerate().filter(is_long).map(|(i, _)| format!("{file}:{}", i + 1)));
        }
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
            let settings: Vec<_> =
                settings.iter().filter(|(s, _)| s.endings.is_empty() || s.endings.contains(&end.as_str())).collect();
            for (i, line) in text.lines().enumerate().filter(|(_, l)| l.len() <= MAX_LINE) {
                let raw = line.trim_start();
                // A line of a comment, or of an import, which sets nothing.
                if raw.starts_with(['*', '#']) && end != "c" || raw.starts_with("import ") || raw.starts_with("//") {
                    continue;
                }
                let shown = |p: &Regex| p.is_match(line) && p.is_match(&without_comments(line, &file));
                let line = i as u32 + 1;
                texts.facts.extend(settings.iter().filter(|(s, code)| shown(code) && !(s.endings.contains(&"cs") && NOT_SET.is_match(raw))).map(|(s, _)| Fact {
                    rule: s.rule.into(),
                    cwe: Some(s.cwe.into()),
                    severity: s.severity.into(),
                    unsure: false,
                    title: s.title.into(),
                    file: file.clone(),
                    line: Some(line),
                    advice: Some(s.advice.into()),
                    reference: format!("rule {}", s.rule),
                }));
                if shown(&CLASSIC_EXCHANGE) {
                    exchanges.push(format!("{file}:{line}"));
                }
            }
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
    if !unread.is_empty() {
        texts.incomplete = true;
        texts.notes.push(format!(
            "{} source file(s) could not be read, so what they hold was not assessed: {}.",
            unread.len(),
            first_of(&unread)
        ));
    }
    for (places, what) in [(&large, "file(s) are too large"), (&long, "line(s) are too long")] {
        if !places.is_empty() {
            let (n, places) = (places.len(), first_of(places));
            texts.notes.push(format!("{n} {what} to be searched for keys, passwords and settings of TLS: {places}."));
        }
    }
    if templates > 0 {
        let mut note = format!("{templates} template(s) of pages were not analyzed.");
        if !places.is_empty() {
            note.push_str(&format!(
                " These lines write a value without escaping it, and nobody looked at where it comes from: {}.",
                first_of(&places)
            ));
        }
        texts.notes.push(note);
    }
    if !exchanges.is_empty() {
        texts.notes.push(format!(
            "{} place(s) agree on a key in a way that a quantum computer could undo later. Plan their migration by \
             how long the data has to stay secret, which was not assessed: {}.",
            exchanges.len(),
            first_of(&exchanges)
        ));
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
        // A name or a comment is no sign that the value comes from elsewhere.
        assert_eq!(found("a.java", "String vaultPassword = \"Sup3rSecret1\";"), Some(false));
        assert_eq!(found("a.py", "password = 'Hunter2hunter'  # TODO: move to vault"), Some(false));
        for (file, line) in [
            ("a.js", "const key = 'settings_page_title_of_the_form'"),
            ("a.py", "SECRET_KEY = os.environ.get('SECRET_KEY', 'abcdef123')"),
            ("a.py", "SECRET_KEY = 'SECRET_KEY'"),
            ("a.py", "secret = secret.encode('utf-8')"),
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
            ("a.py", "db_password = vault.read('pass1word')"),
        ] {
            assert_eq!(found(file, line), None, "{line}");
        }
    }

    #[test]
    fn files_and_lines_that_are_too_long_are_named() {
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, text: String| std::fs::write(dir.path().join(name), text).unwrap();
        write("big.py", "x = 1\n".repeat(200_000));
        write("long.py", format!("a = 1\npassword = 'abc12345' {}\n", "x".repeat(super::MAX_LINE)));
        let notes = read(dir.path(), &dir.path().join("reports")).notes.join("\n");
        assert!(notes.contains("1 file(s) are too large") && notes.contains("big.py"), "{notes}");
        assert!(notes.contains("1 line(s) are too long") && notes.contains("long.py:2"), "{notes}");
    }

    #[test]
    fn settings_that_analyzers_do_not_list_are_read_from_the_text() {
        let dir = tempfile::tempdir().unwrap();
        for (file, text) in [
            ("a.rs", "let c = Client::builder().danger_accept_invalid_certs(true).build();\n// .danger_accept_invalid_certs(true)\n"),
            ("b.rs", "let c = Client::builder().danger_accept_invalid_certs(false).build();\n"),
            ("a.js", "https.createServer({ minVersion: 'TLSv1' });\nhttps.createServer({ minVersion: 'TLSv1.2' });\n"),
            ("a.cs", "handler.SslProtocols = SslProtocols.Tls11;\nhandler.SslProtocols = SslProtocols.Tls12;\n\
                ServicePointManager.SecurityProtocol &= ~(SecurityProtocolType.Ssl3 | SecurityProtocolType.Tls);\n\
                if (used == SslProtocols.Tls) Warn();\n"),
            ("a.py", "k = rsa.generate_private_key(public_exponent=65537, key_size=1024)\nx = X25519PrivateKey.generate()\n"),
        ] {
            std::fs::write(dir.path().join(file), text).unwrap();
        }
        let texts = read(dir.path(), &dir.path().join("reports"));
        let found: Vec<_> = texts.facts.iter().map(|f| (f.rule.as_str(), f.file.as_str(), f.line.unwrap())).collect();
        assert_eq!(
            found,
            [("old-tls-version", "a.cs", 1), ("old-tls-version", "a.js", 1), ("short-key", "a.py", 1), ("certificate-check-off", "a.rs", 1)]
        );
        assert!(texts.notes.iter().any(|n| n.starts_with("1 place(s)") && n.ends_with("a.py:2.")), "{:?}", texts.notes);
        for setting in super::SETTINGS {
            regex::Regex::new(setting.code).unwrap();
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
