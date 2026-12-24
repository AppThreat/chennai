//! What an Android app says in its manifests, and what its Kotlin and Java code does with an intent
//! that another app can send. No analyzer reads a manifest, and the analyzers list a WebView call
//! without the path to it, unless they know the classes of the app's libraries.
//!
//! The code is read as text, one function at a time. A value counts as one of an intent when the
//! statements of the same function give it from one. Nothing here proves a data flow, so these
//! findings are of low confidence.

use super::files;
use super::source::without_comments;
use super::text::Texts;
use crate::agent::markdown::{clip, visible};
use crate::agent::shell::confine_path;
use crate::shared::facts::Fact;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::LazyLock;

/// Larger files are not read.
const MAX_BYTES: u64 = 1024 * 1024;
/// The most elements and the deepest nesting of one XML file.
const MAX_ELEMENTS: usize = 20_000;
const MAX_DEPTH: usize = 64;
/// The most lines of a call whose arguments go on.
const MAX_CALL_LINES: usize = 6;
/// The most places to name in one sentence.
const MAX_PLACES: usize = 10;

// ---------------------------------------------------------------------------------------------
// A small XML reader. Declarations of entities are skipped, so no entity of the file is expanded.

struct Element {
    name: String,
    line: u32,
    attributes: Vec<(String, String)>,
    children: Vec<Element>,
}

impl Element {
    /// The value of an attribute, by its name without the prefix of its namespace.
    fn get(&self, name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(key, _)| key.rsplit(':').next() == Some(name))
            .map(|(_, value)| value.as_str())
    }

    fn is(&self, name: &str, value: &str) -> bool {
        self.get(name) == Some(value)
    }

    fn all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Element> {
        self.children.iter().filter(move |c| c.name == name)
    }
}

/// The predefined entities of XML. Others stay as they are written.
fn decoded(text: &str) -> String {
    text.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn attributes(mut text: &str) -> Result<Vec<(String, String)>, String> {
    let mut found = Vec::new();
    loop {
        text = text.trim_start();
        if text.is_empty() {
            return Ok(found);
        }
        let (name, rest) = text.split_once('=').ok_or("an attribute has no value")?;
        let rest = rest.trim_start();
        let quote = rest.chars().next().filter(|c| matches!(c, '"' | '\'')).ok_or("an attribute has no quotes")?;
        let (value, rest) = rest[1..].split_once(quote).ok_or("an attribute does not end")?;
        found.push((name.trim().to_string(), decoded(value)));
        text = rest;
    }
}

/// Where a tag ends, which is the first `>` outside of quotes.
fn tag_end(text: &str) -> Option<usize> {
    let mut quote = None;
    for (at, c) in text.char_indices() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None if matches!(c, '"' | '\'') => quote = Some(c),
            None if c == '>' => return Some(at),
            None => {}
        }
    }
    None
}

/// How long a `<!...>` declaration is, with the brackets of a document type.
fn declaration_end(text: &str) -> Option<usize> {
    let mut brackets = 0;
    let mut quote = None;
    for (at, c) in text.char_indices() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None => match c {
                '"' | '\'' => quote = Some(c),
                '[' => brackets += 1,
                ']' => brackets -= 1,
                '>' if brackets <= 0 => return Some(at),
                _ => {}
            },
        }
    }
    None
}

fn parse(text: &str) -> Result<Element, String> {
    let mut open: Vec<Element> = vec![Element { name: String::new(), line: 0, attributes: Vec::new(), children: Vec::new() }];
    let (mut at, mut line, mut seen) = (0, 1u32, 0);
    while let Some(start) = text[at..].find('<').map(|i| at + i) {
        line += text[at..start].matches('\n').count() as u32;
        let rest = &text[start..];
        let skip = |end: &str| rest.find(end).map(|i| i + end.len()).ok_or("a comment or section does not end");
        let length = if rest.starts_with("<!--") {
            skip("-->")?
        } else if rest.starts_with("<![CDATA[") {
            skip("]]>")?
        } else if rest.starts_with("<?") {
            skip("?>")?
        } else if rest.starts_with("<!") {
            declaration_end(rest).ok_or("a declaration does not end")? + 1
        } else {
            let end = tag_end(rest).ok_or("a tag does not end")?;
            let inner = &rest[1..end];
            if let Some(name) = inner.strip_prefix('/') {
                let element = open.pop().filter(|e| e.name == name.trim()).ok_or("the tags do not match")?;
                open.last_mut().ok_or("the tags do not match")?.children.push(element);
            } else {
                seen += 1;
                let alone = inner.ends_with('/');
                let inner = inner.strip_suffix('/').unwrap_or(inner);
                let name_end = inner.find(char::is_whitespace).unwrap_or(inner.len());
                let element = Element {
                    name: inner[..name_end].to_string(),
                    line,
                    attributes: attributes(&inner[name_end..])?,
                    children: Vec::new(),
                };
                if element.name.is_empty() {
                    return Err("a tag has no name".into());
                }
                if seen > MAX_ELEMENTS || open.len() > MAX_DEPTH {
                    return Err("it has too many elements".into());
                }
                if alone {
                    open.last_mut().ok_or("the tags do not match")?.children.push(element);
                } else {
                    open.push(element);
                }
            }
            end + 1
        };
        line += rest[..length].matches('\n').count() as u32;
        at = start + length;
    }
    let mut document = open.pop().ok_or("the file is empty")?;
    if !open.is_empty() {
        return Err("an element does not end".into());
    }
    document.children.pop().ok_or_else(|| "it has no element".into())
}

// ---------------------------------------------------------------------------------------------
// Manifests.

/// What the manifests say that the code is judged by.
#[derive(Default)]
struct App {
    /// The simple names of components, with whether another app can start them.
    components: BTreeMap<String, bool>,
}

fn text_of(root: &Path, file: &str) -> Option<String> {
    let path = confine_path(root, file).ok()?;
    let metadata = path.metadata().ok()?;
    (metadata.is_file() && metadata.len() <= MAX_BYTES)
        .then(|| std::fs::read(path).ok())
        .flatten()
        .map(|b| String::from_utf8_lossy(&b).into_owned())
}

/// The XML file, or a note on why it was not read.
fn xml(root: &Path, file: &str, notes: &mut Vec<String>) -> Option<Element> {
    let parsed = text_of(root, file).ok_or_else(|| "it could not be read".to_string()).and_then(|t| parse(&t));
    parsed.map_err(|e| notes.push(format!("The settings in {} were not assessed: {e}.", visible(file)))).ok()
}

/// The version of Android that the build of the module of a manifest is made for.
fn target_sdk(root: &Path, manifest: &str, element: &Element) -> Option<u32> {
    static TARGET: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\btargetSdk(?:Version)?\s*(?:=\s*|\(\s*)?(\d+)\b").unwrap());
    if let Some(version) = element.all("uses-sdk").find_map(|u| u.get("targetSdkVersion")) {
        return version.parse().ok();
    }
    let module = manifest.split_once("src/").map_or("", |(module, _)| module);
    ["build.gradle", "build.gradle.kts"]
        .iter()
        .filter_map(|name| text_of(root, &format!("{module}{name}")))
        .find_map(|t| TARGET.captures(&t).and_then(|c| c[1].parse().ok()))
}

/// The file of the resources of a module that `@xml/name` names, seen from its manifest.
fn resource(manifest: &str, value: &str) -> Option<String> {
    let name = value.strip_prefix("@xml/")?;
    let folder = manifest.rsplit_once('/').map_or("", |(folder, _)| folder);
    let folder = if folder.is_empty() { String::new() } else { format!("{folder}/") };
    name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_').then(|| format!("{folder}res/xml/{name}.xml"))
}

fn fact(rule: &str, cwe: &str, severity: &str, title: String, file: &str, line: u32, advice: &str) -> Fact {
    Fact {
        rule: rule.into(),
        cwe: Some(cwe.into()),
        severity: severity.into(),
        unsure: false,
        title,
        file: file.into(),
        line: Some(line),
        advice: Some(advice.into()),
        reference: format!("rule {rule}"),
    }
}

const EXPORT_ADVICE: &str = "Set android:exported=\"false\", or ask for a permission with the protection level \
                             `signature`.";

/// Whether the filters of a component make it the start of the app.
fn is_launcher(component: &Element) -> bool {
    component.all("intent-filter").any(|f| {
        f.all("action").any(|a| a.is("name", "android.intent.action.MAIN"))
            && f.all("category").any(|c| c.is("name", "android.intent.category.LAUNCHER"))
    })
}

/// The schemes by which a page or another app can open a component with a link.
fn link_schemes(component: &Element) -> BTreeSet<String> {
    component
        .all("intent-filter")
        .filter(|f| f.all("category").any(|c| c.is("name", "android.intent.category.BROWSABLE")))
        .flat_map(|f| f.all("data"))
        .filter_map(|d| d.get("scheme"))
        .map(String::from)
        .collect()
}

fn manifest(root: &Path, file: &str, app: &mut App, texts: &mut Texts) {
    let Some(document) = xml(root, file, &mut texts.notes) else { return };
    if document.name != "manifest" {
        return;
    }
    if file.contains("src/debug/") {
        texts.notes.push(format!("{} is only in debug builds, so its settings were not assessed.", visible(file)));
        return;
    }
    let target = target_sdk(root, file, &document);
    // Permissions of this app that any other app is given when it asks.
    let weak: BTreeSet<&str> = document
        .all("permission")
        .filter(|p| !p.get("protectionLevel").is_some_and(|l| l.contains("signature")))
        .filter_map(|p| p.get("name"))
        .collect();
    let Some(application) = document.all("application").next() else { return };
    let found = &mut texts.facts;
    let line = application.line;
    if application.is("debuggable", "true") {
        found.push(fact(
            "android-debuggable",
            "CWE-489",
            "high",
            "The app can be debugged, so anyone with the device can run code as the app".into(),
            file,
            line,
            "Remove android:debuggable, so that the build sets it for debug builds only.",
        ));
    }
    let has_backup_rules =
        application.get("dataExtractionRules").is_some() || application.get("fullBackupContent").is_some();
    if application.is("allowBackup", "true") && !has_backup_rules {
        found.push(fact(
            "android-backup",
            "CWE-530",
            "low",
            "The data of the app can be copied with a backup of the device".into(),
            file,
            line,
            "Set android:allowBackup=\"false\", or name what a backup may hold with android:dataExtractionRules.",
        ));
    }
    cleartext(root, file, application, target, texts);
    let application_permission = application.get("permission");
    let mut links = Vec::new();
    for component in &application.children {
        if !matches!(component.name.as_str(), "activity" | "activity-alias" | "service" | "receiver" | "provider")
            || component.is("enabled", "false")
            || component.is("node", "remove")
        {
            continue;
        }
        let name = component.get("name").unwrap_or("");
        let simple = name.rsplit('.').next().unwrap_or(name).to_string();
        let is_provider = component.name == "provider";
        let filtered = component.all("intent-filter").next().is_some();
        let exported = match component.get("exported") {
            Some(value) => value == "true",
            // A provider was open by default before Android 4.2, and others are when they have a filter.
            None if is_provider => target.is_some_and(|t| t < 17),
            None => filtered,
        };
        app.components.insert(simple.clone(), exported || app.components.get(&simple) == Some(&true));
        if is_provider {
            file_paths(root, file, component, texts);
        }
        if !exported {
            continue;
        }
        let schemes = link_schemes(component);
        if !schemes.is_empty() {
            links.push(format!("{simple} ({})", schemes.into_iter().collect::<Vec<_>>().join(", ")));
        }
        // Whether only an app with the same signature, or the system, gets through.
        let guarded = |attribute: Option<&str>| attribute.or(application_permission).is_some_and(|p| !weak.contains(p));
        let asked = component.get("permission").or(application_permission);
        let line = component.line;
        let name = visible(&clip(&simple, 80));
        if is_provider {
            let read = guarded(component.get("readPermission").or(component.get("permission")));
            let write = guarded(component.get("writePermission").or(component.get("permission")));
            if read && write {
                continue;
            }
            let any = component.get("permission").or(component.get("readPermission")).or(application_permission);
            let (severity, title) = match any {
                None => ("high", format!("The content provider {name} is open to every app")),
                Some(_) if !read => ("high", format!("The content provider {name} asks for a permission that every app gets")),
                // Whether there is anything to write is in the code of the provider.
                Some(_) => ("low", format!("The content provider {name} asks for a permission to be read, and none to be written")),
            };
            texts.facts.push(fact("android-exported-provider", "CWE-926", severity, title, file, line, EXPORT_ADVICE));
        } else if !is_launcher(component) && !filtered && !guarded(asked) {
            // An intent filter says what the component is for, so only one without is reported.
            let severity = if matches!(component.name.as_str(), "service" | "receiver") { "medium" } else { "low" };
            texts.facts.push(fact(
                "android-exported-component",
                "CWE-926",
                severity,
                format!("Every app can start the {} {name}, which names no intent it is for", component.name),
                file,
                line,
                EXPORT_ADVICE,
            ));
        }
    }
    if !links.is_empty() {
        let shown = links.iter().take(MAX_PLACES).cloned().collect::<Vec<_>>().join(", ");
        texts.notes.push(format!(
            "{} part(s) of the app can be opened by a link on a web page, so what they take from the link is \
             input of an attacker: {}.",
            links.len(),
            visible(&shown)
        ));
    }
}

fn cleartext(root: &Path, file: &str, application: &Element, target: Option<u32>, texts: &mut Texts) {
    const ADVICE: &str = "Use https, and set android:usesCleartextTraffic=\"false\".";
    let title = "The app may send data without encryption";
    // A configuration of the network takes the place of the attribute since Android 7.
    if let Some(value) = application.get("networkSecurityConfig") {
        let Some(config) = resource(file, value) else { return };
        let Some(document) = xml(root, &config, &mut texts.notes) else { return };
        for base in document.all("base-config").filter(|b| b.is("cleartextTrafficPermitted", "true")) {
            texts.facts.push(fact("android-cleartext", "CWE-319", "medium", title.into(), &config, base.line, ADVICE));
        }
    } else if application.is("usesCleartextTraffic", "true") {
        texts.facts.push(fact("android-cleartext", "CWE-319", "medium", title.into(), file, application.line, ADVICE));
    } else if application.get("usesCleartextTraffic").is_none() && target.is_some_and(|t| t < 28) {
        let title = "The app may send data without encryption, which is the default of its target version";
        texts.facts.push(fact("android-cleartext", "CWE-319", "low", title.into(), file, application.line, ADVICE));
    }
}

/// The folders that a FileProvider shares.
fn file_paths(root: &Path, file: &str, provider: &Element, texts: &mut Texts) {
    let paths = provider
        .all("meta-data")
        .filter(|m| m.get("name").is_some_and(|n| n.ends_with("FILE_PROVIDER_PATHS")))
        .filter_map(|m| m.get("resource"))
        .filter_map(|r| resource(file, r));
    for paths in paths {
        let Some(document) = xml(root, &paths, &mut texts.notes) else { continue };
        for path in &document.children {
            let whole = matches!(path.get("path").unwrap_or(""), "" | "." | "/" | "./");
            let (severity, what) = match path.name.as_str() {
                "root-path" if whole => ("high", "the whole file system"),
                "root-path" => ("medium", "folders below the root of the file system"),
                "external-path" if whole => ("medium", "the whole shared storage"),
                _ => continue,
            };
            texts.facts.push(fact(
                "android-file-provider",
                "CWE-732",
                severity,
                format!("The file provider can share {what}"),
                &paths,
                path.line,
                "Name the folders of the app that hold the files to share, such as files-path or cache-path \
                 with a folder of their own.",
            ));
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Kotlin and Java code.

/// Where a function or method starts.
static FUNCTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"^\s*(?:@\w+\s+)*(?:(?:public|private|protected|internal|override|open|suspend|inline|static|final|synchronized)\s+)*",
        r"(?:fun\b|(?:[A-Za-z_][\w.]*(?:<[^()]*>)?(?:\[\])*)\s+\w+\s*\([^;=]*\)\s*(?:throws[\w.,\s]+)?\{)",
    ))
    .unwrap()
});
/// Whether a line starts a function, and not a statement that looks like the head of one.
fn starts_function(line: &str) -> bool {
    let first = line.trim_start().split([' ', '(']).next().unwrap_or("");
    !matches!(first, "else" | "return" | "new" | "throw") && FUNCTION.is_match(line)
}
/// What another app can put into an intent.
static INTENT_VALUE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?:\b[iI]ntent\b|\bgetIntent\(\))\s*[!?]*\s*\.\s*(?:data\b|dataString\b|extras\b",
        r"|get(?:Data|DataString|Extras|ClipData)\b|get\w*Extra\b)",
    ))
    .unwrap()
});
/// An intent, or the text of one, that an intent carries.
static CARRIED_INTENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?:\b[iI]ntent\b|\bgetIntent\(\)|\bextras\b)\s*[!?]*\s*\.\s*get(?:Parcelable|Serializable)(?:Extra)?\s*(?:<\s*Intent\b|\()",
        r"|\bIntent\.(?:parseUri|getIntent)\s*\(",
    ))
    .unwrap()
});
static ASSIGNMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|[\s({;])(\w+)\s*(?::\s*[\w.<>?\[\]]+\s*)?=\s*([^=].*)$").unwrap()
});
/// Calls that show the page of an address, or run a script.
static LOADS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:loadUrl|postUrl|loadData|loadDataWithBaseURL|evaluateJavascript)\s*\(").unwrap());
/// Calls that start what an intent names.
static STARTS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:startActivity|startActivityForResult|startActivities|startService|startForegroundService|bindService|sendBroadcast|sendOrderedBroadcast)\s*\(")
        .unwrap()
});
static SCRIPT_ON: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bjavaScriptEnabled\s*=\s*true\b|\bsetJavaScriptEnabled\s*\(\s*true\b").unwrap());
static UNIVERSAL_FILE_ACCESS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(set)?allow(UniversalAccess|FileAccess)FromFileURLs\s*(\(\s*true|=\s*true)").unwrap()
});
/// A fixed address whose host ends before the value is added.
static FIXED_HOST: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"^\s*"(?:https?://[^"/$]+/|file:///android_asset/)"#).unwrap());

/// A page that is a part of the app.
static PAGE_OF_APP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"^\s*"(?:file:///android_asset/|https://appassets\.androidplatform\.net/)[^"$]*"\s*$"#).unwrap());

/// Whether every address that a file loads is a page of the app, as a text or as a constant of the file. A
/// file without such a call says nothing about what its views show.
fn shows_only_own_pages(lines: &[String]) -> bool {
    let mut loaded = 0;
    for (i, line) in lines.iter().enumerate() {
        // A script runs in the page that is there.
        for call in LOADS.find_iter(line).filter(|c| !c.as_str().starts_with("evaluateJavascript")) {
            let argument = arguments(lines, i, call.end());
            let name = argument.trim();
            if name.starts_with("\"javascript:") {
                continue;
            }
            let constant = || {
                let given = Regex::new(&format!(r"\b{}\b[\w\s:]*=(.*?);?\s*$", regex::escape(name))).ok()?;
                lines.iter().find_map(|l| given.captures(l).map(|c| PAGE_OF_APP.is_match(&c[1])))
            };
            let is_name = !name.is_empty() && name.chars().all(|c| c.is_alphanumeric() || c == '_');
            if !PAGE_OF_APP.is_match(name) && !(is_name && constant() == Some(true)) {
                return false;
            }
            loaded += 1;
        }
    }
    loaded > 0
}

/// The text without block comments, with as many lines.
fn lines_of(text: &str, file: &str) -> Vec<String> {
    let mut inside = false;
    text.lines()
        .map(|line| {
            let mut rest = line;
            let mut kept = String::new();
            loop {
                if inside {
                    let Some((_, after)) = rest.split_once("*/") else { break };
                    (rest, inside) = (after, false);
                } else if let Some((before, after)) = rest.split_once("/*")
                    && before.matches('"').count() % 2 == 0
                    && !before.contains("//")
                {
                    kept.push_str(before);
                    (rest, inside) = (after, true);
                } else {
                    kept.push_str(rest);
                    break;
                }
            }
            without_comments(&kept, file)
        })
        .collect()
}

/// The arguments of the call whose `(` ends at `from`, which can go on over lines.
fn arguments(lines: &[String], at: usize, from: usize) -> String {
    let (mut out, mut depth, mut quoted) = (String::new(), 1, false);
    for (i, line) in lines.iter().enumerate().skip(at).take(MAX_CALL_LINES) {
        let line = if i == at { &line[from..] } else { line.as_str() };
        for c in line.chars() {
            match c {
                '"' => quoted = !quoted,
                '(' if !quoted => depth += 1,
                ')' if !quoted => depth -= 1,
                _ => {}
            }
            if depth == 0 {
                return out;
            }
            out.push(c);
        }
        out.push(' ');
    }
    out
}

/// Whether `code` reads the variable `name`, and not a property of that name of something else.
fn reads(code: &str, name: &str) -> bool {
    code.match_indices(name).any(|(at, _)| {
        let before = code[..at].chars().next_back();
        let after = code[at + name.len()..].chars().next();
        let part = |c: char| c.is_alphanumeric() || c == '_';
        !before.is_some_and(|c| part(c) || c == '.') && !after.is_some_and(part)
    })
}

/// A call that takes a value of an intent.
struct Hit {
    line: u32,
    redirect: bool,
    /// The check on the value in the function, when it has one.
    checked: Option<String>,
}

/// The check of an address or of the target of an intent in `body`, on one of `names`.
fn check_of(body: &[String], names: &[&str], redirect: bool) -> Option<String> {
    let what = if redirect {
        r"(?:component|`package`|getPackage\(|getComponent\(|resolveActivity\()"
    } else {
        r"(?:host|authority|getHost\(|getAuthority\(|startsWith\(|endsWith\(|matches\()"
    };
    names.iter().find_map(|name| {
        let name = regex::escape(name);
        let check = Regex::new(&format!(
            r"\b{name}\b[!?]*(?:\.toUri\(\)[!?]*)?\.\s*{what}|\bUri\.parse\(\s*{name}[^)]*\)[!?]*\.\s*{what}|\bURLUtil\.\w+\(\s*{name}\b"
        ))
        .ok()?;
        body.iter().find_map(|l| check.find(l).map(|m| m.as_str().to_string()))
    })
}

/// The calls of one function that take a value of an intent. `body` starts at line `first`.
fn hits(body: &[String], first: usize, has_web_view: bool) -> Vec<Hit> {
    // The names that hold a value of an intent, and those that hold an intent out of one.
    let (mut values, mut intents): (BTreeSet<String>, BTreeSet<String>) = Default::default();
    let mut found = Vec::new();
    for (i, line) in body.iter().enumerate() {
        if let Some(assigned) = ASSIGNMENT.captures(line) {
            let (name, value) = (assigned[1].to_string(), assigned[2].to_string());
            if CARRIED_INTENT.is_match(&value) || intents.iter().any(|n| reads(&value, n)) {
                intents.insert(name.clone());
                values.insert(name);
            } else if INTENT_VALUE.is_match(&value) || values.iter().any(|n| reads(&value, n)) {
                values.insert(name);
            }
        }
        let (call, redirect) = match (LOADS.find(line).filter(|_| has_web_view), STARTS.find(line)) {
            (Some(call), _) => (call, false),
            (None, Some(call)) => (call, true),
            _ => continue,
        };
        let argument = arguments(body, i, call.end());
        let (source, names) = if redirect { (&CARRIED_INTENT, &intents) } else { (&INTENT_VALUE, &values) };
        let named: Vec<&str> = names.iter().map(String::as_str).filter(|n| reads(&argument, n)).collect();
        if !source.is_match(&argument) && named.is_empty() || !redirect && FIXED_HOST.is_match(&argument) {
            continue;
        }
        let checked = check_of(body, &named, redirect);
        found.push(Hit { line: (first + i + 1) as u32, redirect, checked });
    }
    found
}

struct Code {
    file: String,
    lines: Vec<String>,
}

fn code_findings(code: &[Code], app: &App, texts: &mut Texts) {
    let (mut all, mut own_pages) = (Vec::new(), Vec::new());
    for Code { file, lines } in code {
        let has_web_view = lines.iter().any(|l| l.contains("WebView"));
        let mut starts: Vec<usize> = (0..lines.len()).filter(|i| starts_function(&lines[*i])).collect();
        starts.push(lines.len());
        for pair in starts.windows(2) {
            let body = &lines[pair[0]..pair[1]];
            all.extend(hits(body, pair[0], has_web_view).into_iter().map(|hit| (file, hit)));
        }
        if lines.iter().any(|l| SCRIPT_ON.is_match(l)) {
            let own = shows_only_own_pages(lines);
            for (i, _) in lines.iter().enumerate().filter(|(_, l)| l.contains("addJavascriptInterface(")) {
                if own {
                    own_pages.push(format!("{file}:{}", i + 1));
                    continue;
                }
                let mut found = fact(
                    "webview-bridge",
                    "CWE-749",
                    "medium",
                    "Scripts of the pages in a WebView can call into the app".into(),
                    file,
                    (i + 1) as u32,
                    "Show only pages that are part of the app in a view with a bridge, or take the bridge out.",
                );
                found.unsure = true;
                texts.facts.push(found);
            }
        }
    }
    // An intent that is started again lets every app reach the parts that are not exported.
    let redirected = all.iter().any(|(_, hit)| hit.redirect && hit.checked.is_none());
    let (mut unreachable, mut checked) = (Vec::new(), Vec::new());
    for (file, hit) in all {
        let stem = file.rsplit('/').next().unwrap_or("").split('.').next().unwrap_or("");
        let place = format!("{file}:{}", hit.line);
        if let Some(check) = hit.checked {
            checked.push(format!("{place} (`{check}`)"));
            continue;
        }
        let exported = app.components.get(stem);
        let universal = code.iter().any(|c| &c.file == file && c.lines.iter().any(|l| UNIVERSAL_FILE_ACCESS.is_match(l)));
        if exported == Some(&false) && !redirected && !universal {
            unreachable.push(place);
            continue;
        }
        let severity = if exported == Some(&true) || universal { "high" } else { "medium" };
        let mut found = if hit.redirect {
            fact(
                "intent-redirection",
                "CWE-926",
                severity,
                "An intent that may come from another app is started".into(),
                file,
                hit.line,
                "Do not start an intent that another app sent. Build a new one from the values that are allowed.",
            )
        } else {
            fact(
                "webview-address",
                "CWE-939",
                severity,
                "A WebView may load an address that another app chooses".into(),
                file,
                hit.line,
                "Load only https addresses of hosts from a fixed list, and compare the host of the parsed address.",
            )
        };
        found.unsure = true;
        texts.facts.push(found);
    }
    let intent = "call(s) with a value of an intent were not reported, because";
    for (places, what) in [
        (unreachable, format!("{intent} the manifest does not let another app start that part of the app")),
        (checked, format!("{intent} the function checks the value first, and a rule cannot tell if that is enough")),
        (own_pages, "bridge(s) to scripts of a WebView were not reported, because the file loads only pages of the app in it".into()),
    ] {
        if !places.is_empty() {
            let shown = places.iter().take(MAX_PLACES).cloned().collect::<Vec<_>>().join(", ");
            texts.notes.push(format!("{} {what}: {}.", places.len(), visible(&shown)));
        }
    }
}

/// Add what the manifests and the code of Android apps show. A project without a manifest has neither.
pub fn read(root: &Path, reports_dir: &Path, texts: &mut Texts) {
    let Some(files) = files::own_files(root, reports_dir) else { return };
    let own = |f: &&String| !f.contains("androidTest/") && !super::is_example(f);
    let manifests: Vec<&String> =
        files.iter().filter(own).filter(|f| f.rsplit('/').next() == Some("AndroidManifest.xml")).collect();
    if manifests.is_empty() {
        return;
    }
    let mut app = App::default();
    for file in manifests {
        manifest(root, file, &mut app, texts);
    }
    let code: Vec<Code> = files
        .iter()
        .filter(own)
        .filter(|f| f.ends_with(".kt") || f.ends_with(".java"))
        .filter_map(|f| Some(Code { file: f.clone(), lines: lines_of(&text_of(root, f)?, f) }))
        .collect();
    code_findings(&code, &app, texts);
}

#[cfg(test)]
mod tests {
    use super::{Texts, parse, read};

    #[test]
    fn a_manifest_is_read_without_expanding_entities() {
        let document = parse(
            "<?xml version=\"1.0\"?>\n<!DOCTYPE a [ <!ENTITY big \"aaaa\"> ]>\n<!-- <b/> -->\n<a x=\"1 > 0 &amp; &big;\">\n  <b/>\n</a>",
        )
        .unwrap();
        assert_eq!((document.name.as_str(), document.line), ("a", 4));
        assert_eq!(document.get("x"), Some("1 > 0 & &big;"));
        assert_eq!(document.children[0].line, 5);
        for bad in ["<a>", "<a></b>", "<a x=1/>", "<a x=\"1/>", "<!-- ", "text", &"<a>".repeat(100)] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    fn found(files: &[(&str, &str)]) -> (Vec<(String, String, u32, String)>, String) {
        let dir = tempfile::tempdir().unwrap();
        for (file, text) in files {
            let path = dir.path().join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        let mut texts = Texts::default();
        read(dir.path(), &dir.path().join("reports"), &mut texts);
        let mut facts: Vec<_> = texts
            .facts
            .into_iter()
            .map(|f| (f.rule, f.file.rsplit('/').next().unwrap().to_string(), f.line.unwrap(), f.severity))
            .collect();
        facts.sort();
        (facts, texts.notes.join("\n"))
    }

    fn manifest(attributes: &str, components: &str) -> String {
        format!(
            "<manifest xmlns:android=\"http://schemas.android.com/apk/res/android\">\n\
             <permission android:name=\"p.OPEN\"/>\n\
             <permission android:name=\"p.SIGNED\" android:protectionLevel=\"signature\"/>\n\
             <application {attributes}>\n{components}\n</application>\n</manifest>\n"
        )
    }

    #[test]
    fn a_weak_manifest_is_reported_and_a_repaired_one_is_not() {
        let paths = "<paths>\n<root-path name=\"r\" path=\"/\"/>\n</paths>\n";
        let share = "<provider android:name=\"androidx.core.content.FileProvider\" android:exported=\"false\">\
                     <meta-data android:name=\"android.support.FILE_PROVIDER_PATHS\" android:resource=\"@xml/paths\"/></provider>";
        let weak = manifest(
            "android:debuggable=\"true\" android:allowBackup=\"true\" android:usesCleartextTraffic=\"true\"",
            &format!(
                "<provider android:name=\".Data\" android:exported=\"true\"/>\n\
                 <provider android:name=\".Read\" android:exported=\"true\" android:permission=\"p.OPEN\"/>\n\
                 <service android:name=\".Work\" android:exported=\"true\"/>\n{share}"
            ),
        );
        let (facts, _) = found(&[("app/src/main/AndroidManifest.xml", &weak), ("app/src/main/res/xml/paths.xml", paths)]);
        let rules: Vec<_> = facts.iter().map(|(r, _, l, s)| (r.as_str(), *l, s.as_str())).collect();
        assert_eq!(
            rules,
            [
                ("android-backup", 4, "low"),
                ("android-cleartext", 4, "medium"),
                ("android-debuggable", 4, "high"),
                ("android-exported-component", 7, "medium"),
                ("android-exported-provider", 5, "high"),
                ("android-exported-provider", 6, "high"),
                ("android-file-provider", 2, "high"),
            ]
        );
        let repaired = manifest(
            "android:allowBackup=\"false\" android:usesCleartextTraffic=\"false\"",
            &format!(
                "<provider android:name=\".Data\" android:exported=\"true\" android:permission=\"p.SIGNED\"/>\n\
                 <service android:name=\".Work\" android:exported=\"false\"/>\n\
                 <activity android:name=\".Start\" android:exported=\"true\"><intent-filter>\
                 <action android:name=\"android.intent.action.MAIN\"/>\
                 <category android:name=\"android.intent.category.LAUNCHER\"/></intent-filter></activity>\n{share}"
            ),
        );
        let paths = "<paths>\n<cache-path name=\"r\" path=\"shared/\"/>\n</paths>\n";
        let (facts, notes) = found(&[("app/src/main/AndroidManifest.xml", &repaired), ("app/src/main/res/xml/paths.xml", paths)]);
        assert!(facts.is_empty() && notes.is_empty(), "{facts:?} {notes}");
    }

    #[test]
    fn a_missing_attribute_takes_the_default_of_the_target_version() {
        let provider = manifest("", "<provider android:name=\".Data\"/>");
        for (target, expected) in [("16", vec!["android-cleartext", "android-exported-provider"]), ("34", vec![])] {
            let gradle = format!("android {{ defaultConfig {{ targetSdk = {target} }} }}");
            let (facts, _) = found(&[("app/src/main/AndroidManifest.xml", &provider), ("app/build.gradle.kts", &gradle)]);
            assert_eq!(facts.iter().map(|f| f.0.as_str()).collect::<Vec<_>>(), expected, "{target}");
        }
    }

    #[test]
    fn a_malformed_manifest_is_a_note() {
        let (facts, notes) = found(&[("AndroidManifest.xml", "<manifest><application></manifest>")]);
        assert!(facts.is_empty() && notes.contains("were not assessed"), "{notes}");
    }

    const WEAK: &str = r#"package a
class Page : Activity() {
    override fun onCreate(state: Bundle?) {
        val web = WebView(this)
        web.settings.javaScriptEnabled = true
        web.addJavascriptInterface(Bridge(), "app")
        var address: String? = null
        address = intent.data?.getQueryParameter("url")
        web.loadUrl(address)
        web.loadUrl(intent.getStringExtra("url")!!)
        val next = intent.getParcelableExtra<Intent>("next")
        startActivity(next)
    }
}
"#;

    const REPAIRED: &str = r#"package a
class Page : Activity() {
    override fun onCreate(state: Bundle?) {
        val web = WebView(this)
        web.addJavascriptInterface(Bridge(), "app")
        web.loadUrl("https://example.org/?q=" + intent.getStringExtra("q"))
        web.loadUrl("file:///android_asset/help.html")
        /* web.loadUrl(intent.dataString) */
        startActivity(Intent(this, Other::class.java))
    }

    fun checked(web: WebView) {
        val address = intent.getStringExtra("url")
        if (Uri.parse(address).host == "example.org") web.loadUrl(address)
    }

    fun other(web: WebView, data: Data) {
        val url = data.intent
        web.loadUrl(url)
    }
}
"#;

    #[test]
    fn a_value_of_an_intent_in_a_web_view_is_reported_and_a_checked_one_is_not() {
        let manifest = manifest("", "<activity android:name=\".Page\" android:exported=\"true\"><intent-filter/></activity>");
        let (facts, _) = found(&[("src/main/AndroidManifest.xml", &manifest), ("src/main/java/a/Page.kt", WEAK)]);
        let rules: Vec<_> = facts.iter().map(|(r, _, l, _)| (r.as_str(), *l)).collect();
        assert_eq!(
            rules,
            [("intent-redirection", 12), ("webview-address", 9), ("webview-address", 10), ("webview-bridge", 6)]
        );
        let (facts, notes) = found(&[("src/main/AndroidManifest.xml", &manifest), ("src/main/java/a/Page.kt", REPAIRED)]);
        assert!(facts.is_empty(), "{facts:?}");
        assert!(notes.contains("checks the value first") && notes.contains("Page.kt:14"), "{notes}");
    }

    #[test]
    fn a_bridge_in_a_view_of_pages_of_the_app_is_named_and_not_reported() {
        let manifest = manifest("", "");
        let file = "class Page {\n    fun show(web: WebView) {\n        web.settings.javaScriptEnabled = true\n        \
                    web.addJavascriptInterface(Bridge(), \"app\")\n        web.loadUrl(START)\n        web.evaluateJavascript(script, null)\n    }\n    \
                    private const val START = \"file:///android_asset/page.html\"\n}\n";
        let (facts, notes) = found(&[("AndroidManifest.xml", &manifest), ("Page.kt", file)]);
        assert!(facts.is_empty() && notes.contains("Page.kt:4"), "{facts:?} {notes}");
        let file = file.replace("file:///android_asset/page.html", "https://example.org/");
        let (facts, _) = found(&[("AndroidManifest.xml", &manifest), ("Page.kt", &file)]);
        assert_eq!(facts.len(), 1, "{facts:?}");
    }

    #[test]
    fn a_part_that_no_app_can_start_is_named_and_not_reported() {
        let java = "class Page {\n  void show(WebView web) {\n    String url = getIntent().getStringExtra(\"u\");\n    web.loadUrl(url);\n  }\n}\n";
        let closed = manifest("", "<activity android:name=\".Page\" android:exported=\"false\"/>");
        let (facts, notes) = found(&[("AndroidManifest.xml", &closed), ("Page.java", java)]);
        assert!(facts.is_empty() && notes.contains("Page.java:4"), "{facts:?} {notes}");
    }
}
