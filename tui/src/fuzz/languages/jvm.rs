//! Java, Kotlin and Scala, which run in one machine and share a driver.

use super::{Driver, Method, Plain, around, by_name, closing, indented, plain, split};
use crate::fuzz::spec::Language;
use regex::Regex;
use std::sync::LazyLock;

const TEXT: &str = include_str!("../drivers/Driver.java");
const FETCH: &str = "mvn dependency:resolve, gradle build or sbt update";

pub const JAVA: Driver = Driver {
    file: "Driver.java",
    text: TEXT,
    harness: "Harness.java",
    generator: "Main.java",
    runs: "java",
    endings: &[".java"],
    title: "Java",
    fetch: FETCH,
};
pub const KOTLIN: Driver = Driver { harness: "Harness.kt", endings: &[".kt", ".java"], title: "Kotlin", ..JAVA };
pub const SCALA: Driver = Driver { harness: "Harness.scala", endings: &[".scala", ".java"], title: "Scala", ..JAVA };

/// The folders and jars that the driver loads classes from, the harness and the code of the project first.
pub const CLASSES: &str = "/work/bin/classes:/work/packages/classes/*:/work/packages/jars/*";
pub const DRIVER_AT: &str = "/work/bin/driver";

fn pattern(text: &str) -> Regex {
    Regex::new(text).expect("the pattern is valid")
}

static PACKAGE: LazyLock<Regex> = LazyLock::new(|| pattern(r"(?m)^\s*package\s+([\w.]+)"));
static JAVA_METHOD: LazyLock<Regex> = LazyLock::new(|| {
    pattern(r"(?m)^([ \t]*)((?:(?:public|protected|private|static|final|synchronized|abstract|native|default|strictfp)[ \t]+)+)(?:<[^()\n]+>[ \t]+)?[\w.]+(?:<[^()\n]*>)?(?:\[\])*[ \t]+(\w+)[ \t]*\(")
});
static KOTLIN_METHOD: LazyLock<Regex> = LazyLock::new(|| {
    pattern(r"(?m)^([ \t]*)((?:(?:@\w+|public|internal|private|protected|override|open|final|inline|suspend|operator|infix|tailrec|abstract|external)[ \t]+)*)fun[ \t]+(?:<[^()\n]+>[ \t]+)?(\w+)[ \t]*\(")
});
static SCALA_METHOD: LazyLock<Regex> = LazyLock::new(|| {
    pattern(r"(?m)^([ \t]*)((?:(?:@\w+|override|final|private(?:\[\w+\])?|protected(?:\[\w+\])?|inline|implicit|lazy)[ \t]+)*)def[ \t]+(\w+)[ \t]*(?:\[[^()\n]+\][ \t]*)?\(")
});
static JAVA_TYPE: LazyLock<Regex> = LazyLock::new(|| pattern(r"^\s*((?:[\w@]+\s+)*)(class|interface|enum|record|@interface)\s+(\w+)"));
static KOTLIN_TYPE: LazyLock<Regex> =
    LazyLock::new(|| pattern(r"^\s*((?:[\w@]+\s+)*?)(companion\s+object|object|class|interface|fun|init|val|var)\b\s*(\w*)"));
static SCALA_TYPE: LazyLock<Regex> = LazyLock::new(|| pattern(r"^\s*((?:[\w@\[\]]+\s+)*?)(package\s+object|object|class|trait|enum|def|extension|given|val)\b\s*(\w*)"));

/// The name and the type of a parameter.
fn parts(language: Language, parameter: &str) -> (String, String) {
    let bare = parameter.split_whitespace().filter(|w| !w.starts_with('@') && *w != "final" && *w != "using" && *w != "implicit").collect::<Vec<_>>().join(" ");
    let bare = if language == Language::Java { bare } else { bare.split('=').next().unwrap_or_default().trim().to_string() };
    let (name, kind) = match language {
        Language::Java => bare.rsplit_once(' ').map_or((bare.as_str(), ""), |(kind, name)| (name, kind)),
        _ => bare.split_once(':').unwrap_or((bare.as_str(), "")),
    };
    (name.trim().to_string(), kind.trim().trim_start_matches("java.io.").trim_start_matches("java.nio.file.").trim_start_matches("java.nio.").to_string())
}

fn kind_of(language: Language, parameter: &str) -> Option<&'static str> {
    let (name, kind) = parts(language, parameter);
    Some(match kind.trim_end_matches('?') {
        "byte[]" | "ByteArray" | "Array[Byte]" | "ByteBuffer" => "bytes",
        "InputStream" | "DataInputStream" | "BufferedInputStream" | "ByteArrayInputStream" | "PushbackInputStream" | "DataInput" => "stream",
        "Reader" | "BufferedReader" | "StringReader" | "Readable" | "PushbackReader" => "stream",
        "File" | "Path" => "path",
        "String" | "CharSequence" if by_name(&name) == Some("path") => "path",
        "String" | "CharSequence" => "string",
        _ => return None,
    })
}

/// Whether an object can be made from nothing, by the text after the name of its class.
fn is_made_of_nothing(language: Language, text: &str, class: &str, marks: &str) -> bool {
    if ["abstract", "private", "sealed", "interface", "inner", "annotation"].iter().any(|m| marks.split_whitespace().any(|w| w == *m)) {
        return false;
    }
    if language == Language::Java {
        let made = pattern(&format!(r"(?m)^[ \t]*((?:(?:public|protected|private)[ \t]+)?){class}[ \t]*\(([^)]*)\)[^;{{]*\{{"));
        let all: Vec<(bool, bool)> = made.captures_iter(text).map(|c| (c[1].trim() == "private", c[2].trim().is_empty())).collect();
        return all.is_empty() || all.iter().any(|(hidden, empty)| *empty && !hidden);
    }
    let declared = pattern(&format!(r"\bclass\s+{class}\b\s*(?:\[[^\]]*\]|<[^>]*>)?\s*(?:@\w+\s*)?(private\b)?[^(\n]*(\(?)"));
    let Some(found) = declared.captures(text) else { return false };
    if found.get(1).is_some() {
        return false;
    }
    let end = found.get(0).map_or(0, |m| m.end());
    found[2].is_empty() || found[0].contains(" extends ") || found[0].contains(" : ")
        || closing(&text[end..]).is_some_and(|to| split(&text[end..end + to]).iter().all(|p| p.contains('=')))
}

pub fn methods(language: Language, text: &str) -> Vec<Method> {
    let package = PACKAGE.captures(text).map_or(String::new(), |c| format!("{}.", &c[1]));
    let (method, kind): (&Regex, &Regex) = match language {
        Language::Java => (&JAVA_METHOD, &JAVA_TYPE),
        Language::Kotlin => (&KOTLIN_METHOD, &KOTLIN_TYPE),
        _ => (&SCALA_METHOD, &SCALA_TYPE),
    };
    let mut out = Vec::new();
    for c in method.captures_iter(text) {
        let (Some(whole), Some(indent), Some(name)) = (c.get(0), c.get(1), c.get(3)) else { continue };
        let Some(end) = closing(&text[whole.end()..]) else { continue };
        let marks: Vec<&str> = c[2].split_whitespace().collect();
        let has = |mark: &str| marks.iter().any(|m| m.starts_with(mark));
        if has("private") || has("protected") || has("abstract") || has("suspend") || language == Language::Java && !has("public") {
            continue;
        }
        let parameters = split(&text[whole.end()..whole.end() + end]);
        let types = around(text, whole.start(), indent.len(), kind);
        // What is in a function cannot be called from elsewhere.
        if types.iter().any(|t| matches!(t.kind.as_str(), "fun" | "def" | "init" | "val" | "var" | "extension" | "given")) {
            continue;
        }
        let hidden = types.iter().any(|t| {
            let mark = |m: &str| t.marks.split_whitespace().any(|w| w.starts_with(m));
            mark("private") || mark("protected") || language == Language::Java && !mark("public")
        });
        let named: Vec<&str> = types.iter().map(|t| t.name.as_str()).filter(|n| !n.is_empty()).collect();
        let qualified = [named.clone(), vec![name.as_str()]].concat().join(".");
        let of = format!("{package}{}", named.join("."));
        let call = match types.last() {
            _ if hidden => String::new(),
            None => format!("{package}{}", name.as_str()),
            Some(t) if t.kind.contains("object") || has("static") => {
                if t.kind.starts_with("package") { format!("{package}{}.{}", named.join("."), name.as_str()) } else { format!("{of}.{}", name.as_str()) }
            }
            // A class in another needs an object of that one, unless it is in an `object`.
            Some(t) if t.kind == "class" && types[..types.len() - 1].iter().all(|o| o.kind.contains("object")) => {
                if is_made_of_nothing(language, text, &t.name, &t.marks) {
                    if language == Language::Kotlin { format!("{of}().{}", name.as_str()) } else { format!("new {of}().{}", name.as_str()) }
                } else {
                    String::new()
                }
            }
            Some(_) => String::new(),
        };
        out.push(Method {
            name: qualified,
            at: whole.start() + indent.len(),
            input: parameters.first().and_then(|p| kind_of(language, p)),
            parameters: parameters.join(", "),
            body: indented(text, whole.end() + end, indent.len()),
            call,
        });
    }
    out
}

fn value(language: Language, parameter: &str, is_input: bool) -> Option<String> {
    let (name, kind) = parts(language, parameter);
    let made = |class: &str, of: &str| if language == Language::Kotlin { format!("{class}({of})") } else { format!("new {class}({of})") };
    if is_input {
        let text = made("String", "data, java.nio.charset.StandardCharsets.UTF_8");
        let stream = made("java.io.ByteArrayInputStream", "data");
        return Some(match kind.trim_end_matches('?') {
            "byte[]" | "ByteArray" | "Array[Byte]" => "data".into(),
            "ByteBuffer" => "java.nio.ByteBuffer.wrap(data)".into(),
            "InputStream" | "ByteArrayInputStream" => stream,
            "DataInputStream" | "DataInput" => made("java.io.DataInputStream", &stream),
            "BufferedInputStream" => made("java.io.BufferedInputStream", &stream),
            "PushbackInputStream" => made("java.io.PushbackInputStream", &stream),
            "Reader" | "StringReader" | "Readable" => made("java.io.StringReader", &text),
            "BufferedReader" => made("java.io.BufferedReader", &made("java.io.StringReader", &text)),
            "PushbackReader" => made("java.io.PushbackReader", &made("java.io.StringReader", &text)),
            "File" => made("java.io.File", "path"),
            "Path" => "java.nio.file.Path.of(path)".into(),
            _ if kind_of(language, parameter) == Some("path") => "path".into(),
            _ => text,
        });
    }
    let outer = kind.split(['<', '[']).next().unwrap_or_default().trim().rsplit('.').next().unwrap_or_default();
    Some(match (language, outer) {
        (Language::Kotlin, _) if kind.ends_with('?') => "null".into(),
        (_, "String" | "CharSequence") => match plain(&name) {
            Some(Plain::Path) => "path".into(),
            Some(Plain::Folder) => "\"/tmp\"".into(),
            _ => "\"a\"".into(),
        },
        (_, "int" | "short" | "byte" | "Int" | "Short" | "Byte" | "Integer") if !kind.contains('[') => "0".into(),
        (_, "long" | "Long") if !kind.contains('[') => "0L".into(),
        (_, "double" | "Double") if !kind.contains('[') => "0.0".into(),
        (_, "boolean" | "Boolean") if !kind.contains('[') => "false".into(),
        (_, "Charset") => "java.nio.charset.StandardCharsets.UTF_8".into(),
        (_, "File") => made("java.io.File", "\"/tmp\""),
        (_, "Path") => "java.nio.file.Path.of(\"/tmp\")".into(),
        (Language::Java, "List" | "Collection" | "Iterable") => "java.util.List.of()".into(),
        (Language::Java, "Set") => "java.util.Set.of()".into(),
        (Language::Java, "Map") => "java.util.Map.of()".into(),
        (Language::Java, "Optional") => "java.util.Optional.empty()".into(),
        (Language::Kotlin, "List" | "Collection" | "Iterable") => "emptyList()".into(),
        (Language::Kotlin, "Set") => "emptySet()".into(),
        (Language::Kotlin, "Map") => "emptyMap()".into(),
        (Language::Scala, "List" | "Seq" | "Iterable") => "Nil".into(),
        (Language::Scala, "Set" | "Map" | "Vector") => format!("{outer}.empty"),
        (Language::Scala, "Option") => "None".into(),
        _ => return None,
    })
}

pub fn template(language: Language, method: &Method) -> Option<String> {
    if method.call.is_empty() {
        return None;
    }
    let given = super::arguments(&split(&method.parameters), |p, first| value(language, p, first), |p| language != Language::Java && p.contains('='))?;
    let call = format!("{}({given})", method.call);
    let said = format!(
        "// Gives an input to {}. `chennai fuzz run` calls `fuzz` for each, in a container. You can change\n\
         // it: print \"record <text>\" for each record and \"ok\" when the reader reports success, to find records\n\
         // that it leaves out, and call Driver.check(ok, \"what is wrong\") for what always has to hold.\n",
        method.name
    );
    Some(match language {
        Language::Java => format!(
            "{said}public class Harness {{\n    public static void fuzz(byte[] data, String path) throws Throwable {{\n        {call};\n    }}\n}}\n"
        ),
        Language::Kotlin => format!("{said}fun fuzz(data: ByteArray, path: String) {{\n    {call}\n}}\n"),
        _ => format!("{said}object Harness {{\n  def fuzz(data: Array[Byte], path: String): Unit = {{\n    {call}\n    ()\n  }}\n}}\n"),
    })
}

/// Builds the driver, the code of the project and the harness. The compiler of Java takes the sources
/// that the harness needs, those of Kotlin and Scala take them all, and what the project was built to on
/// the computer stands in for code that is made in other ways.
pub fn build(language: Language, directory: &str, harness: &str) -> String {
    let (ending, compiler) = match language {
        Language::Kotlin => ("kt", "kotlin"),
        Language::Scala => ("scala", "scala"),
        _ => ("", ""),
    };
    let mut out = format!(
        r#"major=$(java -version 2>&1 | sed -n '1s/[^0-9]*\([0-9]*\).*/\1/p')
if [ "${{major:-0}}" -lt 24 ] || ! command -v javac > /dev/null; then
  echo "chennai needs a JDK of version 24 or later to follow what an input reaches, and this image has ${{major:-none}}. Name another with --image, such as eclipse-temurin:25."
  exit 1
fi
mkdir -p /work/bin/classes {DRIVER_AT}
javac -nowarn -XDignore.symbol.file -d {DRIVER_AT} /work/Driver.java
own='{directory}'
given={DRIVER_AT}
for c in /work/packages/classes/* /work/packages/jars/*.jar; do if [ -e "$c" ]; then given="$given:$c"; fi; done
sources() {{
  find "$1" -name "*.$2" ! -path '*/test/*' ! -path '*/tests/*' ! -path '*/*[tT]est/*' ! -path '*/build/*' ! -path '*/target/*' ! -path '*/project/*' ! -path '*/.*/*' ! -name module-info.java ! -name package-info.java
}}
# The folders that the names of packages begin in.
roots() {{
  sources "$1" java | tr '\n' '\0' | xargs -0 -r awk 'FNR == 1 {{ told = 0 }} !told && /^[ \t]*package[ \t]/ {{ told = 1; p = $0; sub(/^[ \t]*package[ \t]+/, "", p); sub(/[ \t]*;.*/, "", p); gsub(/\./, "/", p); f = FILENAME; sub(/\/[^\/]*$/, "", f); n = length(f) - length(p); if (substr(f, n + 1) == p) print substr(f, 1, n - 1) }}' | sort -u
}}
java="$own"
for r in $(roots "$own") $(roots /work/src); do case ":$java:" in *":$r:"*) ;; *) java="$java:$r" ;; esac; done
for r in "$own/src/main/resources" "$own/src/commonMain/resources"; do if [ -d "$r" ]; then cp -R "$r/." /work/bin/classes/; fi; done
"#
    );
    if ending.is_empty() {
        out.push_str(&format!(
            "compile() {{ javac -nowarn -proc:none -implicit:class -encoding UTF-8 -Xmaxerrs 20 -d /work/bin/classes \"$@\" '{harness}'; }}\n\
             if ! compile -sourcepath \"$java\" -cp \"$given\"; then\n  \
             [ -d /work/packages/classes ] || exit 1\n  \
             echo 'The sources do not compile here, so the classes that the project was built to are used.'\n  \
             compile -cp \"$given\"\nfi\n"
        ));
        return out;
    }
    out.push_str(&if compiler == "kotlin" {
        "tools=''\nfor d in /work/packages/compiler /opt/gradle/lib; do\n  \
         if [ -z \"$tools\" ] && ls \"$d\"/kotlin-compiler-embeddable-*.jar > /dev/null 2>&1; then\n    \
         for j in \"$d\"/kotlin-compiler-embeddable-*.jar \"$d\"/kotlin-stdlib-*.jar \"$d\"/kotlin-script-runtime-*.jar \"$d\"/kotlin-reflect-*.jar \"$d\"/kotlin-daemon-embeddable-*.jar \"$d\"/kotlinx-coroutines-core-jvm-*.jar \"$d\"/annotations-*.jar; do if [ -f \"$j\" ]; then tools=\"$tools:$j\"; fi; done\n    \
         mkdir -p /work/packages/jars\n    \
         if ! ls /work/packages/jars/kotlin-stdlib-[0-9]*.jar > /dev/null 2>&1; then cp \"$d\"/kotlin-stdlib-[0-9]*.jar /work/packages/jars/; given=\"$given:$(ls /work/packages/jars/kotlin-stdlib-[0-9]*.jar | head -n 1)\"; fi\n  fi\ndone\n\
         [ -n \"$tools\" ] || { echo 'There is no compiler for Kotlin. The image gradle has one, and so has the cache of Gradle on this computer after a build.'; exit 1; }\n\
         compile() { java -cp \"$tools\" org.jetbrains.kotlin.cli.jvm.K2JVMCompiler -nowarn -no-stdlib -no-reflect -Xskip-metadata-version-check -d /work/bin/classes -cp \"$given:/work/bin/classes\" \"$@\"; }\n"
            .to_string()
    } else {
        "tools=''\nfor j in /work/packages/compiler/*.jar; do if [ -f \"$j\" ]; then tools=\"$tools:$j\"; fi; done\n\
         [ -n \"$tools\" ] || { echo 'There is no compiler for Scala on this computer. A build of the project with sbt fetches it.'; exit 1; }\n\
         main=scala.tools.nsc.Main\nif ls /work/packages/compiler/scala3-compiler* > /dev/null 2>&1; then main=dotty.tools.dotc.Main; fi\n\
         compile() { java -Xss8m -cp \"$tools\" $main -nowarn -d /work/bin/classes -classpath \"$given:/work/bin/classes:$tools\" \"$@\"; }\n"
            .to_string()
    });
    out.push_str(&format!(
        r#"list() {{ sources "$1" {ending}; sources "$1" java; }}
after() {{
  list=$(sources "$1" java)
  if [ -n "$list" ]; then echo "$list" | tr '\n' '\0' | xargs -0 javac -nowarn -proc:none -encoding UTF-8 -d /work/bin/classes -cp "/work/bin/classes:$given"; fi
}}
all() {{ list "$1" > /work/cache/sources && compile @/work/cache/sources '{harness}' && after "$1"; }}
if ! all "$own"; then
  if [ "$own" != /work/src ] && all /work/src; then
    :
  elif [ -d /work/packages/classes ]; then
    echo 'The sources do not compile here, so the classes that the project was built to are used.'
    rm -rf /work/bin/classes
    mkdir -p /work/bin/classes
    compile '{harness}'
  else
    exit 1
  fi
fi
"#
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(found: &[Method]) -> Vec<(&str, Option<&str>, &str)> {
        found.iter().map(|m| (m.name.as_str(), m.input, m.call.as_str())).collect()
    }

    #[test]
    fn methods_of_java() {
        let text = "package acme.lock;\n\npublic final class Reader\n{\n    private Reader() {\n    }\n\n    public static Lock parse(final byte[] data, int depth) throws IOException {\n        return null;\n    }\n\n    \
                    public Map<String, List<Integer>> read(@Nonnull InputStream in) {\n    }\n\n    static void hidden(String text) {}\n\n    \
                    public static class Part {\n        public void load(String fileName) {\n        }\n    }\n}\n";
        let found = methods(Language::Java, text);
        assert_eq!(
            all(&found),
            [
                ("Reader.parse", Some("bytes"), "acme.lock.Reader.parse"),
                ("Reader.read", Some("stream"), ""),
                ("Reader.Part.load", Some("path"), ""),
            ]
        );
        assert!(template(Language::Java, &found[0]).unwrap().contains("        acme.lock.Reader.parse(data, 0);\n"));
        let found = methods(Language::Java, &text.replace("private Reader()", "public Reader()"));
        assert!(template(Language::Java, &found[1]).unwrap().contains("new acme.lock.Reader().read(new java.io.ByteArrayInputStream(data));"));
    }

    #[test]
    fn methods_of_kotlin() {
        let text = "package acme\n\nfun parse(text: String, strict: Boolean = true): Int {\n    fun inner(text: String) {\n    }\n    return 1\n}\n\nobject Tool {\n    fun decode(data: ByteArray?, options: Map<String, Int>) = 1\n}\n\n\
                    class Lock(val limit: Int = 3) {\n    fun read(from: InputStream) {\n    }\n\n    companion object {\n        fun load(file: File) {\n        }\n    }\n\n    private fun no(text: String) {\n    }\n}\n\nclass Other(val x: Int) {\n    fun scan(line: String) = 1\n}\n";
        let found = methods(Language::Kotlin, text);
        assert_eq!(
            all(&found),
            [
                ("parse", Some("string"), "acme.parse"),
                ("Tool.decode", Some("bytes"), "acme.Tool.decode"),
                ("Lock.read", Some("stream"), "acme.Lock().read"),
                ("Lock.load", Some("path"), "acme.Lock.load"),
                ("Other.scan", Some("string"), ""),
            ]
        );
        let code = template(Language::Kotlin, &found[1]).unwrap();
        assert!(code.contains("    acme.Tool.decode(data, emptyMap())\n"), "{code}");
        assert!(template(Language::Kotlin, &found[0]).unwrap().contains("acme.parse(String(data, java.nio.charset.StandardCharsets.UTF_8))\n"));
    }

    #[test]
    fn methods_of_scala() {
        let text = "package acme\n\nobject Lock {\n  def parse(text: String, options: Map[String, Int]): Int = {\n    def inner(text: String) = 1\n    1\n  }\n\n  private def no(text: String) = 1\n}\n\n\
                    class Reader {\n  def read(data: Array[Byte]): Unit = ()\n}\n\nclass Other(x: Int) {\n  def scan(in: java.io.InputStream): Unit = ()\n}\n";
        let found = methods(Language::Scala, text);
        assert_eq!(
            all(&found),
            [
                ("Lock.parse", Some("string"), "acme.Lock.parse"),
                ("Reader.read", Some("bytes"), "new acme.Reader().read"),
                ("Other.scan", Some("stream"), ""),
            ]
        );
        assert!(template(Language::Scala, &found[0]).unwrap().contains("StandardCharsets.UTF_8), Map.empty)\n"));
    }
}
