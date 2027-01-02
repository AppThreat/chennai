//! C#, F# and Visual Basic. The harness is in C# for all of them.

use super::{Driver, Method, Plain, around, by_name, closing, indented, plain, split};
use regex::Regex;
use std::sync::LazyLock;

pub const DRIVER: Driver = Driver {
    file: "Driver.cs",
    text: include_str!("../drivers/Driver.cs"),
    harness: "Harness.cs",
    generator: "Main.cs",
    runs: "",
    endings: &[".cs", ".fs", ".vb"],
    title: ".NET",
    fetch: "dotnet restore",
};

/// The endings of project files, in the order of those of the sources.
pub const PROJECTS: [&str; 3] = ["csproj", "fsproj", "vbproj"];

fn pattern(text: &str) -> Regex {
    Regex::new(text).expect("the pattern is valid")
}

static CS_METHOD: LazyLock<Regex> = LazyLock::new(|| {
    pattern(r"(?m)^([ \t]*)((?:(?:public|internal|protected|private|static|async|unsafe|virtual|override|sealed|new|partial|abstract|extern|readonly)[ \t]+)+)([\w.]+(?:<[^()\n]*>)?(?:\[\])*\??)[ \t]+(\w+)[ \t]*\(")
});
static CS_TYPE: LazyLock<Regex> =
    LazyLock::new(|| pattern(r"^\s*((?:(?:public|internal|protected|private|static|sealed|abstract|partial|readonly|ref|unsafe|file|new)\s+)*)(namespace|class|struct|record\s+struct|record\s+class|record|interface|enum)\s+([\w.]+)"));
static CS_SPACE: LazyLock<Regex> = LazyLock::new(|| pattern(r"(?m)^namespace\s+([\w.]+)\s*;"));
static FS_FUNCTION: LazyLock<Regex> = LazyLock::new(|| pattern(r"(?m)^([ \t]*)(let|static member)[ \t]+((?:(?:rec|inline|private|internal|public)[ \t]+)*)(\w+)[ \t]*((?:\([^()\n]*(?:\([^()\n]*\)[^()\n]*)*\)[ \t]*|\w+[ \t]+)+)(?::[^=\n]+)?="));
static FS_TYPE: LazyLock<Regex> = LazyLock::new(|| pattern(r"^\s*()(namespace|module|type|let|member|static)\s+(?:(?:rec|public|internal|private|global)\s+)*([\w.]+)"));
static FS_TOP: LazyLock<Regex> = LazyLock::new(|| pattern(r"(?m)^(?:namespace|module)[ \t]+(?:(?:rec|public|internal)[ \t]+)*([\w.]+)[ \t]*$"));
static FS_GROUP: LazyLock<Regex> = LazyLock::new(|| pattern(r"\(([^()]*(?:\([^()]*\)[^()]*)*)\)|(\w+)"));
static VB_METHOD: LazyLock<Regex> = LazyLock::new(|| pattern(r"(?mi)^([ \t]*)((?:(?:public|friend|private|protected|shared|overloads|overrides|async|iterator)[ \t]+)+)(function|sub)[ \t]+(\w+)[ \t]*\("));
static VB_TYPE: LazyLock<Regex> = LazyLock::new(|| pattern(r"(?i)^\s*((?:(?:public|friend|private|protected|partial|notinheritable|mustinherit)\s+)*)(namespace|module|class|structure|interface)\s+([\w.]+)"));

/// The name and the type of a parameter, as C# names it.
fn parts(ending: &str, parameter: &str) -> (String, String) {
    let text = parameter.trim();
    // An attribute, such as `[NotNull]`.
    let text = if text.starts_with('[') { text.split_once(']').map_or(text, |(_, rest)| rest.trim()) } else { text };
    let text = text.split('=').next().unwrap_or_default().trim();
    let (name, kind) = match ending {
        "fs" => text.split_once(':').unwrap_or((text, "")),
        "vb" => {
            let text = ["ByVal ", "ByRef ", "Optional ", "ParamArray "].iter().fold(text, |t, w| t.trim_start_matches(w));
            text.split_once(" As ").unwrap_or((text, ""))
        }
        _ => text.rsplit_once(' ').map_or((text, ""), |(kind, name)| (name, kind)),
    };
    let kind = ["this ", "in ", "scoped ", "params ", "ref ", "out "].iter().fold(kind.trim(), |k, w| if *w == "ref " || *w == "out " { k } else { k.trim_start_matches(w) });
    let kind = kind.trim_start_matches("System.IO.").trim_start_matches("System.").replace("byte []", "byte[]").replace("Byte()", "byte[]").replace("byte array", "byte[]");
    let kind = match (ending, kind.as_str()) {
        ("fs" | "vb", "String") => "string".to_string(),
        ("fs" | "vb", "Integer" | "Int32") => "int".to_string(),
        ("fs" | "vb", "Boolean") => "bool".to_string(),
        _ => kind,
    };
    (name.trim().trim_end_matches("()").to_string(), kind)
}

fn kind_of(ending: &str, parameter: &str) -> Option<&'static str> {
    let (name, kind) = parts(ending, parameter);
    Some(match kind.trim_end_matches('?') {
        "byte[]" | "ReadOnlySpan<byte>" | "ReadOnlyMemory<byte>" | "Memory<byte>" | "Span<byte>" | "ArraySegment<byte>" | "ReadOnlySequence<byte>" => "bytes",
        "Stream" | "MemoryStream" | "BinaryReader" | "TextReader" | "StreamReader" | "StringReader" => "stream",
        "FileInfo" => "path",
        "string" | "ReadOnlySpan<char>" if by_name(&name) == Some("path") => "path",
        "string" | "ReadOnlySpan<char>" => "string",
        "" if ending == "fs" => by_name(&name)?,
        _ => return None,
    })
}

fn is_made_of_nothing(text: &str, class: &str, marks: &str) -> bool {
    if marks.contains("static") || marks.contains("abstract") || marks.to_lowercase().contains("mustinherit") {
        return false;
    }
    let first = pattern(&format!(r"\b(?:class|struct|record)\s+{class}\s*(?:<[^>]*>)?\s*\(\s*[^)\s]"));
    let made = pattern(&format!(r"(?m)^[ \t]*((?:(?:public|internal|protected|private)[ \t]+)+){class}[ \t]*\(([^)]*)\)"));
    let made_vb = pattern(r"(?mi)^[ \t]*((?:(?:public|friend|private|protected)[ \t]+)*)sub[ \t]+new[ \t]*\(([^)]*)\)");
    let all: Vec<(bool, bool)> = made.captures_iter(text).chain(made_vb.captures_iter(text)).map(|c| (c[1].to_lowercase().contains("pr"), c[2].trim().is_empty())).collect();
    !first.is_match(text) && (all.is_empty() || all.iter().any(|(hidden, empty)| *empty && !hidden))
}

/// A call, where `{}` stands for the arguments. What has a result is waited for.
fn called(call: String, is_void: bool) -> String {
    if is_void { format!("{call}({{}})") } else { format!("Driver.Done({call}({{}}))") }
}

pub fn methods(ending: &str, text: &str) -> Vec<Method> {
    match ending {
        "fs" => functions(text),
        _ => members(ending, text),
    }
}

fn members(ending: &str, text: &str) -> Vec<Method> {
    let (method, kind): (&Regex, &Regex) = if ending == "vb" { (&VB_METHOD, &VB_TYPE) } else { (&CS_METHOD, &CS_TYPE) };
    let space = CS_SPACE.captures(text).filter(|_| ending == "cs").map_or(String::new(), |c| format!("{}.", &c[1]));
    let mut out = Vec::new();
    for c in method.captures_iter(text) {
        let (Some(whole), Some(indent), Some(name)) = (c.get(0), c.get(1), c.get(4)) else { continue };
        let Some(end) = closing(&text[whole.end()..]) else { continue };
        let marks = c[2].to_lowercase();
        let has = |mark: &str| marks.split_whitespace().any(|m| m == mark);
        if has("private") || has("protected") || has("abstract") || has("extern") || !(has("public") || has("internal") || has("friend")) || matches!(&c[3], "new" | "return" | "class" | "record") {
            continue;
        }
        let types = around(text, whole.start(), indent.len(), kind);
        let (spaces, types): (Vec<_>, Vec<_>) = types.into_iter().partition(|t| t.kind.eq_ignore_ascii_case("namespace"));
        let Some(last) = types.last() else { continue };
        let hidden = types.iter().any(|t| {
            let marks = t.marks.to_lowercase();
            ["private", "protected", "file"].iter().any(|m| marks.split_whitespace().any(|w| w == *m)) || ["interface", "enum"].contains(&t.kind.to_lowercase().as_str())
        });
        let named = types.iter().map(|t| t.name.as_str()).collect::<Vec<_>>().join(".");
        let of = spaces.iter().map(|s| format!("{}.", s.name)).collect::<String>() + &named;
        let of = format!("{space}{of}");
        // A generic type needs to be told of what.
        let generic = pattern(&format!(r"\b(?i:class|struct|record|module|structure)\s+{}\s*(?:<|\(Of)", regex::escape(&last.name))).is_match(text);
        let free = has("static") || has("shared") || last.kind.eq_ignore_ascii_case("module");
        let call = if hidden || generic || text[whole.end() - 1..].starts_with("<") {
            String::new()
        } else if free {
            format!("{of}.{}", name.as_str())
        } else if is_made_of_nothing(text, &last.name, &last.marks) {
            format!("new {of}().{}", name.as_str())
        } else {
            String::new()
        };
        let is_void = c[3].eq_ignore_ascii_case("void") || c[3].eq_ignore_ascii_case("sub");
        let parameters = split(&text[whole.end()..whole.end() + end]);
        out.push(Method {
            name: format!("{named}.{}", name.as_str()),
            at: whole.start() + indent.len(),
            input: parameters.first().and_then(|p| kind_of(ending, p)),
            parameters: parameters.join(", "),
            body: indented(text, whole.end() + end, indent.len()),
            call: if call.is_empty() { call } else { called(call, is_void) },
        });
    }
    out
}

fn functions(text: &str) -> Vec<Method> {
    let top = FS_TOP.captures(text).map(|c| c[1].to_string());
    let mut out = Vec::new();
    for c in FS_FUNCTION.captures_iter(text) {
        let (Some(whole), Some(indent), Some(name)) = (c.get(0), c.get(1), c.get(4)) else { continue };
        let inside = around(text, whole.start(), indent.len(), &FS_TYPE);
        let is_member = &c[2] != "let";
        // Only what is right in a module, or a static member of a type, has a name outside.
        let (last, outer) = match inside.split_last() {
            Some((last, outer)) => (Some(last), outer),
            None => (None, &[][..]),
        };
        let fits = last.is_none_or(|l| l.kind == if is_member { "type" } else { "module" }) && outer.iter().all(|o| o.kind == "module" || o.kind == "namespace");
        if !fits || c[3].contains("private") || top.is_none() && inside.is_empty() {
            continue;
        }
        let parameters: Vec<String> = FS_GROUP.captures_iter(&c[5]).flat_map(|g| g.get(1).map_or_else(|| vec![g[0].to_string()], |m| split(m.as_str()))).collect();
        let named: Vec<&str> = inside.iter().filter(|t| Some(&t.name) != top.as_ref()).map(|t| t.name.as_str()).collect();
        let full = [top.iter().map(String::as_str).collect(), named.clone(), vec![name.as_str()]].concat().join(".");
        out.push(Method {
            name: if named.is_empty() { format!("{}.{}", top.as_deref().unwrap_or_default().rsplit('.').next().unwrap_or_default(), name.as_str()) } else { format!("{}.{}", named.join("."), name.as_str()) },
            at: whole.start() + indent.len(),
            input: parameters.first().and_then(|p| kind_of("fs", p)),
            parameters: parameters.join(", "),
            body: indented(text, whole.end(), indent.len()),
            call: called(full, false),
        });
    }
    out
}

fn value(ending: &str, parameter: &str, is_input: bool) -> Option<String> {
    let (name, kind) = parts(ending, parameter);
    const TEXT: &str = "System.Text.Encoding.UTF8.GetString(data)";
    if is_input {
        return Some(match kind.trim_end_matches('?') {
            "byte[]" | "ReadOnlySpan<byte>" | "ReadOnlyMemory<byte>" | "Memory<byte>" | "Span<byte>" | "ArraySegment<byte>" => "data".into(),
            "ReadOnlySequence<byte>" => "new System.Buffers.ReadOnlySequence<byte>(data)".into(),
            "Stream" | "MemoryStream" => "new System.IO.MemoryStream(data)".into(),
            "BinaryReader" => "new System.IO.BinaryReader(new System.IO.MemoryStream(data))".into(),
            "StreamReader" => "new System.IO.StreamReader(new System.IO.MemoryStream(data))".into(),
            "TextReader" | "StringReader" => format!("new System.IO.StringReader({TEXT})"),
            "FileInfo" => "new System.IO.FileInfo(path)".into(),
            _ if kind_of(ending, parameter) == Some("path") => "path".into(),
            "" if kind_of(ending, parameter) == Some("bytes") => "data".into(),
            "" if kind_of(ending, parameter) == Some("stream") => "new System.IO.MemoryStream(data)".into(),
            _ => TEXT.into(),
        });
    }
    Some(match kind.as_str() {
        k if k.ends_with('?') => "null".into(),
        "string" => match plain(&name) {
            Some(Plain::Path) => "path".into(),
            Some(Plain::Folder) => "\"/tmp\"".into(),
            _ => "\"a\"".into(),
        },
        "int" | "long" | "uint" | "ulong" | "short" | "ushort" | "byte" | "double" | "float" => "0".into(),
        "bool" => "false".into(),
        "CancellationToken" | "Threading.CancellationToken" => "default".into(),
        "Encoding" | "Text.Encoding" => "System.Text.Encoding.UTF8".into(),
        k if k.ends_with("[]") || ["IEnumerable<", "IReadOnlyList<", "IReadOnlyCollection<", "List<", "HashSet<"].iter().any(|s| k.starts_with(s)) && !k.contains(">,") => "[]".into(),
        _ => return None,
    })
}

/// `root` is what Visual Basic puts before every name of a project.
pub fn template(ending: &str, method: &Method, root: &str) -> Option<String> {
    if method.call.is_empty() {
        return None;
    }
    let given = super::arguments(&split(&method.parameters), |p, first| value(ending, p, first), |p| p.contains('=') || p.starts_with("Optional ") || p.starts_with("params "))?;
    let mut call = method.call.replace("{}", &given);
    if ending == "vb" && !root.is_empty() {
        let named = method.call.trim_start_matches("Driver.Done(").trim_start_matches("new ").split('(').next().unwrap_or_default();
        call = call.replacen(named, &format!("{root}.{named}"), 1);
    }
    Some(format!(
        "// Gives an input to {}. `chennai fuzz run` calls `Fuzz` for each, in a container. You can change\n\
         // it: print \"record <text>\" for each record and \"ok\" when the reader reports success, to find records\n\
         // that it leaves out, and call Driver.Check(ok, \"what is wrong\") for what always has to hold.\n\
         public static class Harness\n{{\n    public static void Fuzz(byte[] data, string path)\n    {{\n        {call};\n    }}\n}}\n",
        method.name
    ))
}

/// The memory that the program can take before the container has none left, as the runtime is told.
pub fn command(memory_mb: u64) -> Vec<String> {
    let most = format!("DOTNET_GCHeapHardLimit=0x{:X}", (memory_mb * 5 / 8) << 20);
    // Each method is compiled once, so that the driver can count them, and what is thrown away does not pile up.
    let all = ["env", &most, "DOTNET_TieredCompilation=0", "DOTNET_gcConcurrent=0", "DOTNET_GCgen0size=0x1000000", "DOTNET_EnableDiagnostics=0", "dotnet", "/work/bin/out/harness.dll"];
    all.map(String::from).to_vec()
}

/// Builds the harness with the project in `directory`. The code is built for the version of the image, and
/// what is internal to the project is opened to the harness.
pub fn build(directory: &str, file: &str, generates: bool) -> String {
    let ending = file.rsplit('.').next().unwrap_or_default();
    let project = PROJECTS.iter().find(|p| p.starts_with(ending)).unwrap_or(&PROJECTS[0]);
    let mut out = format!(
        r#"export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1 DOTNET_CLI_HOME=/work/cache/home HOME=/work/cache/home NUGET_PACKAGES=/work/cache/nuget MSBUILDDISABLENODEREUSE=1
mkdir -p /work/cache/home /work/packages/nuget /work/bin/out /work/bin/harness
cd /work/bin/harness
net="net$(dotnet --version | cut -d. -f1,2)"
# The library of F# comes with the SDK, as a package.
for p in "$(dirname "$(readlink -f "$(command -v dotnet)")")"/sdk/*/FSharp/library-packs/*.nupkg; do if [ -f "$p" ]; then cp "$p" /work/packages/nuget/; fi; done
find /work/src -type d -name obj -prune -exec rm -rf {{}} +
find /work/src \( -name '*.??proj' -o -name 'Directory.Build.*' \) -exec sed -i -E "s#<TargetFrameworks?([^>]*)>[^<]*</TargetFrameworks?>#<TargetFramework\1>$net</TargetFramework>#; s#<(SelfContained|Publish(SingleFile|Trimmed|ReadyToRun|Aot)|PackAsTool)( [^>]*)?> *[Tt]rue *<#<\1\3>false<#" {{}} +
project=$(ls '{directory}'/*.{project} 2> /dev/null | head -n 1)
[ -n "$project" ] || project=$(ls '{directory}'/*.??proj 2> /dev/null | head -n 1)
if [ -n "$project" ]; then reference="<ProjectReference Include=\"$project\" />"; else reference="<Compile Include=\"{directory}/**/*.cs\" />"; fi
cat > after.targets <<'END'
<Project><ItemGroup><InternalsVisibleTo Include="harness" /></ItemGroup></Project>
END
cat > harness.csproj <<END
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType><TargetFramework>$net</TargetFramework><AssemblyName>harness</AssemblyName><StartupObject>Driver</StartupObject>
    <UseAppHost>false</UseAppHost><InvariantGlobalization>true</InvariantGlobalization><AllowUnsafeBlocks>true</AllowUnsafeBlocks>
    <ImplicitUsings>enable</ImplicitUsings><EnableDefaultCompileItems>false</EnableDefaultCompileItems><NoWarn>\$(NoWarn);CS8600;CS8602;CS8604;CS8625</NoWarn>
  </PropertyGroup>
  <ItemGroup><Compile Include="/work/Driver.cs;/work/target/harness/**/*.cs" />$reference</ItemGroup>
</Project>
END
dotnet build harness.csproj -v q -nologo -clp:NoSummary -o /work/bin/out --source /work/packages/nuget -p:NuGetAudit=false -p:SignAssembly=false -p:TreatWarningsAsErrors=false -p:WarningLevel=0 -p:RestoreLockedMode=false -p:DeterministicSourcePaths=false -p:ContinuousIntegrationBuild=false -p:DebugType=portable -p:SelfContained=false -p:PublishSingleFile=false -p:PublishTrimmed=false -p:PublishReadyToRun=false -p:PackAsTool=false -p:ValidateExecutableReferencesMatchSelfContained=false -p:PublishAot=false -p:IsTrimmable=false -p:CustomAfterMicrosoftCommonTargets=/work/bin/harness/after.targets
"#
    );
    if generates {
        out.push_str(
            r#"if [ -f /work/target/generator/Main.cs ]; then
  mkdir -p /work/bin/generator
  cd /work/bin/generator
  echo "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><OutputType>Exe</OutputType><TargetFramework>$net</TargetFramework><UseAppHost>false</UseAppHost><ImplicitUsings>enable</ImplicitUsings><EnableDefaultCompileItems>false</EnableDefaultCompileItems></PropertyGroup><ItemGroup><Compile Include=\"/work/target/generator/**/*.cs\" /></ItemGroup></Project>" > generator.csproj
  dotnet build generator.csproj -v q -nologo -clp:NoSummary -o /work/bin/generator/out --source /work/packages/nuget -p:NuGetAudit=false
  dotnet /work/bin/generator/out/generator.dll /work/made/seeds /work/made/cases
fi
"#,
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(found: &[Method]) -> Vec<(&str, Option<&str>, &str)> {
        found.iter().map(|m| (m.name.as_str(), m.input, m.call.as_str())).collect()
    }

    #[test]
    fn methods_of_c_sharp() {
        let text = "namespace Acme.Lock;\n\npublic sealed class Reader(int limit)\n{\n    internal static async Task<Lock> ParseAsync(Stream input, CancellationToken stop = default)\n    {\n        return null;\n    }\n\n    \
                    public void Read(string filePath) { }\n\n    private static void No(string text) { }\n}\n\npublic static class Tool\n{\n    public static void Decode(this ReadOnlySpan<byte> data, bool strict, Dictionary<string, int>? more) { }\n\n    \
                    private class Inner\n    {\n        public void Hidden(string text) { }\n    }\n}\n";
        let found = methods("cs", text);
        assert_eq!(
            all(&found),
            [
                ("Reader.ParseAsync", Some("stream"), "Driver.Done(Acme.Lock.Reader.ParseAsync({}))"),
                ("Reader.Read", Some("path"), ""),
                ("Tool.Decode", Some("bytes"), "Acme.Lock.Tool.Decode({})"),
                ("Tool.Inner.Hidden", Some("string"), ""),
            ]
        );
        assert!(template("cs", &found[0], "").unwrap().contains("        Driver.Done(Acme.Lock.Reader.ParseAsync(new System.IO.MemoryStream(data)));\n"));
        assert!(template("cs", &found[2], "").unwrap().contains("Decode(data, false, null);"));
        let found = methods("cs", "namespace A\n{\n    public class B\n    {\n        public int C(byte[] d) => 1;\n    }\n}\n");
        assert_eq!(all(&found), [("B.C", Some("bytes"), "Driver.Done(new A.B().C({}))")]);
    }

    #[test]
    fn functions_of_f_sharp() {
        let text = "module Acme.Lock\n\nlet private no (text: string) = 1\n\nlet parse (text: string) (count: int) : int list =\n    let inner (text: string) = 1\n    []\n\nmodule Tool =\n    let decode (data: byte[]) = 1\n\ntype Reader() =\n    static member Load(path: string, strict: bool) =\n        1\n";
        let found = methods("fs", text);
        assert_eq!(
            all(&found),
            [
                ("Lock.parse", Some("string"), "Driver.Done(Acme.Lock.parse({}))"),
                ("Tool.decode", Some("bytes"), "Driver.Done(Acme.Lock.Tool.decode({}))"),
                ("Reader.Load", Some("path"), "Driver.Done(Acme.Lock.Reader.Load({}))"),
            ]
        );
        assert!(template("fs", &found[0], "").unwrap().contains("Acme.Lock.parse(System.Text.Encoding.UTF8.GetString(data), 0)"));
    }

    #[test]
    fn methods_of_visual_basic() {
        let text = "Namespace Lock\n    Public Module Reader\n        Public Function Parse(text As String, Optional count As Integer = 1) As Integer\n            Return 1\n        End Function\n    End Module\n\n    \
                    Public Class Part\n        Public Shared Sub Load(data As Byte())\n        End Sub\n\n        Private Sub No(text As String)\n        End Sub\n    End Class\nEnd Namespace\n";
        let found = methods("vb", text);
        assert_eq!(
            all(&found),
            [("Reader.Parse", Some("string"), "Driver.Done(Lock.Reader.Parse({}))"), ("Part.Load", Some("bytes"), "Lock.Part.Load({})")]
        );
        assert!(template("vb", &found[0], "Acme").unwrap().contains("Driver.Done(Acme.Lock.Reader.Parse(System.Text.Encoding.UTF8.GetString(data)));"));
    }
}
