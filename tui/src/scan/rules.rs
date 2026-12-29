//! The rules of `chennai scan`.
//!
//! A rule is data. It names the calls that are dangerous, as each analyzer calls them, and what has
//! to be true about a path before it is worth reporting. Nothing in a rule is evaluated as code.

use super::own::ANY_TAG;
use crate::agent::finding::Severity;

/// Whose input a rule is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// Only input that another person or machine sends.
    Remote,
    /// Also what the person who runs the program types.
    Any,
}

/// What has to be true about a path beside its ends. When it is not, the path is left out and the
/// report says so.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Need {
    Nothing,
    /// The program that is started is a shell, or the value names the program.
    Shell,
    /// Markup is written on the path.
    Html,
    /// The template switches its escaping off.
    Unescaped,
    /// No fixed text comes before the value, so it can choose the host.
    FreeStart,
    /// The call is one of a document database, and the value can change the structure of the query.
    Document,
    /// The text is an HTTP header that names the target of a redirect.
    LocationHeader,
    /// The values are not passed to the statement beside a text with numbered placeholders.
    Statement,
    /// The value is not passed to the statement beside a fixed text with numbered placeholders.
    Bound,
    /// The option that is set is the address of a request.
    Curl,
    /// The analyzer cannot tell the value that is dangerous from one that is not.
    Unclear(&'static str),
}

/// The calls of one category of one analyzer.
#[derive(Debug, Clone, Copy)]
pub struct Sink {
    pub analyzer: &'static str,
    pub category: &'static str,
    /// Names of the calls, all when empty. A name with a `.` or a `/` is a part of the full name.
    pub calls: &'static [&'static str],
    /// Calls that are not meant.
    pub except: &'static [&'static str],
    /// The positions of the dangerous arguments as the analyzer counts them, all when empty.
    pub arguments: &'static [i64],
    /// The names of the dangerous arguments, for languages that pass them by name.
    pub names: &'static [&'static str],
    pub need: Need,
    /// The endings of the files that the calls are looked for in, all when empty. It keeps apart
    /// what has one name in two languages.
    pub files: &'static [&'static str],
}

impl Sink {
    const fn files(mut self, files: &'static [&'static str]) -> Self {
        self.files = files;
        self
    }
    const fn calls(mut self, calls: &'static [&'static str]) -> Self {
        self.calls = calls;
        self
    }
    const fn except(mut self, except: &'static [&'static str]) -> Self {
        self.except = except;
        self
    }
    const fn arguments(mut self, at: &'static [i64], names: &'static [&'static str]) -> Self {
        self.arguments = at;
        self.names = names;
        self
    }
    const fn need(mut self, need: Need) -> Self {
        self.need = need;
        self
    }

    /// Whether `call`, the full name of a call, is one of `names`.
    fn names(names: &[&str], call: &str) -> bool {
        let last = call.rsplit(['.', ':', '/', '#', ' ', '>']).next().unwrap_or(call);
        names.iter().any(|n| if n.starts_with('"') { *n == call } else if n.contains(['.', '/']) { call.contains(n) } else { *n == last })
    }

    pub fn is_in(&self, file: &str) -> bool {
        self.files.is_empty() || self.files.iter().any(|end| file.rsplit('.').next() == Some(end))
    }

    pub fn is(&self, analyzer: &str, category: &str, call: &str) -> bool {
        self.analyzer == analyzer
            && self.category == category
            && (self.calls.is_empty() || Self::names(self.calls, call))
            && !Self::names(self.except, call)
    }

    /// Whether the value enters through a dangerous argument. One that is not known may be.
    pub fn takes(&self, argument: Option<&(i64, Option<String>)>) -> bool {
        match argument {
            None => true,
            Some(_) if self.arguments.is_empty() => true,
            Some((_, Some(name))) => self.names.contains(&name.as_str()),
            Some((at, None)) => self.arguments.contains(at),
        }
    }
}

const fn sink(analyzer: &'static str, category: &'static str) -> Sink {
    Sink {
        analyzer,
        category,
        calls: &[],
        except: &[],
        arguments: &[],
        names: &[],
        need: Need::Nothing,
        files: &[],
    }
}

/// A call that atom has no tag for.
const fn named(calls: &'static [&'static str]) -> Sink {
    sink("atom", ANY_TAG).calls(calls)
}

pub struct Rule {
    pub id: &'static str,
    pub cwe: &'static str,
    pub severity: Severity,
    /// Completes "Untrusted input reaches ...".
    pub reaches: &'static str,
    pub origin: Origin,
    pub sinks: &'static [Sink],
    /// Calls that check or neutralize the value. A path with one of them is left out, because a
    /// rule cannot tell whether the check is enough.
    pub checks: &'static [&'static str],
    /// Words of settings between the ends of a path that make the call safe or show that somebody
    /// thought about it.
    pub settings: &'static [&'static str],
    pub remediation: &'static str,
}

/// Conversions after which a value cannot carry text any more.
pub const TO_NUMBER: &[&str] = &[
    "int", "float", "parseInt", "parseFloat", "Number", "Integer.parseInt", "Integer.valueOf",
    "Long.parseLong", "Long.valueOf", "UUID.fromString", "strconv.Atoi", "strconv.ParseInt",
    "int.Parse", "Guid.Parse", "Convert.ToInt32", "intval", "uuid.UUID",
    "atoi", "atol", "atoll", "atof", "std::stoi", "std::stol", "std::stoll", "std::stoul", "stoi", "stol", "stoul",
    "strtol", "strtoul", "strtoll", "strtoull", "strtod", "strtof", "strtold",
];

/// Matching against a pattern, which often is a list of allowed values.
macro_rules! checks {
    ($($name:literal),* $(,)?) => {
        &[".test(", "re.match(", "fullmatch(", ".matches(", "is_match(", "MatchString(", "IsMatch(",
          "preg_match(", $($name),*]
    };
}

const JS: &[&str] = &["js", "jsx", "mjs", "cjs", "ts", "tsx", "mts", "cts", "vue", "svelte"];
/// The classes of a package count too.
const JAVA: &[&str] = &["java", "class"];
const PYTHON: &[&str] = &["py"];
const NOT_PYTHON: &[&str] = &["js", "jsx", "mjs", "cjs", "ts", "tsx", "mts", "cts", "php", "rb", "java", "scala", "class"];
const PHP: &[&str] = &["php"];
const C: &[&str] = &["c", "cc", "cpp", "cxx", "c++", "h", "hh", "hpp", "hxx"];

const SQL_NAMES: &[&str] = &["sql", "query", "statement", "operation"];
const PATH_NAMES: &[&str] = &["path", "file", "filename", "name", "path_or_file", "src", "dst"];
const URL_NAMES: &[&str] = &["url", "uri", "location"];
/// Go types whose name means that the value is not escaped.
const GO_TRUSTED: &[&str] = &["html/template.HTML", "html/template.JS", "html/template.CSS",
    "html/template.URL", "html/template.Srcset"];

pub const RULES: &[Rule] = &[
    Rule {
        id: "command-injection",
        cwe: "CWE-78",
        severity: Severity::High,
        reaches: "a shell command",
        origin: Origin::Any,
        sinks: &[
            sink("atom", "shell-exec").arguments(&[1], &["args", "cmd", "command", "code"]),
            sink("atom", "code-execution").calls(PROCESS_CALLS).need(Need::Shell),
            named(&["system", "popen", "_popen", "_wsystem", "_wpopen"]).files(C).arguments(&[1], &[]),
            named(C_PROCESS_CALLS).files(C).need(Need::Shell),
            sink("rusi", "process-exec").need(Need::Shell),
            sink("golem", "command-execution").need(Need::Shell),
            sink("kosi", "process-exec").except(&["exit"]).need(Need::Shell),
            sink("dosai", "command").need(Need::Shell),
        ],
        checks: checks!["quote(", "escapeshellarg(", "escapeshellcmd(", "shellescape(", "shell_escape("],
        settings: &[],
        remediation: "Start the program directly with a list of arguments instead of a shell command \
                      line, and check the value against the values that are allowed.",
    },
    Rule {
        id: "file-inclusion",
        cwe: "CWE-98",
        severity: Severity::High,
        reaches: "the name of a file that is run",
        origin: Origin::Remote,
        sinks: &[sink("atom", "code-execution")
            .calls(&["include", "include_once", "require", "require_once"])
            .arguments(&[1], &[])],
        checks: checks!["basename(", "in_array("],
        settings: &[],
        remediation: "Choose the file from a fixed list instead of building its name from input.",
    },
    Rule {
        id: "code-injection",
        cwe: "CWE-94",
        severity: Severity::High,
        reaches: "code that is run",
        origin: Origin::Any,
        sinks: &[
            // The context comes second, and atom marks fixed code only where it evaluates a value of it.
            sink("atom", "code-execution").calls(&["runInContext", "runInNewContext"]).arguments(&[1, 2], &[]),
            sink("atom", "code-execution")
                .calls(&["eval", "exec", "Function", "execScript", "runInContext", "runInNewContext",
                    "runInThisContext", "compileFunction", "create_function", "assert", "instance_eval",
                    "class_eval", "module_eval"])
                .except(&["Runtime.exec"])
                .arguments(&[1], &["source", "code"]),
            named(&["parseExpression", "GroovyShell.evaluate", "GroovyShell.parse", "GroovyShell.run",
                "ExpressRunner.execute", "ScriptEngine.eval", "Ognl.getValue", "Ognl.parseExpression",
                "MVEL.eval", "MVEL.executeExpression", "JexlEngine.createExpression"])
                .files(JAVA)
                .arguments(&[1], &[]),
            named(&["safeEval", "ImageMath.eval", "vm.runInContext", "vm.runInNewContext"])
                .arguments(&[1], &["expression"]),
            sink("kosi", "code-execution").calls(&["eval", "run"]),
            sink("kosi", "js-injection"),
            sink("dosai", "code-injection"),
        ],
        checks: checks![],
        settings: &["SimpleEvaluationContext", "setForbidInvokeSecurityRiskMethods", "SecureASTCustomizer"],
        remediation: "Do not run text that comes from input. Read data with a parser, and map names to \
                      functions with a fixed table.",
    },
    Rule {
        id: "sql-injection",
        cwe: "CWE-89",
        severity: Severity::High,
        reaches: "the text of an SQL statement",
        origin: Origin::Any,
        sinks: &[
            // These take the connection first.
            sink("atom", "sql")
                .calls(&["mysqli_query", "mysqli_multi_query", "mysqli_real_query", "mysqli_prepare",
                    "pg_query", "pg_send_query", "pg_prepare", "odbc_exec", "sqlsrv_query", "oci_parse",
                    "db2_exec"])
                .arguments(&[1, 2], SQL_NAMES),
            sink("atom", "sql")
                .except(&["setString", "setObject", "setInt", "setLong", "setBytes", "getConnection",
                    "getString", "close",
                    // Lists and maps of Java have methods with these names.
                    "remove", "put", "add", "get", "contains", "containsKey"])
                .arguments(&[1], SQL_NAMES),
            sink("rusi", "sql-query"),
            sink("golem", "data").calls(&["database/sql", "jmoiron/sqlx", "jackc/pgx", "gorm.io/gorm"])
                .need(Need::Statement),
            sink("kosi", "sql-query"),
            sink("dosai", "sql").need(Need::Bound),
        ],
        checks: checks!["escape_string(", "escapeSql(", "quote_ident(", "escapeId("],
        settings: &[],
        remediation: "Pass the value as a bound parameter of a prepared statement. Choose names of \
                      tables and columns from a fixed list.",
    },
    Rule {
        id: "nosql-injection",
        cwe: "CWE-943",
        severity: Severity::High,
        reaches: "a database query",
        origin: Origin::Remote,
        sinks: &[
            named(&["find", "findOne", "findOneAndUpdate", "findOneAndDelete", "findOneAndReplace", "update",
                "updateOne", "updateMany", "replaceOne", "deleteOne", "deleteMany", "remove", "count",
                "countDocuments", "aggregate", "distinct"])
                .files(&["js", "jsx", "mjs", "cjs", "ts", "tsx", "mts", "cts", "php"])
                .arguments(&[1], &[])
                .need(Need::Document),
            named(&["find", "find_one", "find_one_and_update", "find_one_and_delete", "find_one_and_replace",
                "update_one", "update_many", "replace_one", "delete_one", "delete_many", "count_documents",
                "aggregate", "distinct"])
                .files(PYTHON)
                .arguments(&[1], &["filter", "pipeline"])
                .need(Need::Document),
            named(&["BasicQuery", "BasicDBObject.parse", "Document.parse", "BsonDocument.parse"])
                .files(JAVA)
                .arguments(&[1], &[]),
            sink("golem", "data").calls(&["mongo-driver"]),
            sink("kosi", "nosql-query"),
            sink("dosai", "nosql"),
        ],
        checks: checks![],
        settings: &[],
        remediation: "Build the query from typed values, and refuse input that is an object or an \
                      operator where a plain value is expected.",
    },
    Rule {
        id: "path-traversal",
        cwe: "CWE-22",
        severity: Severity::High,
        reaches: "the path of a file",
        origin: Origin::Remote,
        sinks: &[
            sink("atom", "path-traversal").calls(FILE_CALLS).arguments(&[1], PATH_NAMES),
            sink("atom", "file-io").calls(FILE_CALLS).arguments(&[1], PATH_NAMES),
            sink("rusi", "filesystem-write")
                .calls(&["write"])
                .need(Need::Unclear("the analyzer does not say whether the value is the path or the content")),
            sink("rusi", "filesystem-write"),
            sink("rusi", "filesystem-read"),
            sink("rusi", "filesystem-open"),
            sink("rusi", "filesystem-delete"),
            sink("rusi", "filesystem-permission"),
            sink("golem", "filesystem"),
            sink("golem", "zip-slip"),
            sink("kosi", "path-traversal"),
            // These only build a path.
            sink("dosai", "file").except(&["Combine", "Join", "GetFullPath", "GetFileName",
                "GetExtension", "GetDirectoryName", "Exists"]),
        ],
        checks: checks!["startswith(", "startsWith(", "StartsWith(", "starts_with(", "HasPrefix(",
            "is_relative_to(", "relative_to(", "commonpath(", "commonprefix(", "IsLocal(",
            "GetFileName(", "basename(", "filepath.Base(", "path.Base(", "filepath.Rel(",
            "secure_filename(", "safe_join(", "SecureJoin(", "OpenInRoot(", "realpath(", "file_name("],
        settings: &[],
        remediation: "Resolve the path and check that it is still inside the directory that is meant, \
                      or look the file up by an identifier.",
    },
    Rule {
        id: "ssrf",
        cwe: "CWE-918",
        severity: Severity::High,
        reaches: "the address of an outgoing request",
        origin: Origin::Remote,
        sinks: &[
            sink("atom", "ssrf").arguments(&[1], URL_NAMES).need(Need::FreeStart),
            named(&["fetch", "axios", "axios.get", "axios.post", "axios.put", "axios.patch", "axios.delete",
                "axios.head", "axios.request", "request", "request.get", "request.post", "request.put", "got",
                "superagent.get", "superagent.post", "needle", "needle.get", "needle.post", "undici.request",
                "ky", "ky.get", "ky.post"])
                .files(JS)
                .arguments(&[1], &[])
                .need(Need::FreeStart),
            named(&["RestTemplate.getForObject", "RestTemplate.getForEntity", "RestTemplate.postForObject",
                "RestTemplate.postForEntity", "RestTemplate.exchange", "RestTemplate.execute",
                "Jsoup.connect", "HttpGet", "HttpPost", "HttpPut", "HttpHead", "HttpDelete", "HttpUtil.get",
                "HttpUtil.post", "Builder.url", "ImageIO.read"])
                .files(JAVA)
                .arguments(&[1], &[])
                .need(Need::FreeStart),
            named(&["requests.request", "httpx.request", "session.request"])
                .files(PYTHON)
                .arguments(&[2], URL_NAMES)
                .need(Need::FreeStart),
            named(&["curl_init"]).files(PHP).arguments(&[1], &[]).need(Need::FreeStart),
            named(&["curl_setopt"]).files(PHP).arguments(&[3], &[]).need(Need::Curl),
            sink("rusi", "network-request").need(Need::FreeStart),
            sink("rusi", "network-connect").need(Need::FreeStart),
            sink("golem", "external-service").need(Need::FreeStart),
            sink("kosi", "ssrf").need(Need::FreeStart),
            sink("dosai", "network").need(Need::FreeStart),
        ],
        checks: checks![],
        settings: &[],
        remediation: "Choose the host from a fixed list, and refuse addresses of the internal network \
                      after the name is resolved.",
    },
    Rule {
        id: "template-injection",
        cwe: "CWE-1336",
        severity: Severity::High,
        reaches: "the source of a template",
        origin: Origin::Any,
        sinks: &[
            sink("atom", "template-injection").arguments(&[1], &["source", "template_string", "template"]),
            named(&["Velocity.evaluate", "VelocityEngine.evaluate"]).files(JAVA).arguments(&[4], &[]),
            named(&["pug.compile", "pug.render", "jade.compile", "jade.render", "ejs.render", "ejs.compile",
                "Handlebars.compile", "nunjucks.renderString", "swig.render", "swig.compile", "doT.template"])
                .files(JS)
                .arguments(&[1], &[]),
            sink("kosi", "template-injection"),
            sink("dosai", "template"),
        ],
        checks: checks![],
        settings: &[],
        remediation: "Keep the template fixed and pass the value to it as a variable.",
    },
    Rule {
        id: "cross-site-scripting",
        cwe: "CWE-79",
        severity: Severity::Medium,
        reaches: "a page without being escaped",
        origin: Origin::Remote,
        sinks: &[
            sink("atom", "template-injection").need(Need::Unescaped),
            sink("atom", "framework-output")
                .calls(&["send", "write", "end", "HttpResponse", "make_response", "Response",
                    "HTMLResponse", "Markup", "mark_safe", "html_safe", "raw", "echo", "print", "printf",
                    "println"])
                .need(Need::Html),
            sink("rusi", "html-response"),
            sink("golem", "http-response").except(&["JSON", "Encode", "WriteValue"]).need(Need::Html),
            sink("golem", "formatted-output").need(Need::Html),
            sink("golem", "template-injection").calls(GO_TRUSTED),
            sink("kosi", "xss").except(&["addObject"]).need(Need::Html),
            sink("dosai", "xss").calls(&["Raw", "HtmlString", "MarkupString"]),
            sink("dosai", "xss").need(Need::Html),
        ],
        checks: checks!["escape(", "escapeHtml(", "htmlspecialchars(", "htmlentities(", "EscapeString(",
            "HtmlEncode(", "encodeForHTML(", "sanitize(", "bleach.clean(", "escapeHtml4(", "encode_text("],
        settings: &[],
        remediation: "Let the template engine escape the value, or escape it for the place in the page \
                      where it is written.",
    },
    Rule {
        id: "unsafe-deserialization",
        cwe: "CWE-502",
        severity: Severity::High,
        reaches: "a deserializer that can create any object",
        origin: Origin::Remote,
        sinks: &[
            sink("atom", "unsafe-deserialization").except(&["safe_load", "safe_load_all"]),
            named(&["XStream.fromXML", "Yaml.load", "Yaml.loadAll", "Yaml.loadAs", "ObjectInputStream.readObject",
                "XMLDecoder.readObject", "HessianInput.readObject", "JSON.parseObject"])
                .files(JAVA)
                .arguments(&[1], &[]),
            sink("kosi", "deserialization"),
            sink("dosai", "deserialization")
                .except(&["System.Text.Json", "Newtonsoft.Json", "XmlSerializer.Deserialize", "DataContractSerializer.ReadObject",
                    "DataContractJsonSerializer.ReadObject"]),
            // These make only the types that they are told to. A type from a string, and Json.NET set to take
            // one from the text, are reported where the code says so.
            sink("dosai", "deserialization")
                .calls(&["XmlSerializer.Deserialize", "DataContractSerializer.ReadObject",
                    "DataContractJsonSerializer.ReadObject", "Newtonsoft.Json.JsonConvert.DeserializeObject",
                    "Newtonsoft.Json.JsonSerializer.Deserialize"])
                .need(Need::Unclear("the text does not choose the type that is created, unless the code lets it, which is reported there")),
        ],
        checks: checks!["SafeLoader"],
        settings: &["SafeConstructor", "setObjectInputFilter", "ValidatingObjectInputStream", "denyTypes(", "allowTypes("],
        remediation: "Use a data format without object types, such as JSON, or a safe loader.",
    },
    Rule {
        id: "xml-external-entity",
        cwe: "CWE-611",
        severity: Severity::High,
        reaches: "an XML parser that may read external entities",
        origin: Origin::Remote,
        sinks: &[sink("atom", "xxe").arguments(&[1], &["source", "text", "xml"]),
            named(&["DocumentBuilder.parse", "SAXParser.parse", "XMLReader.parse", "SAXReader.read",
                "SAXBuilder.build", "Digester.parse", "DocumentHelper.parseText",
                "XMLInputFactory.createXMLStreamReader", "XMLInputFactory.createXMLEventReader"])
                .files(JAVA)
                .arguments(&[1], &[]),
            sink("kosi", "xxe"),
            sink("dosai", "xxe").need(Need::Unclear(
                "the parsers of current .NET read no external entity unless the code allows it, which is reported there",
            ))],
        checks: checks!["resolve_entities=False", "defusedxml", "DtdProcessing.Prohibit"],
        settings: &["disallow-doctype-decl", "external-general-entities", "ACCESS_EXTERNAL_DTD", "SUPPORT_DTD",
            "IS_SUPPORTING_EXTERNAL_ENTITIES"],
        remediation: "Switch document type definitions and external entities off in the parser.",
    },
    Rule {
        id: "open-redirect",
        cwe: "CWE-601",
        severity: Severity::Medium,
        reaches: "the target of a redirect",
        origin: Origin::Remote,
        sinks: &[
            // In Python the values for a route follow its name.
            sink("atom", "framework-output")
                .calls(&["redirect", "HttpResponseRedirect", "RedirectResponse"])
                .files(PYTHON)
                .arguments(&[1], &["location", "url", "redirect_to"])
                .need(Need::FreeStart),
            sink("atom", "framework-output")
                .calls(&["redirect", "redirect_to", "sendRedirect", "HttpResponseRedirect", "RedirectResponse"])
                .files(NOT_PYTHON)
                .arguments(&[1, 2], &["location", "url", "redirect_to"])
                .need(Need::FreeStart),
            // Not every such call has a tag.
            sink("atom", ANY_TAG)
                .calls(&["redirect", "HttpResponseRedirect", "RedirectResponse"])
                .files(PYTHON)
                .arguments(&[1], &["location", "url", "redirect_to"])
                .need(Need::FreeStart),
            sink("atom", ANY_TAG)
                .calls(&["redirect", "HttpResponseRedirect", "RedirectResponse"])
                .files(NOT_PYTHON)
                .arguments(&[1, 2], &["location", "url", "redirect_to"])
                .need(Need::FreeStart),
            named(&["sendRedirect"]).files(JAVA).arguments(&[1], &[]).need(Need::FreeStart),
            // The names of views in Spring.
            named(&["\"redirect:"]).files(JAVA).need(Need::FreeStart),
            named(&["setHeader", "addHeader"]).files(JAVA).arguments(&[2], &[]).need(Need::LocationHeader),
            named(&["header"]).files(PHP).arguments(&[1], &[]).need(Need::LocationHeader),
            sink("golem", "redirect").need(Need::FreeStart),
            sink("kosi", "open-redirect").need(Need::FreeStart),
            sink("dosai", "redirect").except(&["LocalRedirect"]).need(Need::FreeStart),
        ],
        checks: checks!["IsLocalUrl(", "url_has_allowed_host_and_scheme(", "is_safe_url(", "startswith(",
            "startsWith(", "StartsWith(", "HasPrefix("],
        settings: &[],
        remediation: "Redirect only to paths of this site, or to hosts of a fixed list.",
    },
    Rule {
        id: "webview-address",
        cwe: "CWE-939",
        severity: Severity::High,
        reaches: "the address that a WebView loads",
        origin: Origin::Remote,
        sinks: &[sink("kosi", "webview-load").need(Need::FreeStart)],
        checks: checks!["getHost(", ".host", "URLUtil."],
        settings: &[],
        remediation: "Load only https addresses of hosts from a fixed list, and compare the host of the parsed \
                      address, not the end of its text.",
    },
    Rule {
        id: "intent-redirection",
        cwe: "CWE-926",
        severity: Severity::High,
        reaches: "an intent that the app starts",
        origin: Origin::Remote,
        sinks: &[sink("kosi", "intent-redirection")],
        checks: checks!["getPackage(", ".getComponent(", ".component", "resolveActivity("],
        settings: &[],
        remediation: "Do not start an intent that another app sent. Build a new one from the values that are \
                      allowed, or check its component and package first.",
    },
    Rule {
        id: "ldap-injection",
        cwe: "CWE-90",
        severity: Severity::High,
        reaches: "an LDAP filter",
        origin: Origin::Remote,
        sinks: &[
            sink("atom", "ldap").except(&["initialize", "open"]),
            sink("atom", ANY_TAG)
                .calls(&["search_s", "search_st", "search_ext", "search_ext_s", "ldap_search"])
                .arguments(&[1, 3], &["base", "filterstr"]),
            sink("dosai", "ldap"),
        ],
        checks: checks!["escape_filter_chars(", "ldap_escape(", "filter_format(", "encodeForLDAP("],
        settings: &[],
        remediation: "Escape the value for LDAP filters before it is put into one.",
    },
    Rule {
        id: "xpath-injection",
        cwe: "CWE-643",
        severity: Severity::High,
        reaches: "an XPath expression",
        origin: Origin::Remote,
        sinks: &[sink("dosai", "xpath")],
        checks: checks![],
        settings: &[],
        remediation: "Pass the value as a variable of the expression.",
    },
    Rule {
        id: "jndi-injection",
        cwe: "CWE-74",
        severity: Severity::High,
        reaches: "a JNDI lookup",
        origin: Origin::Remote,
        sinks: &[sink("kosi", "jndi-injection")],
        checks: checks![],
        settings: &[],
        remediation: "Look up only names of a fixed list.",
    },
];

/// The calls whose first argument is a path. The tags of atom also cover calls that write to an
/// open file or only build a path.
const FILE_CALLS: &[&str] = &[
    "open", "fopen", "file_get_contents", "file_put_contents", "readfile", "file", "unlink", "copy",
    "rename", "move_uploaded_file", "mkdir", "rmdir", "opendir", "scandir", "remove", "rmtree",
    "copyfile", "copytree", "move", "listdir", "send_file", "FileResponse", "sendFile", "download",
    "openSync", "createReadStream", "readFile", "readFileSync", "writeFile", "writeFileSync", "appendFile", "appendFileSync",
    "createWriteStream", "truncate", "truncateSync", "opendirSync", "cp", "cpSync", "unlinkSync", "rm", "rmSync", "readdir", "readdirSync",
    "mkdirSync", "copyFile", "copyFileSync", "renameSync", "read_text", "read_bytes", "write_text",
    "java.io.File", "FileInputStream", "FileOutputStream", "FileReader", "FileWriter", "readAllBytes",
    "readString", "newInputStream", "newOutputStream", "newBufferedReader", "send_data",
];

/// The calls that start a program, which atom has under the same tag as calls that run code.
const PROCESS_CALLS: &[&str] = &[
    "run", "start", "Runtime.exec", "call", "check_call", "check_output", "Popen", "execl", "execle",
    "execlp", "execlpe", "execv", "execve", "execvp", "execvpe", "spawnl", "spawnle", "spawnlp", "spawnlpe",
    "spawnv", "spawnve", "spawnvp", "spawnvpe", "create_subprocess_exec",
];

/// The calls that start a program in C and C++, which atom has no tag for.
const C_PROCESS_CALLS: &[&str] = &[
    "execl", "execle", "execlp", "execv", "execve", "execvp", "execvpe", "posix_spawn", "posix_spawnp",
];

/// The tags to ask an atom for, in the order of the rules, and the names of the calls that the rules
/// are about. No names means all calls with the tag.
pub fn atom_tags(rules: &[&'static Rule]) -> Vec<(&'static str, Vec<&'static str>)> {
    let sinks = || rules.iter().flat_map(|r| r.sinks).filter(|s| s.analyzer == "atom");
    let mut tags: Vec<(&str, Vec<&str>)> = Vec::new();
    for tag in sinks().map(|s| s.category) {
        if tags.iter().any(|(known, _)| *known == tag) {
            continue;
        }
        let mut names = Vec::new();
        if sinks().filter(|s| s.category == tag).all(|s| !s.calls.is_empty()) {
            names.extend(sinks().filter(|s| s.category == tag).flat_map(|s| s.calls));
            names.sort_unstable();
            names.dedup();
        }
        tags.push((tag, names));
    }
    tags
}

/// Whose input a source is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Input {
    Remote,
    /// What a language model answers. Whoever writes a part of the prompt has a say in it.
    Model,
    Local,
    /// A parameter, whose callers are not known.
    Parameter,
    /// A field of an object that an analyzer takes for a request, and that is not named like one.
    Field,
    /// What the person who installs the program sets.
    Settings,
    /// Something that is not input, such as a key.
    Other,
}

/// The tag of an atom for a call of a language model.
pub const MODEL_TAG: &str = "ai-invoke";

/// What the analyzer's name for a source means. Tags of an atom come as one text.
pub fn input(source: &str) -> Input {
    let has = |names: &[&str]| names.iter().any(|n| source.contains(n));
    if source == super::own::DECLARED {
        Input::Remote
    } else if source == MODEL_TAG {
        Input::Model
    } else if has(&["http", "framework-", "untrusted-input", "proxy-derived", "webforms", "serverless", "rpc",
        "message", "mcp", "llm", "android-intent", "websocket", "graphql"])
    {
        Input::Remote
    } else if source.starts_with("param") {
        Input::Parameter
    } else if has(&["cli", "stdin"]) || matches!(source, "input" | "archive") {
        Input::Local
    } else if has(&["env", "config", "file", "driver-source"]) {
        Input::Settings
    } else {
        Input::Other
    }
}
