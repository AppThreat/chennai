//! The rules about calls that are weak by what they get, for the languages of atom.
//!
//! The engine answers for each call which fixed values and settings it gets, also through variables
//! and callers, and which names its data has. A rule is a question about these facts. No source
//! text is read for it.

use super::facts::CallRule;
use crate::agent::finding::Severity;
use serde::Deserialize;

/// What the graph says about one call.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Call {
    pub name: String,
    /// The full name of what is called, as far as atom knows it.
    #[serde(rename = "type")]
    pub kind: String,
    pub receiver: String,
    pub file: String,
    pub line: u32,
    pub arguments: Vec<Argument>,
    /// The named arguments, and the entries of the objects that the call gets.
    pub settings: Vec<Setting>,
    /// The names that the data of the arguments has.
    pub from: Vec<String>,
    /// The names that get the result.
    pub to: Vec<String>,
    /// The function that returns it.
    pub returned_by: Vec<String>,
    /// The calls that the result is passed to, with their fixed texts.
    pub into: Vec<String>,
    /// The calls that made the object it is called on.
    pub made_by: Vec<Maker>,
    /// The class around it.
    pub within: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Argument {
    pub index: i64,
    /// The fixed values that it can have.
    pub values: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Setting {
    pub name: String,
    pub values: Vec<String>,
    /// Whether it can have no other value.
    pub complete: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Maker {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub arguments: Vec<String>,
}

/// What a rule says about a call, with the reason in words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// The graph shows the weak value.
    Shown(String),
    /// The graph shows the way of the data, and only a name says what the data is.
    Named(String),
    /// The weak value is one of several that the graph shows.
    Possible(String),
    /// It would be weak without something that makes it harmless.
    Excused,
    Fine,
}

/// How a rule about calls decides.
#[derive(Clone, Copy)]
pub enum Test {
    /// By the facts of the graph.
    Graph(fn(&Call) -> Answer),
    /// By patterns on the statement: all of `code` and none of `unless`. For the rules of a file.
    Text { code: &'static [&'static str], unless: &'static [&'static str] },
}

pub const CALL_RULES: &[CallRule] = &[
    CallRule {
        id: "weak-password-hash",
        cwe: "CWE-916",
        severity: Severity::High,
        title: "A password is hashed with a fast algorithm",
        calls: &[
            "md5", "sha1", "sha224", "sha256", "sha384", "sha512", "update", "digest", "hash", "new", "md5Hex",
            "sha1Hex", "sha256Hex", "sha512Hex",
        ],
        test: Test::Graph(weak_password_hash),
        remediation: "Hash passwords with Argon2id, scrypt or bcrypt and a salt for each of them.",
    },
    CallRule {
        id: "weak-cipher",
        cwe: "CWE-327",
        severity: Severity::High,
        title: "Data is encrypted with a broken cipher or in ECB mode",
        calls: &["getInstance", "createCipheriv", "createCipher", "new", "ECB", "openssl_encrypt"],
        test: Test::Graph(weak_cipher),
        remediation: "Use an authenticated mode such as AES-GCM with a new nonce for each message.",
    },
    CallRule {
        id: "certificate-check-off",
        cwe: "CWE-295",
        severity: Severity::High,
        title: "The certificate of the other side is not checked",
        calls: &[
            "get", "post", "put", "patch", "delete", "head", "options", "request", "stream", "Session", "Client",
            "AsyncClient", "_create_unverified_context", "Agent", "connect", "createConnection", "curl_setopt",
            "curl_setopt_array", "setHostnameVerifier", "setSSLHostnameVerifier", "setDefaultHostnameVerifier",
            "loadTrustMaterial", "hostnameVerifier", "<init>", "__construct", "<operator>.new",
        ],
        test: Test::Graph(certificate_check_off),
        remediation: "Keep the check on, and add the certificate of a private authority to the trusted ones.",
    },
    CallRule {
        id: "token-not-verified",
        cwe: "CWE-347",
        severity: Severity::High,
        title: "A signed token is accepted without a check of its signature",
        calls: &["decode"],
        test: Test::Graph(token_not_verified),
        remediation: "Verify the signature with the key of the issuer and a fixed list of algorithms.",
    },
    CallRule {
        id: "predictable-secret",
        cwe: "CWE-338",
        severity: Severity::Medium,
        title: "A secret is made from predictable random numbers",
        calls: &[
            "random", "randint", "choice", "choices", "randrange", "getrandbits", "sample", "rand", "mt_rand",
            "uniqid", "nextInt", "nextBytes", "nextLong", "randomAlphanumeric", "randomAlphabetic", "randomNumeric",
        ],
        test: Test::Graph(predictable_secret),
        remediation: "Use the random numbers for cryptography: secrets, crypto.randomBytes or random_bytes.",
    },
    CallRule {
        id: "template-escaping-off",
        cwe: "CWE-79",
        severity: Severity::Medium,
        title: "The templates of the pages do not escape values",
        calls: &[
            "setDefaults", "configure", "Environment", "Swig", "Jinja2Templates", "Twig_Environment", "__construct",
            "<operator>.new",
        ],
        test: Test::Graph(template_escaping_off),
        remediation: "Leave the escaping on, and mark single values that hold trusted markup.",
    },
    CallRule {
        id: "debug-server",
        cwe: "CWE-489",
        severity: Severity::Medium,
        title: "The web server is started with its debugger",
        calls: &["run"],
        test: Test::Graph(debug_server),
        remediation: "Take the debug mode from a setting that is off by default.",
    },
];

impl Call {
    /// Whether the setting `name` has one of `values`, in any letter case.
    fn is_set(&self, name: &str, values: &[&str]) -> Answer {
        let weak = |v: &String| values.iter().any(|w| w.eq_ignore_ascii_case(v));
        let Some(setting) = self.settings.iter().find(|s| s.name == name) else { return Answer::Fine };
        match setting.values.iter().find(|v| weak(v)) {
            Some(value) if setting.complete && setting.values.iter().all(weak) => {
                Answer::Shown(format!("`{name}` is `{value}` in this call"))
            }
            Some(value) => Answer::Possible(format!("`{name}` can be `{value}` in this call")),
            None => Answer::Fine,
        }
    }

    fn argument(&self, index: i64) -> impl Iterator<Item = &str> {
        self.arguments.iter().filter(move |a| a.index == index).flat_map(|a| a.values.iter().map(String::as_str))
    }

    fn values(&self) -> impl Iterator<Item = &str> {
        self.arguments.iter().flat_map(|a| a.values.iter().map(String::as_str))
    }

    fn ends_with(&self, extensions: &[&str]) -> bool {
        self.file.rsplit_once('.').is_some_and(|(_, e)| extensions.contains(&e))
    }

    /// Whether one of `words` is in the name of a call that the data comes from or goes to.
    fn passes(&self, words: &[&str]) -> bool {
        let made = self.made_by.iter().flat_map(|m| [&m.name, &m.kind]);
        self.from.iter().chain(&self.to).chain(&self.into).chain(made).chain([&self.kind, &self.receiver]).any(|name| {
            let name = name.to_lowercase();
            words.iter().any(|w| name.contains(w))
        })
    }
}

impl Answer {
    fn or(self, other: impl FnOnce() -> Answer) -> Answer {
        if self == Answer::Fine { other() } else { self }
    }
}

/// The words of a name such as `newPassword`, `OTPGenerator` or `api_key`, in small letters.
fn words(name: &str) -> Vec<String> {
    let mut words = vec![String::new()];
    let letters: Vec<char> = name.chars().collect();
    for (i, c) in letters.iter().enumerate() {
        let after_small = i > 0 && letters[i - 1].is_lowercase();
        let before_small = i > 0 && letters[i - 1].is_uppercase() && letters.get(i + 1).is_some_and(|n| n.is_lowercase());
        if !c.is_alphanumeric() || c.is_uppercase() && (after_small || before_small) {
            words.push(String::new());
        }
        if c.is_alphanumeric() {
            words.last_mut().unwrap().extend(c.to_lowercase());
        }
    }
    words.retain(|w| !w.is_empty());
    words
}

fn is_password(name: &str) -> bool {
    let small = name.to_lowercase();
    small.contains("passw") || small.contains("passphrase") || words(name).iter().any(|w| w == "pwd" || w == "pass")
}

/// Whether a name is one of a secret, and not one of how many of them there are.
fn is_secret(name: &str) -> bool {
    const SECRETS: [&str; 9] =
        ["token", "secret", "password", "passwd", "sessionid", "csrf", "apikey", "pincode", "resetcode"];
    const COUNTS: [&str; 9] = ["max", "min", "num", "count", "next", "n", "index", "limit", "length"];
    let words = words(name);
    let joined = words.concat();
    (words.iter().any(|w| w == "otp") || SECRETS.iter().any(|s| joined.contains(s)))
        && !joined.contains("tokeniz")
        && !words.iter().any(|w| COUNTS.contains(&w.as_str()))
}

/// Whether a text names a digest that is made to be fast.
fn is_fast_digest(name: &str) -> bool {
    let name: String = name.chars().filter(|c| c.is_alphanumeric()).collect::<String>().to_lowercase();
    ["md5", "sha1", "sha224", "sha256", "sha384", "sha512"].contains(&name.trim_end_matches("hex"))
}

fn weak_password_hash(call: &Call) -> Answer {
    let algorithm = if is_fast_digest(&call.name) {
        Some(call.name.as_str())
    } else if call.name == "hash" || call.name == "new" && call.receiver == "hashlib" {
        call.argument(1).find(|v| is_fast_digest(v))
    } else if call.name == "update" || call.name == "digest" {
        let made = call.made_by.iter().flat_map(|m| m.arguments.iter().chain([&m.name]));
        made.map(String::as_str).find(|v| is_fast_digest(v))
    } else {
        None
    };
    let Some(algorithm) = algorithm else { return Answer::Fine };
    // `user.passwordHash = sha256(value)` names it too.
    let Some(name) = call.from.iter().chain(&call.to).find(|n| is_password(n)) else { return Answer::Fine };
    if call.passes(&["bcrypt", "scrypt", "argon", "pbkdf", "hmac", "pwned"]) {
        return Answer::Excused;
    }
    Answer::Named(format!("the graph shows that `{name}` is hashed with {algorithm}, and its name says that it is a password"))
}

/// Whether a transformation such as `DES/CBC/PKCS5Padding` or `aes-256-ecb` is broken.
pub(crate) fn is_weak_transformation(name: &str) -> bool {
    const BROKEN: [&str; 12] =
        ["des", "desede", "des3", "3des", "tripledes", "rc2", "rc4", "arc2", "arc4", "arcfour", "blowfish", "bf"];
    let name = name.to_lowercase();
    let parts: Vec<_> = name.split(['/', '-', '_']).collect();
    // "ECB" in the name of a transformation of RSA has no meaning.
    parts[0] != "rsa" && (BROKEN.contains(&parts[0]) || parts.contains(&"ecb"))
}

fn weak_cipher(call: &Call) -> Answer {
    let shown = |what: &str| Answer::Shown(format!("the cipher of this call is `{what}`"));
    let transformation = |index| call.argument(index).find(|v| is_weak_transformation(v)).map(shown);
    let last = |name: &str| name.rsplit(['.', ':']).next().unwrap_or(name).to_string();
    let found = match call.name.as_str() {
        "getInstance" if call.kind.contains("Cipher") || last(&call.receiver) == "Cipher" => {
            // Java takes ECB when no mode is named.
            transformation(1).or_else(|| call.argument(1).find(|v| v.eq_ignore_ascii_case("aes")).map(shown))
        }
        "createCipheriv" => transformation(1),
        "createCipher" => Some(Answer::Shown("`createCipher` makes the key from the password without a salt".into())),
        "openssl_encrypt" => transformation(2),
        "ECB" if last(&call.receiver) == "modes" || call.kind.contains("modes") => Some(shown("ECB")),
        "new" => {
            let owner = call.kind.strip_suffix(".new").map(last).filter(|o| !o.starts_with('<'));
            let owner = owner.unwrap_or_else(|| last(&call.receiver));
            let broken = ["DES", "DES3", "ARC2", "ARC4", "Blowfish"].contains(&owner.as_str());
            broken.then(|| shown(&owner)).or_else(|| call.values().find(|v| last(v) == "MODE_ECB").map(shown))
        }
        _ => None,
    };
    found.unwrap_or(Answer::Fine)
}

fn certificate_check_off(call: &Call) -> Answer {
    const CURL: [&str; 2] = ["CURLOPT_SSL_VERIFYPEER", "CURLOPT_SSL_VERIFYHOST"];
    if call.name == "_create_unverified_context" {
        return Answer::Shown("the context of this call checks no certificate".into());
    }
    if call.name == "curl_setopt" {
        let option = call.argument(2).find(|v| CURL.contains(v));
        let off = call.argument(3).any(|v| v == "0" || v.eq_ignore_ascii_case("false"));
        return option.filter(|_| off).map_or(Answer::Fine, |o| Answer::Shown(format!("`{o}` is switched off in this call")));
    }
    let name = call.name.to_lowercase();
    let is_verifier = name.contains("hostnameverifier") || name == "loadtrustmaterial";
    // Not a message that has such a word in it.
    let trusting = call.values().filter(|v| *v == "=> true" || !v.contains(' ')).find(|v| {
        v.contains("ALLOW_ALL") || v.contains("NoopHostnameVerifier") || v.contains("TrustAll") || is_verifier && *v == "=> true"
    });
    if let Some(value) = trusting {
        return Answer::Shown(match value {
            "=> true" => "the function that this call gets accepts everything".into(),
            value => format!("this call gets `{value}`, which accepts everything"),
        });
    }
    let verify = || if call.ends_with(&["py", "php"]) { call.is_set("verify", &["false"]) } else { Answer::Fine };
    call.is_set("rejectUnauthorized", &["false"])
        .or(verify)
        .or(|| call.is_set(CURL[0], &["false", "0"]))
        .or(|| call.is_set(CURL[1], &["false", "0"]))
}

fn token_not_verified(call: &Call) -> Answer {
    if !call.kind.to_lowercase().contains("jwt") && !call.receiver.to_lowercase().contains("jwt") {
        return Answer::Fine;
    }
    call.is_set("verify_signature", &["false"]).or(|| call.is_set("verify", &["false"]))
}

fn predictable_secret(call: &Call) -> Answer {
    let made = |word: &str| call.made_by.iter().any(|m| m.name.contains(word) || m.kind.contains(word));
    let is_predictable = match call.name.as_str() {
        "rand" | "mt_rand" | "uniqid" => call.receiver.is_empty(),
        "nextInt" | "nextLong" | "nextBytes" => {
            let kind = ["java.util.Random", "ThreadLocalRandom", "kotlin.random"].iter().any(|k| call.kind.contains(k));
            kind && !made("SecureRandom")
        }
        "randomAlphanumeric" | "randomAlphabetic" | "randomNumeric" => {
            call.kind.contains("RandomStringUtils") || call.receiver.contains("RandomStringUtils")
        }
        "random" if call.receiver == "Math" => true,
        _ => {
            let module = call.receiver.rsplit('.').next().unwrap_or_default() == "random" || call.kind.contains("random.");
            call.ends_with(&["py"]) && module && !made("SystemRandom") && !made("SecureRandom")
        }
    };
    if !is_predictable {
        return Answer::Fine;
    }
    let file = call.file.rsplit('/').next().unwrap_or_default().split('.').next().unwrap_or_default();
    // How long a secret is does not make it easy to guess.
    if call.to.iter().any(|n| words(n).iter().any(|w| ["length", "len", "size"].contains(&w.as_str()))) {
        return Answer::Fine;
    }
    let mut names = call.to.iter().chain(&call.returned_by).chain(&call.within).map(String::as_str).chain([file]);
    match names.find(|n| is_secret(n)) {
        Some(name) => Answer::Named(format!(
            "the graph shows that the random number goes into `{name}`, and its name says that it is a secret"
        )),
        None => Answer::Fine,
    }
}

fn template_escaping_off(call: &Call) -> Answer {
    call.is_set("autoescape", &["false"])
}

fn debug_server(call: &Call) -> Answer {
    // `asyncio.run(main(), debug=True)` starts no server.
    if !call.ends_with(&["py"]) || ["asyncio", "subprocess"].contains(&call.receiver.as_str()) {
        return Answer::Fine;
    }
    call.is_set("debug", &["true"])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(name: &str, kind: &str, receiver: &str, file: &str) -> Call {
        Call { name: name.into(), kind: kind.into(), receiver: receiver.into(), file: file.into(), ..Call::default() }
    }

    fn texts(all: &[&str]) -> Vec<String> {
        all.iter().map(|t| t.to_string()).collect()
    }

    fn with(mut call: Call, name: &str, values: &[&str], complete: bool) -> Call {
        call.settings.push(Setting { name: name.into(), values: texts(values), complete });
        call
    }

    fn at(mut call: Call, index: i64, value: &str) -> Call {
        call.arguments.push(Argument { index, values: texts(&[value]) });
        call
    }

    #[test]
    fn names_are_split_into_words() {
        assert_eq!(words("OTPGenerator"), ["otp", "generator"]);
        assert_eq!(words("newPassword_2"), ["new", "password", "2"]);
        for secret in ["refreshToken", "PINCODE", "session_id", "csrf-get-success", "OTPGenerator", "API_KEY"] {
            assert!(is_secret(secret), "{secret}");
        }
        for other in ["max_tokens", "tokenizer", "num_tokens", "tokenCount", "jitter", "hotplug", "nextToken"] {
            assert!(!is_secret(other), "{other}");
        }
        assert!(is_password("pass_new") && is_password("userPwd") && !is_password("bypass") && !is_password("passport"));
    }

    #[test]
    fn a_setting_is_shown_only_when_it_has_no_other_value() {
        let get = || call("get", "requests.get", "requests", "a.py");
        assert!(matches!(certificate_check_off(&with(get(), "verify", &["False"], true)), Answer::Shown(_)));
        assert!(matches!(certificate_check_off(&with(get(), "verify", &["False", "True"], true)), Answer::Possible(_)));
        assert!(matches!(certificate_check_off(&with(get(), "verify", &["False"], false)), Answer::Possible(_)));
        assert_eq!(certificate_check_off(&with(get(), "verify", &["ca.pem"], true)), Answer::Fine);
        assert_eq!(certificate_check_off(&get()), Answer::Fine);
        // Another library has a setting with this name.
        let other = with(call("get", "store:get", "store", "a.js"), "verify", &["false"], true);
        assert_eq!(certificate_check_off(&other), Answer::Fine);
    }

    #[test]
    fn a_lambda_that_says_yes_counts_only_as_a_verifier() {
        let run = |name: &str| certificate_check_off(&at(call(name, "", "h", "A.java"), 1, "=> true"));
        assert!(matches!(run("setHostnameVerifier"), Answer::Shown(_)));
        assert_eq!(run("<init>"), Answer::Fine);
        let error = at(call("<operator>.new", "", "Error", "a.js"), 1, "Please set ALLOW_ALL_PATHS to go on");
        assert_eq!(certificate_check_off(&error), Answer::Fine);
    }

    #[test]
    fn a_cipher_is_weak_by_its_name_or_mode() {
        for (weak, name) in [
            (true, "DES/CBC/PKCS5Padding"), (true, "AES"), (true, "AES/ECB/NoPadding"), (true, "DESede"),
            (false, "RSA/ECB/OAEPPadding"), (false, "AES/GCM/NoPadding"),
        ] {
            let cipher = at(call("getInstance", "javax.crypto.Cipher.getInstance", "Cipher", "A.java"), 1, name);
            assert_eq!(matches!(weak_cipher(&cipher), Answer::Shown(_)), weak, "{name}");
        }
        assert!(matches!(weak_cipher(&call("new", "Crypto.Cipher.DES.new", "D", "a.py")), Answer::Shown(_)));
        let aes = |mode| weak_cipher(&at(call("new", "Crypto.Cipher.AES.new", "AES", "a.py"), 2, mode));
        assert!(matches!(aes("AES.MODE_ECB"), Answer::Shown(_)));
        assert_eq!(aes("AES.MODE_GCM"), Answer::Fine);
        assert_eq!(weak_cipher(&at(call("getInstance", "KeyFactory.getInstance", "KeyFactory", "A.java"), 1, "DES")), Answer::Fine);
    }

    #[test]
    fn a_digest_of_a_password_is_named() {
        let md5 = |from: &[&str], into: &[&str]| {
            weak_password_hash(&Call { from: texts(from), into: texts(into), ..call("md5", "hashlib.md5", "hashlib", "a.py") })
        };
        assert!(matches!(md5(&["data", "password"], &[]), Answer::Named(_)));
        assert_eq!(md5(&["body"], &[]), Answer::Fine);
        assert_eq!(md5(&["password"], &["bcrypt.hashpw"]), Answer::Excused);
        let update = |algorithm: &str| {
            let maker = Maker { name: "createHash".into(), arguments: texts(&[algorithm]), ..Maker::default() };
            weak_password_hash(&Call { from: texts(&["password"]), made_by: vec![maker], ..call("update", "", "h", "a.js") })
        };
        assert!(matches!(update("sha256"), Answer::Named(_)));
        assert_eq!(update("shake128"), Answer::Fine);
    }

    #[test]
    fn a_secret_needs_a_predictable_generator() {
        let next = |maker: &str| {
            let made_by = vec![Maker { name: maker.into(), ..Maker::default() }];
            let kind = "java.util.Random.nextInt:int(int)";
            predictable_secret(&Call { to: texts(&["otp"]), made_by, ..call("nextInt", kind, "r", "A.java") })
        };
        assert!(matches!(next("new Random()"), Answer::Named(_)));
        assert_eq!(next("new SecureRandom()"), Answer::Fine);
        let choice = |receiver: &str, to: &str| {
            predictable_secret(&Call { to: texts(&[to]), ..call("choice", &format!("{receiver}.choice"), receiver, "a.py") })
        };
        assert!(matches!(choice("random", "reset_token"), Answer::Named(_)));
        assert_eq!(choice("random", "colour"), Answer::Fine);
        assert_eq!(choice("secrets", "reset_token"), Answer::Fine);
        let returned = |to: &str| {
            let returned_by = texts(&["generatePassword"]);
            predictable_secret(&Call { to: texts(&[to]), returned_by, ..call("random", "Math:random", "Math", "a.js") })
        };
        assert!(matches!(returned("letter"), Answer::Named(_)));
        assert_eq!(returned("length"), Answer::Fine);
    }

    #[test]
    fn a_token_and_a_server_are_judged_by_their_settings() {
        let decode = |kind: &str| token_not_verified(&with(call("decode", kind, "x", "a.py"), "verify_signature", &["False"], true));
        assert!(matches!(decode("jwt.decode"), Answer::Shown(_)));
        assert_eq!(decode("codec.decode"), Answer::Fine);
        let run = |receiver: &str| debug_server(&with(call("run", "", receiver, "a.py"), "debug", &["True"], true));
        assert!(matches!(run("app"), Answer::Shown(_)));
        assert_eq!(run("asyncio"), Answer::Fine);
    }
}
