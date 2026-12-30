//! One profile for each tool that chennai starts. This table is what a review of the sandbox reads.
//!
//! Every program that is wrapped has no network, no default access to the temp folders and no write
//! access to places that start programs later. It may read its own installation, that of its
//! interpreter and of the programs named in `helpers`, and what the caller names for this run. It may
//! write what the caller names and a temp folder of its own.

use crate::shared::run::Tool;

/// The settings and caches of a toolchain that a program needs besides installed programs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Needs {
    /// GOROOT and the module cache to read, and a build cache of chennai's own to write.
    Go,
    /// The toolchains of rustup, and the programs, registry and git checkouts of Cargo, but not the
    /// files that hold its credentials.
    Rust,
    /// The .NET folder, the NuGet packages, and a folder to unpack into.
    Dotnet,
    /// For a program of rustup, its toolchains and no more.
    Toolchain,
    /// The JDK that `JAVA_HOME` or `PATH` names.
    Jdk,
    /// The libraries that Maven and Gradle have fetched.
    JavaPackages,
    /// The Python packages of the user.
    PythonPackages,
    /// The settings of PHP, which name the extensions it loads.
    Php,
    /// The settings of git of the user, without the file of its credentials.
    GitSettings,
}

/// What a program may start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Starts {
    /// No other program.
    Nothing,
    /// Itself, its interpreter, its helpers and its toolchains.
    Listed,
    /// Any program that it may read, which includes those of the system.
    Readable,
}

/// The home folder that a program sees.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Home {
    /// An empty folder of its own.
    Empty,
    /// The user's, of which it can read only what it is granted.
    User,
}

/// The path of a refusal that costs nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum At {
    Path(&'static str),
    Ending(&'static str),
    Holding(&'static str),
}

impl At {
    pub fn matches(self, path: &str) -> bool {
        match self {
            At::Path(whole) => path == whole,
            At::Ending(end) => path.ends_with(end),
            At::Holding(part) => path.contains(part),
        }
    }
}

/// A refusal that a tool meets on a run and that costs no result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Harmless {
    /// The start of the operation, such as `file-write`, or `file-` for reading and writing.
    pub operation: &'static str,
    pub at: At,
    pub why: &'static str,
}

pub struct Profile {
    pub name: &'static str,
    pub tool: Option<Tool>,
    /// Why this is never wrapped.
    pub never: Option<&'static str>,
    /// Programs it starts, looked up on `PATH`.
    pub helpers: &'static [&'static str],
    pub needs: &'static [Needs],
    pub starts: Starts,
    pub home: Home,
    /// Variables of the host that pass into the sandbox, besides PATH, HOME, TERM, LANG and LC_*.
    pub env: &'static [&'static str],
    /// The program reads what chennai writes to it.
    pub input: bool,
    /// It is a Java runtime or built with GraalVM, and takes the temp folder from a property.
    pub java_temp: bool,
    /// It starts atom, which is told where the temp folder is, because a native program on macOS
    /// does not ask `TMPDIR`.
    pub starts_atom: bool,
    /// It opens a named semaphore on macOS and reads `/proc` on Linux when it is native.
    pub graal: bool,
    /// Whether the result is checked for refusals. Asking for them takes about half a second.
    pub check: bool,
    pub harmless: &'static [Harmless],
}

const NONE: Profile = Profile {
    name: "",
    tool: None,
    never: None,
    helpers: &[],
    needs: &[],
    starts: Starts::Listed,
    home: Home::Empty,
    env: &[],
    input: false,
    java_temp: false,
    starts_atom: false,
    graal: false,
    check: false,
    harmless: &[],
};

const fn harmless(operation: &'static str, at: At, why: &'static str) -> Harmless {
    Harmless { operation, at, why }
}

/// Programs ask for a terminal to draw progress on, and there is none to draw on.
const TERMINAL: Harmless = harmless("file-write", At::Path("/dev/tty"), "there is no terminal to write to");
/// macOS reads the text encoding of the user from here, and takes the usual one when it cannot.
const TEXT_ENCODING: Harmless = harmless("file-read", At::Ending("/.CFUserTextEncoding"), "the default encoding serves");
/// A Java runtime keeps its counters for `jps` in a folder that `TMPDIR` does not move.
const JAVA_COUNTERS: Harmless =
    harmless("file-", At::Holding("/hsperfdata_"), "only tools that watch a Java process read it");
/// Where Maven keeps the password of a repository. It is shown only when it names none.
const MAVEN_SETTINGS: Harmless =
    harmless("file-read", At::Ending("/.m2/settings.xml"), "it holds passwords, and the usual repository is read");
/// Without a network there is no name server to ask for.
const NAME_SERVERS: Harmless = harmless(
    "mach-lookup",
    At::Path("com.apple.SystemConfiguration.DNSConfiguration"),
    "there is no network to use it with",
);
/// cdxgen asks the package managers on `PATH` for their version. It does not install with them.
const PNPM_READ: Harmless = harmless("file-read", At::Ending("/pnpm"), "no package manager is used on the project");
const PNPM_START: Harmless = harmless("process-exec", At::Ending("/pnpm"), "no package manager is used on the project");

/// The developer tools of macOS keep where they found the compiler in the temp folder of the user, which
/// `TMPDIR` does not move, and find it again when they cannot.
const XCRUN_CACHE: Harmless = harmless("file-", At::Holding("/T/xcrun_db"), "the compiler is found again");

/// The developer tools of macOS ask these services about windows, disks and files, not about the build.
const XCODE: [Harmless; 4] = {
    const WHY: &str = "the compiler and the linker do not need it";
    [
        harmless("mach-lookup", At::Path("com.apple.CoreServices.coreservicesd"), WHY),
        harmless("mach-lookup", At::Path("com.apple.DiskArbitration.diskarbitrationd"), WHY),
        harmless("mach-lookup", At::Path("com.apple.distributed_notifications@Uv3"), WHY),
        harmless("mach-lookup", At::Path("com.apple.metadata.mds"), WHY),
    ]
};
/// Cargo looks whether it could add packages, and reads those that are there.
const CARGO_REGISTRY: Harmless =
    harmless("file-write", At::Ending("/.cargo/registry"), "there is no network to fetch packages from");

/// Cargo notes there when it last used a package.
const CARGO_JOURNAL: Harmless =
    harmless("file-write", At::Ending("/.cargo/.global-cache-journal"), "it only serves the cleaning of the cache");

/// blint's libraries open a listening socket when they are loaded.
const LISTENING: Harmless = harmless("network-bind", At::Path("*"), "there is no network to reach it from");

const COMMON: &[Harmless] = &[TERMINAL, TEXT_ENCODING, XCRUN_CACHE];
const JAVA: &[Harmless] = &[TERMINAL, TEXT_ENCODING, JAVA_COUNTERS, MAVEN_SETTINGS, XCRUN_CACHE];

pub const ALL: &[Profile] = &[
    Profile {
        name: "engine",
        tool: Some(Tool::Engine),
        helpers: &["java"],
        needs: &[Needs::Jdk],
        // Its launcher is a shell script, which uses the programs of the system.
        starts: Starts::Readable,
        env: &["JAVA_HOME", "JAVA_OPTS"],
        input: true,
        java_temp: true,
        ..NONE
    },
    Profile {
        name: "atom",
        tool: Some(Tool::Atom),
        helpers: &["node", "java", "astgen", "phpastgen", "rbastgen", "php", "ruby", "dotnet", "scalasem"],
        needs: &[Needs::Jdk, Needs::JavaPackages, Needs::PythonPackages, Needs::Php],
        // The parsers are chosen by the language, and some are shell scripts.
        starts: Starts::Readable,
        env: &["JAVA_HOME", "ATOM_JAVA_HOME", "ATOM_JVM_ARGS", "JAVA_OPTS", "ASTGEN_IGNORE_DIRS"],
        java_temp: true,
        graal: true,
        check: true,
        harmless: JAVA,
        ..NONE
    },
    Profile {
        name: "cdxgen",
        tool: Some(Tool::Cdxgen),
        helpers: &["node", "java", "dotnet", "atom", "astgen", "phpastgen", "rbastgen", "php", "ruby", "python3"],
        needs: &[Needs::Jdk, Needs::JavaPackages, Needs::PythonPackages, Needs::Dotnet, Needs::Php],
        // It chooses its programs by what it finds in the project.
        starts: Starts::Readable,
        env: &["JAVA_HOME", "ATOM_JAVA_HOME", "ATOM_CMD", "CDXGEN_PLUGINS_DIR"],
        starts_atom: true,
        graal: true,
        check: true,
        harmless: &[
            TERMINAL,
            TEXT_ENCODING,
            JAVA_COUNTERS,
            MAVEN_SETTINGS,
            XCRUN_CACHE,
            NAME_SERVERS,
            PNPM_READ,
            PNPM_START,
        ],
        ..NONE
    },
    Profile {
        name: "cdx-audit",
        tool: Some(Tool::CdxAudit),
        helpers: &["node"],
        check: true,
        harmless: &[TERMINAL, TEXT_ENCODING, NAME_SERVERS, PNPM_READ, PNPM_START],
        ..NONE
    },
    Profile {
        name: "dep-scan",
        tool: Some(Tool::Depscan),
        // cdx-audit looks at the cryptography, and atom at the memory safety.
        helpers: &["python3", "node", "java", "cdxgen", "cdx-audit", "atom", "edga", "astgen"],
        needs: &[Needs::Jdk, Needs::PythonPackages],
        starts: Starts::Readable,
        env: &["JAVA_HOME", "ATOM_JAVA_HOME", "ATOM_CMD", "CDXGEN_CMD", "CDX_AUDIT_CMD", "CDXGEN_PLUGINS_DIR"],
        starts_atom: true,
        graal: true,
        check: true,
        harmless: &[TERMINAL, TEXT_ENCODING, JAVA_COUNTERS, XCRUN_CACHE, NAME_SERVERS, PNPM_READ, PNPM_START],
        ..NONE
    },
    Profile {
        name: "dep-scan database",
        tool: Some(Tool::DepscanDatabase),
        never: Some(
            "it fetches the vulnerability database when you start a scan with the network; it is not given the project, \
             and starts in an empty folder",
        ),
        ..NONE
    },
    Profile {
        name: "golem",
        tool: Some(Tool::Golem),
        helpers: &["go"],
        needs: &[Needs::Go],
        // The Go toolchain starts its own tools, and a C compiler for packages that use C.
        starts: Starts::Readable,
        env: &["CGO_ENABLED", "GOOS", "GOARCH", "GOEXPERIMENT"],
        check: true,
        harmless: COMMON,
        ..NONE
    },
    Profile {
        name: "rusi",
        tool: Some(Tool::Rusi),
        helpers: &["cargo", "rustc", "rustup"],
        needs: &[Needs::Rust],
        check: true,
        harmless: COMMON,
        ..NONE
    },
    Profile {
        name: "rusi --allow-build",
        tool: Some(Tool::RusiBuild),
        helpers: &["cargo", "rustc", "rustup"],
        needs: &[Needs::Rust],
        // The compiler starts a linker, and build scripts are programs that it has just made.
        starts: Starts::Readable,
        check: true,
        harmless: &[TERMINAL, TEXT_ENCODING, XCRUN_CACHE, XCODE[0], XCODE[1], XCODE[2], XCODE[3], CARGO_REGISTRY, CARGO_JOURNAL],
        ..NONE
    },
    Profile {
        name: "kosi",
        tool: Some(Tool::Kosi),
        helpers: &["java"],
        needs: &[Needs::Jdk, Needs::JavaPackages],
        env: &["JAVA_HOME"],
        java_temp: true,
        graal: true,
        check: true,
        harmless: JAVA,
        ..NONE
    },
    Profile {
        name: "dosai",
        tool: Some(Tool::Dosai),
        helpers: &["dotnet"],
        needs: &[Needs::Dotnet],
        check: true,
        harmless: COMMON,
        ..NONE
    },
    Profile {
        name: "blint",
        tool: Some(Tool::Blint),
        check: true,
        harmless: &[TERMINAL, TEXT_ENCODING, LISTENING],
        ..NONE
    },
    Profile {
        name: "git",
        tool: Some(Tool::Git),
        helpers: &["git", "git-lfs"],
        needs: &[Needs::GitSettings],
        // Filters of the user are started through a shell.
        starts: Starts::Readable,
        home: Home::User,
        ..NONE
    },
    Profile { name: "rg", tool: Some(Tool::Ripgrep), starts: Starts::Nothing, ..NONE },
    Profile {
        name: "cargo",
        tool: Some(Tool::Cargo),
        helpers: &["cargo", "rustc", "rustup"],
        needs: &[Needs::Rust],
        check: true,
        harmless: COMMON,
        ..NONE
    },
    Profile {
        name: "rustup",
        tool: Some(Tool::Rustup),
        helpers: &["rustup"],
        needs: &[Needs::Rust],
        ..NONE
    },
    Profile { name: "parser", tool: Some(Tool::Parser), needs: &[Needs::Toolchain], input: true, ..NONE },
    Profile {
        name: "tests",
        tool: Some(Tool::Tests),
        // The command is the user's. It gets the usual toolchains, without their caches of packages
        // except those of Go and Rust, and no network.
        helpers: &["node", "npm", "python3", "go", "cargo", "rustc", "rustup", "java", "mvn", "gradle", "ruby", "php", "dotnet", "make"],
        needs: &[Needs::Go, Needs::Rust, Needs::Jdk, Needs::Php],
        starts: Starts::Readable,
        env: &["JAVA_HOME"],
        check: true,
        harmless: JAVA,
        ..NONE
    },
    Profile {
        name: "npm",
        tool: Some(Tool::Npm),
        never: Some(
            "`chennai setup` installs programs from the registry, which needs the network and write access to where \
             programs are installed; it runs no script of a package",
        ),
        ..NONE
    },
    Profile {
        name: "docker or podman",
        tool: Some(Tool::Container),
        never: Some("access to its socket is access to the machine, and `reproduce` isolates its containers itself"),
        ..NONE
    },
    Profile {
        name: "gh",
        tool: Some(Tool::GitHub),
        never: Some(
            "it talks to GitHub with your login, for a review of a pull request that you asked for; it runs no code of \
             the project",
        ),
        ..NONE
    },
];

pub fn profile(tool: Tool) -> &'static Profile {
    // A test checks that every tool is in the table.
    ALL.iter().find(|p| p.tool == Some(tool)).unwrap_or(&NONE)
}
