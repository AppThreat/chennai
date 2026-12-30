//! What a start asks and says about the atom of a project, in the words that every interface shows.

use std::path::Path;

/// What can be opened, for whoever sees chennai for the first time.
pub const OPENS: [(&str, &str); 4] = [
    (
        "A source folder",
        "Java, Scala, JavaScript, TypeScript, Python, PHP, Ruby, C, C++, Rust, Go, Kotlin and .NET.",
    ),
    ("A package", "A jar, war, ear or aar file."),
    ("A program", "An executable, a library, an Android or iOS app or WebAssembly, with the report of blint beside it."),
    ("An atom", "A file that ends in .atom, which atom or chennai made of a project."),
];

/// What an atom is. It is told where a project has none.
pub const ATOM: &str = "An atom is a file with a map of the code: its functions, their calls and the ways that values take \
                        through them. chennai looks for findings in it.";

/// Why there is no session after the question for the atom was answered with no.
pub const DECLINED: &str = "This project is not analyzed, so nothing is known about its findings. chennai needs an atom of the \
                            code for that, and none was made.";

/// Whether a start ended because its question was answered with no, and not because something failed.
pub fn is_declined(why: &str) -> bool {
    why == DECLINED
}

/// The question before the atom of a source folder is made. It is written to `atom`.
pub(super) fn make_atom(source: &Path, atom: &Path) -> String {
    format!(
        "{} is not analyzed yet.\n\n\
         {ATOM} Two programs on this computer make it:\n\
         1. cdxgen lists the packages that the project uses.\n\
         2. atom reads the source code.\n\n\
         How long that takes depends on the size of the code. The atom is kept as {}.\n\n\
         Make the atom now?",
        source.display(),
        atom.display(),
    )
}

/// The question before the atom of a package, such as a jar, is made.
pub(super) fn make_atom_of_package(package: &Path) -> String {
    format!("{} is not analyzed yet.\n\n{ATOM}\n\nMake the atom of this package now?", package.display())
}

/// The question before the programs that make an atom are installed.
pub(super) fn install_tools(source: &Path) -> String {
    format!(
        "{} is not analyzed yet.\n\n\
         {ATOM} Two programs make it, cdxgen and atom, and neither is installed.\n\n\
         Install them now with npm?",
        source.display(),
    )
}
