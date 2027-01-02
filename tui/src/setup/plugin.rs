//! The files of the coding-agent plugin, which are part of this program.

/// Each file with its name relative to the repository.
pub const FILES: &[(&str, &str)] = &include!(concat!(env!("OUT_DIR"), "/plugin_files.rs"));

const SKILLS: &str = "agent-plugin/skills/";
const REFERENCES: [(&str, &str); 4] = [
    ("reference/safety.md", "agent-plugin/reference/safety.md"),
    ("reference/proofs.md", "agent-plugin/reference/proofs.md"),
    ("reference/tools.md", "agent-plugin/reference/tools.md"),
    ("reference/fuzzing.md", "agent-plugin/reference/fuzzing.md"),
];

pub fn file(name: &str) -> &'static str {
    FILES.iter().find(|(n, _)| *n == name).map(|(_, text)| *text).expect("a file of the plugin")
}

/// The names of the skills.
pub fn skills() -> impl Iterator<Item = &'static str> {
    FILES.iter().filter_map(|(name, _)| name.strip_prefix(SKILLS)?.strip_suffix("/SKILL.md"))
}

/// The files of a skill that stands alone. In the plugin all skills share the reference pages, and an
/// agent that reads single skills gets them with each.
pub fn skill(name: &str) -> Vec<(&'static str, String)> {
    let text = file(&format!("{SKILLS}{name}/SKILL.md")).replace("../../reference/", "reference/");
    let pages = REFERENCES.iter().map(|(short, long)| (*short, file(long).to_string()));
    std::iter::once(("SKILL.md", text)).chain(pages).collect()
}

/// A skill as one text for an agent that has none of the files: the reference pages, then the steps.
pub fn as_prompt(name: &str) -> String {
    let text = file(&format!("{SKILLS}{name}/SKILL.md"));
    let steps = text.splitn(3, "---\n").last().unwrap_or(text);
    // The line that sends the reader to the pages goes, and a step that names one means the text.
    let steps: Vec<&str> = steps.lines().filter(|line| !line.starts_with("Read [../../reference/")).collect();
    let proofs = "[../../reference/proofs.md](../../reference/proofs.md)";
    let fuzzing = "[../../reference/fuzzing.md](../../reference/fuzzing.md)";
    let steps = steps.join("\n");
    let fuzzes = steps.contains("reference/fuzzing.md");
    let steps = steps.replace(proofs, "\"Prove a finding by running it\" above").replace(fuzzing, "\"Fuzzing with chennai\" below");
    // A page that only one skill needs is not sent with the others.
    let pages = REFERENCES.iter().filter(|(short, _)| fuzzes || *short != "reference/fuzzing.md");
    let pages: Vec<&str> = pages.map(|(_, long)| file(long).trim()).collect();
    format!("{}\n\n{}", steps.trim(), pages.join("\n\n"))
}
