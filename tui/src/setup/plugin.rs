//! The files of the coding-agent plugin, which are part of this program.

/// Each file with its name relative to the repository.
pub const FILES: &[(&str, &str)] = &include!(concat!(env!("OUT_DIR"), "/plugin_files.rs"));

const SKILLS: &str = "agent-plugin/skills/";
const REFERENCES: [(&str, &str); 3] = [
    ("reference/safety.md", "agent-plugin/reference/safety.md"),
    ("reference/proofs.md", "agent-plugin/reference/proofs.md"),
    ("reference/tools.md", "agent-plugin/reference/tools.md"),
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
    let steps: Vec<&str> = steps.lines().filter(|line| !line.contains("](../../reference/")).collect();
    let pages = REFERENCES.map(|(_, long)| file(long).trim());
    format!("{}\n\n{}", steps.join("\n").trim(), pages.join("\n\n"))
}
