//! The report in the forms other tools read. All of them are local files; nothing is sent.

pub mod advisory;
pub mod html;
pub mod sarif;
pub mod vdr;

use super::finding::Severity;
use std::path::Path;

/// The component of the analyzed project, as its own SBOM describes it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RootComponent {
    pub bom_ref: Option<String>,
    pub component_type: String,
    pub group: Option<String>,
    pub name: String,
    pub version: Option<String>,
    pub purl: Option<String>,
}

/// The `metadata.component` of the first SBOM, by file name, in the first directory that has one.
pub fn root_component(directories: &[Option<&Path>]) -> Option<RootComponent> {
    for directory in directories.iter().flatten() {
        let mut store = crate::bom::find_existing_boms(directory);
        store.bom_files.sort_by(|a, b| a.path.cmp(&b.path));
        let found = store.bom_files.iter().find_map(|file| {
            let component = file.bom.metadata.as_ref()?.component.as_ref()?;
            Some(RootComponent {
                bom_ref: component.bom_ref.clone(),
                component_type: component.component_type.clone(),
                group: component.group.clone(),
                name: component.name.clone().filter(|n| !n.is_empty())?,
                version: component.version.clone(),
                purl: component.purl.clone(),
            })
        });
        if found.is_some() {
            return found;
        }
    }
    None
}

fn severity_name(severity: &Severity) -> &'static str {
    match severity {
        Severity::Critical => "critical",
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
        Severity::Info => "info",
    }
}

/// The number of a CWE identifier written as `CWE-89`, `cwe-89` or `89`.
fn cwe_number(cwe: &str) -> Option<u32> {
    let trimmed = cwe.trim();
    let digits = match trimmed.get(..4) {
        Some(prefix) if prefix.eq_ignore_ascii_case("cwe-") => &trimmed[4..],
        _ => trimmed,
    };
    digits.parse().ok().filter(|n| *n > 0)
}

#[cfg(test)]
pub(crate) mod tests;
