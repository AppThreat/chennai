//! The packages of the BOM as an interface lists them, with what the BOM and the analyzers know
//! about each. Every string is made safe to show.

use super::store::BomStore;
use super::uses::Use;
use crate::agent::markdown::{clip, visible};
use crate::bom::schema::{Component, Vulnerability};
use std::collections::HashMap;
use std::path::Path;

/// Larger slices are not read.
const MAX_SLICE: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Vulnerable {
    pub id: String,
    pub severity: String,
    pub description: String,
    pub recommendation: String,
}

/// One component of the BOM.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Package {
    pub name: String,
    pub group: String,
    pub version: String,
    pub kind: String,
    pub purl: String,
    pub scope: String,
    pub description: String,
    pub licenses: Vec<String>,
    /// Each hash with its algorithm.
    pub hashes: Vec<(String, String)>,
    /// The files that declare it, or that it was found in.
    pub declared: Vec<String>,
    pub vulnerabilities: Vec<Vulnerable>,
}

pub(super) fn safe(text: Option<&str>, most: usize) -> String {
    clip(&visible(text.unwrap_or_default()).replace(['\n', '\t'], " "), most)
}

fn licenses(component: &Component) -> Vec<String> {
    let mut out: Vec<String> = component
        .licenses
        .iter()
        .flatten()
        .filter_map(|c| {
            let license = c.license.as_ref();
            c.expression.as_deref().or(license.and_then(|l| l.id.as_deref())).or(license.and_then(|l| l.name.as_deref()))
        })
        .map(|l| safe(Some(l), 120))
        .collect();
    out.dedup();
    out
}

fn declared(component: &Component) -> Vec<String> {
    let occurrences = component.evidence.iter().flat_map(|e| e.occurrences.iter().flatten());
    let places = occurrences.filter_map(|o| o.location.as_deref());
    let properties = component.properties.iter().flatten().filter(|p| p.name.as_deref() == Some("internal:SrcFile"));
    let mut out: Vec<String> =
        places.chain(properties.filter_map(|p| p.value.as_deref())).map(|p| safe(Some(p), 300)).collect();
    out.sort();
    out.dedup();
    out
}

fn vulnerable(v: &Vulnerability) -> Vulnerable {
    let rating = v.ratings.iter().flatten().find_map(|r| r.severity.as_deref());
    Vulnerable {
        id: safe(v.id.as_deref(), 80),
        severity: safe(rating, 20),
        description: safe(v.description.as_deref().or(v.detail.as_deref()), 500),
        recommendation: safe(v.recommendation.as_deref(), 300),
    }
}

/// The components of the BOM, in its order.
pub fn packages(store: &BomStore) -> Vec<Package> {
    // What a vulnerability affects is named by the reference of a component.
    let mut affected: HashMap<&str, Vec<&Vulnerability>> = HashMap::new();
    for vulnerability in store.bom_files.iter().flat_map(|f| f.bom.vulnerabilities.iter().flatten()) {
        for affects in vulnerability.affects.iter().flatten() {
            affected.entry(&affects.ref_field).or_default().push(vulnerability);
        }
    }
    store
        .components
        .iter()
        .map(|row| {
            let component = &row.component;
            let reference = component.bom_ref.as_deref().or(component.purl.as_deref()).unwrap_or_default();
            let version = row.version_display();
            Package {
                name: safe(component.name.as_deref(), 200),
                group: safe(component.group.as_deref(), 200),
                version: safe(Some(if version == "-" { "" } else { version }), 80),
                kind: safe(Some(&component.component_type), 40),
                purl: safe(component.purl.as_deref(), 500),
                scope: safe(component.scope.as_deref(), 40),
                description: safe(component.description.as_deref(), 600),
                licenses: licenses(component),
                hashes: component
                    .hashes
                    .iter()
                    .flatten()
                    .filter_map(|h| Some((safe(h.alg.as_deref(), 20), safe(Some(h.content.as_deref()?), 200))))
                    .collect(),
                declared: declared(component),
                vulnerabilities: affected.get(reference).into_iter().flatten().map(|v| vulnerable(v)).collect(),
            }
        })
        .collect()
}

impl Package {
    /// The name with its group, as the ecosystem writes it.
    pub fn full_name(&self) -> String {
        if self.group.is_empty() || self.name.starts_with(&self.group) {
            return self.name.clone();
        }
        let between = if self.purl.starts_with("pkg:maven/") { ':' } else { '/' };
        format!("{}{between}{}", self.group, self.name)
    }

    /// Whether this use in the code is of this package.
    fn is_used_by(&self, used: &Use) -> bool {
        if used.purl.is_some() {
            return !self.purl.is_empty() && used.is_of(&self.purl);
        }
        // Without a purl the module says which package it is, as far as their names agree.
        let name = match self.full_name() {
            name if self.purl.starts_with("pkg:maven/") => name.replace(':', "."),
            name => name,
        };
        !name.is_empty() && used.is_of(&name)
    }

    /// Where the code uses the package, out of `uses`.
    pub fn used_in<'a>(&self, uses: &'a [Use]) -> Vec<&'a Use> {
        uses.iter().filter(|u| !u.builtin && self.is_used_by(u)).collect()
    }
}

/// The uses of packages that the analyzers listed in the reports directory, from each
/// `callsites.slices.json` of it. None when there is no such list, which says nothing about use.
pub fn listed_uses(reports: &Path) -> Option<Vec<Use>> {
    #[derive(serde::Deserialize)]
    struct Slice {
        callsites: Vec<Use>,
    }
    let mut names: Vec<_> = std::fs::read_dir(reports)
        .ok()?
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with("callsites.slices.json"))
        // A link could name any file of the computer.
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()) && e.metadata().is_ok_and(|m| m.len() <= MAX_SLICE))
        .map(|e| e.path())
        .collect();
    names.sort();
    let mut uses = None;
    for name in names {
        let slice = std::fs::read_to_string(name).ok().and_then(|t| serde_json::from_str::<Slice>(&t).ok());
        if let Some(slice) = slice {
            uses.get_or_insert_with(Vec::new).extend(slice.callsites);
        }
    }
    uses
}

/// What the list of packages is sorted by.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Column {
    #[default]
    Name,
    Version,
    License,
    Kind,
    Vulnerabilities,
}

/// The packages that have every word of `query`, sorted, as indexes into `packages`.
pub fn listed(packages: &[Package], query: &str, column: Column, descending: bool) -> Vec<usize> {
    let words: Vec<String> = query.to_lowercase().split_whitespace().map(String::from).collect();
    let mut out: Vec<usize> = (0..packages.len())
        .filter(|&i| {
            let p = &packages[i];
            let text = format!(
                "{} {} {} {} {} {}",
                p.full_name(),
                p.version,
                p.kind,
                p.purl,
                p.licenses.join(" "),
                p.vulnerabilities.iter().map(|v| v.id.as_str()).collect::<Vec<_>>().join(" ")
            )
            .to_lowercase();
            words.iter().all(|w| text.contains(w))
        })
        .collect();
    out.sort_by_cached_key(|&i| {
        let p = &packages[i];
        let name = p.full_name().to_lowercase();
        let first = match column {
            Column::Name => String::new(),
            Column::Version => p.version.to_lowercase(),
            Column::License => p.licenses.join(" ").to_lowercase(),
            Column::Kind => p.kind.clone(),
            Column::Vulnerabilities => format!("{:08}", p.vulnerabilities.len()),
        };
        (first, name)
    });
    if descending {
        out.reverse();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOM: &str = r#"{"bomFormat":"CycloneDX","components":[
        {"type":"library","group":"com.alibaba","name":"fastjson","version":"1.2.24","bom-ref":"a",
         "purl":"pkg:maven/com.alibaba/fastjson@1.2.24?type=jar","licenses":[{"license":{"id":"Apache-2.0"}}],
         "hashes":[{"alg":"SHA-1","content":"abc"}],"evidence":{"occurrences":[{"location":"pom.xml"}]},
         "properties":[{"name":"internal:SrcFile","value":"pom.xml"}]},
        {"type":"library","name":"lodash","version":"4.0.0","bom-ref":"b","purl":"pkg:npm/lodash@4.0.0",
         "description":"a\u001b[31m\u202eb"}],
      "vulnerabilities":[{"id":"CVE-1","ratings":[{"severity":"high"}],"affects":[{"ref":"a"}]}]}"#;

    fn some() -> (tempfile::TempDir, Vec<Package>) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("sbom-x.cdx.json"), BOM).unwrap();
        let mut store = BomStore::new();
        store.load_path(&dir.path().join("sbom-x.cdx.json")).unwrap();
        (dir, packages(&store))
    }

    #[test]
    fn a_package_has_its_licences_hashes_places_and_vulnerabilities_made_safe() {
        let (_dir, packages) = some();
        let json = packages.iter().find(|p| p.name == "fastjson").unwrap();
        assert_eq!(json.full_name(), "com.alibaba:fastjson");
        assert_eq!(json.licenses, ["Apache-2.0"]);
        assert_eq!(json.hashes, [("SHA-1".to_string(), "abc".to_string())]);
        assert_eq!(json.declared, ["pom.xml"]);
        assert_eq!((json.vulnerabilities[0].id.as_str(), json.vulnerabilities[0].severity.as_str()), ("CVE-1", "high"));
        let lodash = packages.iter().find(|p| p.name == "lodash").unwrap();
        assert_eq!(lodash.description, "a[31mU+202Eb");
    }

    #[test]
    fn packages_are_searched_and_sorted() {
        let (_dir, packages) = some();
        let names = |q, c, d| listed(&packages, q, c, d).into_iter().map(|i| packages[i].name.clone()).collect::<Vec<_>>();
        assert_eq!(names("", Column::Name, false), ["fastjson", "lodash"]);
        assert_eq!(names("", Column::Vulnerabilities, true), ["fastjson", "lodash"]);
        assert_eq!(names("", Column::Version, true), ["lodash", "fastjson"]);
        assert_eq!(names("cve-1 apache", Column::Name, false), ["fastjson"]);
    }

    #[test]
    fn uses_are_found_by_purl_or_by_the_name_of_the_module() {
        let (dir, packages) = some();
        assert!(listed_uses(dir.path()).is_none(), "no list says nothing");
        let slice = r#"{"callsites":[
            {"file":"A.java","line":2,"module":"com.alibaba.fastjson.JSON","path":"parse"},
            {"file":"a.js","line":3,"module":"lodash","purl":"pkg:npm/lodash@4.0.0"},
            {"file":"b.js","line":4,"module":"lodashed"}]}"#;
        std::fs::write(dir.path().join("java-callsites.slices.json"), slice).unwrap();
        let uses = listed_uses(dir.path()).unwrap();
        let files = |name: &str| {
            packages.iter().find(|p| p.name == name).unwrap().used_in(&uses).iter().map(|u| u.file.clone()).collect::<Vec<_>>()
        };
        assert_eq!(files("fastjson"), ["A.java"]);
        assert_eq!(files("lodash"), ["a.js"]);
    }
}
