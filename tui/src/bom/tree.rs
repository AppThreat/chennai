//! What depends on what, as the `dependencies` of the SBOMs record it.
//!
//! The components are joined once into an index, so that the rows of an interface, the ways to a
//! component and its neighbours are found without going through the SBOM again. Each component is
//! unfolded in one place only, the one nearest to the project. Elsewhere its row leads to that
//! place, so the rows are never more than the recorded relations and the components together, also
//! where the relations go round in a circle.

mod rows;
mod view;
mod ways;

pub use rows::{Item, Mark, Row};
pub use view::{MOST_ROWS, TreeView};
pub use ways::{Relation, Why};

use super::rows::{Package, packages, safe};
use super::schema::{Component, Service};
use super::store::{BomStore, ComponentRow};
use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::sync::Arc;

/// A component, by its place in the index. Those of [`packages`] come first, in their order.
pub type Id = usize;

/// The dependencies of a project.
#[derive(Debug, Default)]
pub struct DependencyTree {
    packages: Arc<Vec<Package>>,
    /// What is no component of the list: the project itself, parts of components, services, and
    /// what only a reference names.
    others: Vec<Other>,
    /// What each depends on and what depends on it, by name.
    below: Vec<Vec<Id>>,
    above: Vec<Vec<Id>>,
    /// Whether the SBOM says what it depends on, which can be nothing.
    told: Vec<bool>,
    /// Whether it is the project that an SBOM describes, or a module of it.
    project: Vec<bool>,
    /// What stands at the top: the project, then what nothing depends on, then one component of
    /// each circle that nothing else leads into.
    tops: Vec<Id>,
    /// The components without any relation.
    apart: Vec<Id>,
    /// The component under which each is unfolded.
    under: Vec<Option<Id>>,
    /// How many steps each is from its top.
    depth: Vec<usize>,
    /// Which search from the top reached it: 0 from the project, 1 from what nothing depends on.
    reached: Vec<Option<usize>>,
    /// The components in the order in which they were reached, nearest first.
    order: Vec<Id>,
    /// When a walk through the unfolded places enters and leaves each one.
    span: Vec<(usize, usize)>,
}

#[derive(Debug)]
struct Other {
    package: Package,
    /// Whether nothing but its reference is known.
    bare: bool,
}

/// Percent-encoded text as it is meant, for example `@babel` for `%40babel`.
fn decoded(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let byte = (bytes[i] == b'%').then(|| text.get(i + 1..i + 3)).flatten();
        match byte.and_then(|hex| u8::from_str_radix(hex, 16).ok()) {
            Some(byte) => {
                out.push(byte);
                i += 3;
            }
            None => {
                out.push(bytes[i]);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// What a reference to no component says about it. A purl names a package and its version.
fn named(reference: &str) -> Package {
    let mut package = Package { name: safe(Some(reference), 200), ..Default::default() };
    if let Some(rest) = reference.strip_prefix("pkg:") {
        let path = decoded(rest.split(['?', '#']).next().unwrap_or(rest));
        let (name, version) = match path.rfind('@') {
            Some(at) if at > path.rfind('/').unwrap_or(0) + 1 => (&path[..at], &path[at + 1..]),
            _ => (path.as_str(), ""),
        };
        let name = name.split_once('/').map_or(name, |(_, name)| name);
        if !name.is_empty() {
            package.name = safe(Some(name), 200);
            package.version = safe(Some(version), 80);
        }
        package.purl = safe(Some(reference), 500);
    }
    package
}

/// The components and references of the SBOMs while they are joined.
#[derive(Default)]
struct Joined {
    others: Vec<Other>,
    /// Where the list of components ends.
    listed: usize,
    known: HashMap<String, Id>,
    project: Vec<Id>,
    /// Parts of the project, which stand at the top unless something depends on them.
    modules: Vec<Id>,
    below: Vec<Vec<Id>>,
    told: Vec<bool>,
}

impl Joined {
    fn add(&mut self, key: String, make: impl FnOnce() -> Other) -> Id {
        if let Some(&id) = self.known.get(&key) {
            return id;
        }
        let id = self.listed + self.others.len();
        self.others.push(make());
        self.known.insert(key, id);
        id
    }

    /// A component that may be none of the list.
    fn component(&mut self, component: &Component) -> Id {
        let row = ComponentRow { component: Component { components: None, ..component.clone() } };
        self.add(row.identity(), || {
            let alone = BomStore { components: vec![row], ..BomStore::new() };
            Other { package: packages(&alone).pop().unwrap_or_default(), bare: false }
        })
    }

    fn service(&mut self, service: &Service) -> Option<Id> {
        let reference = service.bom_ref.as_ref()?;
        Some(self.add(format!("service:{reference}"), || {
            let package = Package {
                name: safe(service.name.as_deref().or(Some(reference)), 200),
                group: safe(service.group.as_deref(), 200),
                version: safe(service.version.as_deref(), 80),
                kind: "service".into(),
                description: safe(service.description.as_deref(), 600),
                ..Default::default()
            };
            Other { package, bare: false }
        }))
    }
}

/// The names of one SBOM for its components: references first, and purls where a reference is
/// written as one.
#[derive(Default)]
struct References {
    by_ref: HashMap<String, Id>,
    by_purl: HashMap<String, Id>,
}

impl References {
    fn note(&mut self, component: &Component, id: Id) {
        if let Some(reference) = &component.bom_ref {
            self.by_ref.entry(reference.clone()).or_insert(id);
        }
        if let Some(purl) = &component.purl {
            self.by_purl.entry(decoded(purl)).or_insert(id);
        }
    }

    fn find(&self, reference: &str) -> Option<Id> {
        self.by_ref.get(reference).or_else(|| self.by_purl.get(&decoded(reference))).copied()
    }
}

/// Every component inside `component`, at any depth.
fn parts(component: &Component) -> Vec<&Component> {
    let mut out: Vec<&Component> = Vec::new();
    let mut open: Vec<&Component> = component.components.iter().flatten().collect();
    while let Some(part) = open.pop() {
        out.push(part);
        open.extend(part.components.iter().flatten());
    }
    out
}

impl DependencyTree {
    /// Join the relations of `store`, whose packages are `packages`.
    pub fn new(store: &BomStore, packages: Arc<Vec<Package>>) -> DependencyTree {
        let mut joined = Joined { listed: packages.len(), ..Default::default() };
        for (id, row) in store.components.iter().enumerate() {
            joined.known.entry(row.identity()).or_insert(id);
        }
        // The components of one SBOM are listed as they come. Those of several are merged.
        let merged = store.bom_files.len() > 1;
        let mut names: Vec<References> = Vec::new();
        for file in &store.bom_files {
            let mut refs = References::default();
            for (at, component) in file.bom.components.iter().flatten().enumerate() {
                let id = match merged {
                    false if at < packages.len() => at,
                    _ => joined.component(component),
                };
                refs.note(component, id);
                for part in parts(component) {
                    let id = joined.component(part);
                    refs.note(part, id);
                }
            }
            if let Some(project) = file.bom.metadata.as_ref().and_then(|m| m.component.as_ref()) {
                let id = joined.component(project);
                refs.note(project, id);
                joined.project.push(id);
                for part in parts(project) {
                    let id = joined.component(part);
                    refs.note(part, id);
                    joined.modules.push(id);
                }
            }
            for service in file.bom.services.iter().flatten() {
                if let (Some(id), Some(reference)) = (joined.service(service), &service.bom_ref) {
                    refs.by_ref.entry(reference.clone()).or_insert(id);
                }
            }
            names.push(refs);
        }
        for (at, file) in store.bom_files.iter().enumerate() {
            let resolve = |joined: &mut Joined, reference: &str| {
                // A reference is of its own SBOM before it is of another one.
                let elsewhere = || names.iter().find_map(|n| n.find(reference));
                names[at].find(reference).or_else(elsewhere).unwrap_or_else(|| {
                    joined.add(format!("ref:{reference}"), || Other { package: named(reference), bare: true })
                })
            };
            for entry in file.bom.dependencies.iter().flatten() {
                let id = resolve(&mut joined, &entry.ref_field);
                let below: Vec<Id> =
                    entry.depends_on.iter().flatten().map(|r| resolve(&mut joined, r)).filter(|b| *b != id).collect();
                let size = joined.below.len().max(id + 1);
                joined.below.resize(size, Vec::new());
                joined.told.resize(size, false);
                joined.below[id].extend(below);
                joined.told[id] = true;
            }
        }
        DependencyTree::of(joined, packages)
    }

    fn of(joined: Joined, packages: Arc<Vec<Package>>) -> DependencyTree {
        let Joined { others, project, modules, mut below, mut told, .. } = joined;
        let size = packages.len() + others.len();
        below.resize(size, Vec::new());
        told.resize(size, false);
        let mut tree = DependencyTree {
            packages,
            others,
            above: vec![Vec::new(); size],
            told,
            project: vec![false; size],
            under: vec![None; size],
            depth: vec![0; size],
            reached: vec![None; size],
            span: vec![(0, 0); size],
            ..Default::default()
        };
        // The place of each in the order of the names, which orders everything that is listed.
        let mut by_name: Vec<Id> = (0..size).collect();
        by_name.sort_by_cached_key(|&id| {
            let package = tree.package(id);
            (package.full_name().to_lowercase(), package.version.clone(), id)
        });
        let mut place = vec![0; size];
        for (at, &id) in by_name.iter().enumerate() {
            place[id] = at;
        }
        for list in &mut below {
            list.sort_by_key(|&id| place[id]);
            list.dedup();
        }
        // Gone through by name, so that what is above is by name too.
        for &id in &by_name {
            for &child in &below[id] {
                tree.above[child].push(id);
            }
        }
        tree.below = below;

        let modules = modules.into_iter().filter(|&id| tree.above[id].is_empty()).collect::<Vec<_>>();
        let mut first: Vec<Id> = Vec::new();
        for id in project.into_iter().chain(modules) {
            if !std::mem::replace(&mut tree.project[id], true) {
                first.push(id);
            }
        }
        tree.reach(first, 0);
        let next = by_name.iter().copied().filter(|&id| {
            tree.reached[id].is_none() && tree.above[id].is_empty() && !tree.below[id].is_empty()
        });
        let next = next.collect();
        tree.reach(next, 1);
        let mut turn = 2;
        for &id in &by_name {
            if tree.reached[id].is_some() {
                continue;
            }
            if tree.above[id].is_empty() {
                tree.apart.push(id);
            } else {
                tree.reach(vec![id], turn);
                turn += 1;
            }
        }
        tree.walk();
        tree
    }

    /// Reach everything below `tops` that was not reached yet, nearest first.
    fn reach(&mut self, tops: Vec<Id>, turn: usize) {
        for &id in &tops {
            self.reached[id] = Some(turn);
        }
        let mut next: VecDeque<Id> = tops.iter().copied().collect();
        self.tops.extend(tops);
        while let Some(id) = next.pop_front() {
            self.order.push(id);
            for at in 0..self.below[id].len() {
                let child = self.below[id][at];
                if self.reached[child].is_none() {
                    self.reached[child] = Some(turn);
                    self.under[child] = Some(id);
                    self.depth[child] = self.depth[id] + 1;
                    next.push_back(child);
                }
            }
        }
    }

    /// Note when a walk enters and leaves each place, by which it is known what is above what.
    fn walk(&mut self) {
        let mut time = 0;
        let mut open: Vec<(Id, usize)> = Vec::new();
        for top in self.tops.clone() {
            open.push((top, 0));
            while let Some((id, at)) = open.last_mut() {
                let id = *id;
                if *at == 0 {
                    time += 1;
                    self.span[id].0 = time;
                }
                let child = self.below[id].get(*at).copied();
                *at += 1;
                match child {
                    Some(child) if self.under[child] == Some(id) => open.push((child, 0)),
                    Some(_) => {}
                    None => {
                        time += 1;
                        self.span[id].1 = time;
                        open.pop();
                    }
                }
            }
        }
    }

    /// Whether `id` is `under`, or is above the place where it is unfolded.
    fn holds(&self, id: Id, under: Id) -> bool {
        self.span[id].0 <= self.span[under].0 && self.span[under].1 <= self.span[id].1
    }

    /// Whether the SBOMs record any dependency.
    pub fn is_recorded(&self) -> bool {
        self.below.iter().any(|b| !b.is_empty())
    }

    /// The place of `id` in the list of components, unless it is none of them.
    pub fn listed(&self, id: Id) -> Option<usize> {
        (id < self.packages.len()).then_some(id)
    }

    /// What is known of a component.
    pub fn package(&self, id: Id) -> &Package {
        match self.packages.get(id) {
            Some(package) => package,
            None => &self.others[id - self.packages.len()].package,
        }
    }

    /// The name of a component with its version.
    pub fn name(&self, id: Id) -> String {
        let package = self.package(id);
        format!("{} {}", package.full_name(), package.version).trim_end().to_string()
    }

    /// Whether nothing is known of it but that something refers to it.
    pub fn is_bare(&self, id: Id) -> bool {
        id >= self.packages.len() && self.others[id - self.packages.len()].bare
    }

    pub fn is_project(&self, id: Id) -> bool {
        self.project[id]
    }

    /// What `id` depends on.
    pub fn needs(&self, id: Id) -> &[Id] {
        &self.below[id]
    }

    /// Which components match a search: those of the list that `listed` names, and others that
    /// have every word of `query`.
    pub fn matching(&self, listed: &[usize], query: &str) -> Vec<bool> {
        let words: Vec<String> = query.to_lowercase().split_whitespace().map(String::from).collect();
        let mut found = vec![false; self.below.len()];
        for &id in listed {
            found[id] = true;
        }
        for (at, other) in self.others.iter().enumerate() {
            let package = &other.package;
            let text = format!("{} {} {} {}", package.full_name(), package.version, package.kind, package.purl);
            let text = text.to_lowercase();
            found[self.packages.len() + at] = words.iter().all(|w| text.contains(w));
        }
        found
    }
}

/// Said where there is no tree.
pub const NOT_RECORDED: &str = "The SBOM records no dependencies";

/// Why there is no tree and how to get one, in paragraphs. `reports` is the folder that chennai
/// reads SBOMs from.
pub fn how_to_record(source: Option<&str>, reports: &Path) -> [String; 2] {
    let quoted = |path: &str| match path.contains(char::is_whitespace) {
        true => format!("\"{path}\""),
        false => path.to_string(),
    };
    let output = quoted(&reports.join("sbom-tree.cdx.json").to_string_lossy());
    [
        "It lists the components but not which of them depends on which. cdxgen records that for packages that it can \
         resolve, from a lock file or from what is installed. chennai lets it install nothing."
            .into(),
        safe(
            Some(&format!(
                "To get a tree, add a lock file or install the packages of the project, run cdxgen -o {output} {} and \
                 open the project again. Run by hand, cdxgen may install packages, which can run their scripts.",
                quoted(source.unwrap_or("."))
            )),
            2000,
        ),
    ]
}

#[cfg(test)]
mod tests;
