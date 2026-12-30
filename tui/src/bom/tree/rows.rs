//! The rows of the tree, for what is unfolded or for what a search found.

use super::{DependencyTree, Id};
use std::collections::HashSet;

/// What a row is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Item {
    Component(Id),
    /// The heading of the components without a recorded relation.
    Apart,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mark {
    /// Nothing is recorded below it.
    Leaf,
    Folded,
    Unfolded,
    /// It is unfolded in another place.
    Elsewhere,
    /// It is above itself.
    Circle,
}

impl Mark {
    /// What the mark means where it has to be said.
    pub fn note(self) -> &'static str {
        match self {
            Mark::Elsewhere => "shown elsewhere",
            Mark::Circle => "depends on itself, shown above",
            _ => "",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Row {
    pub item: Item,
    /// The component of the row above it in the tree.
    pub parent: Option<Id>,
    pub depth: usize,
    pub mark: Mark,
    /// Whether the search found it. Without a search nothing is.
    pub found: bool,
    /// Its place among the rows of the same parent, from 1, and how many they are.
    pub place: (usize, usize),
}

impl Row {
    /// Whether it is the row for the same thing in the same place.
    pub fn is(&self, other: &Row) -> bool {
        (self.item, self.parent) == (other.item, other.parent)
    }
}

/// What a search found, and the components on the ways to it.
#[derive(Debug, Default)]
pub(super) struct Found {
    found: Vec<bool>,
    way: Vec<bool>,
}

impl DependencyTree {
    fn mark(&self, id: Id, parent: Option<Id>) -> Mark {
        match parent {
            _ if self.under[id] == parent => match self.below[id].is_empty() {
                true => Mark::Leaf,
                false => Mark::Folded,
            },
            Some(parent) if self.holds(id, parent) => Mark::Circle,
            _ if self.below[id].is_empty() => Mark::Leaf,
            _ => Mark::Elsewhere,
        }
    }

    /// The ways to everything that is `found`, by each component that depends on it.
    pub(super) fn ways_to(&self, found: Vec<bool>) -> Found {
        let mut way = vec![false; found.len()];
        for id in (0..found.len()).filter(|&id| found[id]) {
            let parents = self.above[id].iter().copied().filter(|&p| !self.holds(id, p));
            for start in self.under[id].into_iter().chain(parents) {
                let mut next = Some(start);
                while let Some(id) = next.filter(|&id| !way[id]) {
                    way[id] = true;
                    next = self.under[id];
                }
            }
        }
        Found { found, way }
    }

    /// The rows with what is in `open` unfolded. With a search they are what it found and the ways
    /// to it.
    pub(super) fn rows(&self, open: &HashSet<Item>, search: Option<&Found>) -> Vec<Row> {
        let is_found = |id: Id| search.is_some_and(|s| s.found[id]);
        let shown = |id: Id, parent: Option<Id>| {
            let Some(search) = search else { return true };
            if parent.is_some_and(|p| open.contains(&Item::Component(p))) {
                return true;
            }
            match self.under[id] == parent {
                true => search.found[id] || search.way[id],
                false => search.found[id] && self.mark(id, parent) != Mark::Circle,
            }
        };
        let mut rows = Vec::new();
        let mut waiting: Vec<Row> = Vec::new();
        let add = |waiting: &mut Vec<Row>, ids: &[Id], parent: Option<Id>, depth: usize| {
            let ids: Vec<Id> = ids.iter().copied().filter(|&id| shown(id, parent)).collect();
            for (at, &id) in ids.iter().enumerate().rev() {
                let mut mark = self.mark(id, parent);
                let unfolded = open.contains(&Item::Component(id)) || search.is_some_and(|s| s.way[id]);
                if mark == Mark::Folded && unfolded {
                    mark = Mark::Unfolded;
                }
                let place = (at + 1, ids.len());
                waiting.push(Row { item: Item::Component(id), parent, depth, mark, found: is_found(id), place });
            }
        };
        add(&mut waiting, &self.tops, None, 0);
        while let Some(row) = waiting.pop() {
            rows.push(row);
            if let (Mark::Unfolded, Item::Component(id)) = (row.mark, row.item) {
                add(&mut waiting, &self.below[id], Some(id), row.depth + 1);
            }
        }
        let apart: Vec<Id> = self.apart.iter().copied().filter(|&id| search.is_none() || is_found(id)).collect();
        if !apart.is_empty() {
            let unfolded = search.is_some() || open.contains(&Item::Apart);
            let mark = if unfolded { Mark::Unfolded } else { Mark::Folded };
            rows.push(Row { item: Item::Apart, parent: None, depth: 0, mark, found: false, place: (1, 1) });
            rows.extend(apart.iter().enumerate().filter(|_| unfolded).map(|(at, &id)| Row {
                item: Item::Component(id),
                parent: None,
                depth: 1,
                mark: Mark::Leaf,
                found: is_found(id),
                place: (at + 1, apart.len()),
            }));
        }
        rows
    }

    /// How many components have no recorded relation.
    pub fn apart_count(&self) -> usize {
        self.apart.len()
    }

    /// The words of a row: its name, its version, and what else has to be said about it.
    pub fn words(&self, row: &Row) -> (String, String, String) {
        let Item::Component(id) = row.item else {
            return ("No recorded relation".into(), self.apart.len().to_string(), String::new());
        };
        let package = self.package(id);
        let mut notes = Vec::new();
        if self.is_bare(id) {
            notes.push("not among the components".to_string());
        }
        match package.vulnerabilities.len() {
            0 => {}
            1 => notes.push("1 vulnerability".into()),
            n => notes.push(format!("{n} vulnerabilities")),
        }
        if !row.mark.note().is_empty() {
            notes.push(row.mark.note().into());
        }
        (package.full_name(), package.version.clone(), notes.join(", "))
    }
}
