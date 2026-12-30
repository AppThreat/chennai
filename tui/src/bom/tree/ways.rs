//! What brings a component into the project.

use super::{DependencyTree, Id};
use std::cmp::Reverse;
use std::collections::BinaryHeap;

/// The most ways that are told.
const MOST_WAYS: usize = 10;
/// How much is looked through for them. Components of a large project can be reached in more ways
/// than anyone could count.
const EFFORT: usize = 20_000;

/// How a component is related to the project.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Relation {
    /// It is the project, or a module of it.
    Project,
    /// The project depends on it.
    Direct,
    /// Something that the project depends on needs it, this many steps away.
    Transitive(usize),
    /// Relations are recorded, but none that lead from the project to it.
    Unreached,
    /// The SBOM has relations and does not name the project.
    NoProject,
    /// No relation of it is recorded, though others are.
    Alone,
    /// The SBOM records no relations at all.
    Unrecorded,
}

/// What brings a component in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Why {
    pub relation: Relation,
    /// That in a sentence.
    pub said: String,
    /// The ways to it, shortest first. Each begins at the top and ends with the component.
    pub ways: Vec<Vec<Id>>,
    /// Whether there are more ways than these.
    pub more: bool,
    /// What depends on it itself.
    pub needed_by: Vec<Id>,
}

impl DependencyTree {
    pub fn relation(&self, id: Id) -> Relation {
        if self.project[id] {
            return Relation::Project;
        }
        if !self.is_recorded() {
            return Relation::Unrecorded;
        }
        match self.reached[id] {
            None => Relation::Alone,
            Some(0) if self.above[id].iter().any(|&p| self.project[p]) => Relation::Direct,
            Some(0) => Relation::Transitive(self.depth[id]),
            Some(_) if self.project.contains(&true) => Relation::Unreached,
            Some(_) => Relation::NoProject,
        }
    }

    fn said(&self, id: Id, relation: Relation) -> String {
        match relation {
            Relation::Project => "This is the project that the SBOM describes, or a module of it.".into(),
            Relation::Direct => "Direct: the project itself depends on it.".into(),
            Relation::Transitive(steps) => {
                format!("Transitive: other components bring it in. The shortest way from the project has {steps} steps.")
            }
            Relation::Unreached => "The SBOM records no way from the project to it, so whether it is direct or \
                                    transitive is not known."
                .into(),
            Relation::NoProject => "The SBOM does not name the project that it describes, so whether it is direct or \
                                    transitive is not known."
                .into(),
            Relation::Alone if self.told[id] => {
                "No recorded relation: the SBOM says that it depends on nothing, and names nothing that depends on it."
                    .into()
            }
            Relation::Alone => {
                "No recorded relation: the SBOM says neither what it depends on nor what depends on it.".into()
            }
            Relation::Unrecorded => {
                "The SBOM records no dependencies, so what brings it in is not known.".into()
            }
        }
    }

    /// What brings `id` in.
    pub fn why(&self, id: Id) -> Why {
        let relation = self.relation(id);
        let (ways, more) = match relation {
            Relation::Project | Relation::Alone | Relation::Unrecorded => (Vec::new(), false),
            _ if self.above[id].is_empty() => (Vec::new(), false),
            _ => self.ways(id),
        };
        Why { relation, said: self.said(id, relation), ways, more, needed_by: self.above[id].clone() }
    }

    /// The shortest ways to `id` from what is at the top, and whether there are more. They are
    /// looked for from `id` upwards. How far each component is from the top is known, so the
    /// shortest is completed first.
    fn ways(&self, id: Id) -> (Vec<Vec<Id>>, bool) {
        // A step of a way: its component and the step below it.
        let mut steps: Vec<(Id, Option<usize>)> = vec![(id, None)];
        let mut open = BinaryHeap::from([Reverse((self.depth[id], 0, 0))]);
        let (mut ways, mut effort) = (Vec::new(), 0);
        while let Some(Reverse((_, at, length))) = open.pop() {
            let (here, _) = steps[at];
            // What is above the project does not bring anything into it.
            if self.under[here].is_none() && length > 0 {
                if ways.len() == MOST_WAYS {
                    return (ways, true);
                }
                let below = std::iter::successors(Some(at), |&at| steps[at].1);
                ways.push(below.map(|at| steps[at].0).collect());
                effort += length;
                continue;
            }
            for &parent in self.above[here].iter().filter(|&&p| self.reached[p] == self.reached[id]) {
                effort += 1;
                // A way in which every step comes nearer to the top meets nothing twice.
                let nearer = self.depth[id] == length + 1 + self.depth[parent];
                if !nearer {
                    effort += length;
                    if std::iter::successors(Some(at), |&at| steps[at].1).any(|at| steps[at].0 == parent) {
                        continue;
                    }
                }
                steps.push((parent, Some(at)));
                open.push(Reverse((length + 1 + self.depth[parent], steps.len() - 1, length + 1)));
            }
            if effort > EFFORT {
                return (ways, true);
            }
        }
        (ways, false)
    }

    /// A way as one line, from the top to the component.
    pub fn way_words(&self, way: &[Id]) -> String {
        way.iter().map(|&id| self.name(id)).collect::<Vec<_>>().join(" \u{2192} ")
    }

    /// The heading of the ways of `why`.
    pub fn ways_title(&self, why: &Why) -> String {
        let count = why.ways.len();
        let from = if self.is_from_project(why) { "from the project" } else { "from what nothing depends on" };
        match (count, why.more) {
            (1, false) => format!("1 way {from}:"),
            (_, false) => format!("{count} ways {from}:"),
            (_, true) => format!("The {count} shortest ways {from}, there may be others:"),
        }
    }

    fn is_from_project(&self, why: &Why) -> bool {
        why.ways.first().and_then(|w| w.first()).is_some_and(|&id| self.project[id])
    }
}
