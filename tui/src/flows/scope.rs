//! Which of the flows of a result a view shows, in words.

use super::decide::Work;
use crate::model::{CallTreeNode, Flow, FlowSet};
use crate::reviews::counted;
use crate::views::one_line;

/// Whether a view that can show several flows at once shows only the chosen one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Scope {
    One,
    #[default]
    All,
}

impl Scope {
    pub fn other(self) -> Self {
        match self {
            Scope::One => Scope::All,
            Scope::All => Scope::One,
        }
    }
}

/// How many flows there are to go through, and what is not among them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Listed {
    /// The chosen flow, from zero.
    pub at: usize,
    /// How many are listed.
    pub listed: usize,
    /// How many were read, of which switches can hide some.
    pub read: usize,
    /// How many the analyzer says that there are.
    pub total: usize,
    /// How many are not listed because a decision sets them aside.
    pub aside: usize,
    /// Whether the search stopped at a limit, so that there may be more than `total`.
    pub capped: bool,
}

impl Listed {
    pub fn new(set: &FlowSet, at: usize, listed: usize) -> Self {
        let read = set.flows.len();
        Listed { at, listed, read, total: usize::try_from(set.total).unwrap_or(0).max(read), aside: 0, capped: set.capped }
    }

    /// The same, with the flows that `work` leaves out counted by themselves.
    pub fn of_work(set: &FlowSet, at: usize, listed: usize, work: &Work) -> Self {
        let aside = if work.show_aside { 0 } else { work.count_aside() };
        Listed { aside, ..Self::new(set, at, listed) }
    }

    /// The place of the chosen flow, as in `Flow 3 of 41`.
    pub fn place(&self) -> String {
        format!("Flow {} of {}", (self.at + 1).min(self.listed), self.listed)
    }

    /// What a view of only this flow shows.
    pub fn one(&self, flow: &Flow) -> String {
        format!("{}: {} \u{2192} {}", self.place(), one_line(&flow.source), one_line(&flow.sink))
    }

    /// Which flow is chosen in a view of several: the one that is explained and that the commands are
    /// about. `through` is how many of the listed flows pass the chosen node.
    pub fn chosen(&self, flow: &Flow, through: usize) -> String {
        let mut out = format!("Chosen: {}", self.one(flow));
        out.extend(Self::through(through).map(|words| format!(", {words}")));
        out
    }

    /// That the chosen node leaves a choice of flows.
    pub fn through(count: usize) -> Option<String> {
        (count > 1).then(|| format!("one of {count} through this node"))
    }

    /// What a view of the listed flows shows.
    pub fn all(&self) -> String {
        match self.listed {
            1 => "The only listed flow".into(),
            count => format!("All {count} listed flows"),
        }
    }

    /// The number for the title of the list: `41`, `22 of 41`, or `22 of 41+` when there may be
    /// more.
    pub fn count(&self) -> String {
        let more = if self.capped { "+" } else { "" };
        match self.listed == self.total {
            true => format!("{}{more}", self.total),
            false => format!("{} of {}{more}", self.listed, self.total),
        }
    }

    /// What is not listed, and why.
    pub fn left_out(&self) -> Option<String> {
        let mut parts = Vec::new();
        if self.aside > 0 {
            parts.push(format!("{} set aside", self.aside));
        }
        if self.read > self.listed + self.aside {
            parts.push(format!("{} hidden", self.read - self.listed - self.aside));
        }
        if self.capped {
            parts.push(format!("the search stopped at a limit after {}", counted(self.total, "flow")));
        } else if self.total > self.read {
            parts.push(format!("{} of {} were read", self.read, counted(self.total, "flow")));
        }
        (!parts.is_empty()).then(|| parts.join(", "))
    }
}

/// How far the engine follows the calls of a method, and how many calls it lists.
const TREE_DEPTH: usize = 5;
const TREE_CALLS: usize = 300;

/// What a call tree covers. The method that it is of comes first in it and is not a call.
pub fn of_call_tree(tree: &[CallTreeNode]) -> String {
    let calls = tree.len().saturating_sub(1);
    let mut out = format!("{} below the method", counted(calls, "call"));
    if tree.iter().any(|n| n.depth >= TREE_DEPTH) {
        out.push_str(&format!(", followed {TREE_DEPTH} deep"));
    }
    if calls >= TREE_CALLS {
        out.push_str(&format!(", cut off at {TREE_CALLS}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_view_says_which_flows_it_shows_and_which_it_does_not() {
        let flow = Flow { source: "host\nname".into(), sink: "exec".into(), ..Default::default() };
        let mut set = FlowSet { total: 41, flows: vec![flow; 41], ..Default::default() };
        let all = Listed::new(&set, 2, 41);
        assert_eq!(all.one(&set.flows[2]), format!("Flow 3 of 41: {} \u{2192} exec", one_line("host\nname")));
        assert_eq!((all.all().as_str(), all.count().as_str(), all.left_out()), ("All 41 listed flows", "41", None));
        let chosen = format!("Chosen: {}", all.one(&set.flows[2]));
        assert_eq!((all.chosen(&set.flows[2], 1), all.chosen(&set.flows[2], 2)), (chosen.clone(), format!("{chosen}, one of 2 through this node")));
        let some = Listed::new(&set, 0, 22);
        assert_eq!((some.count().as_str(), some.left_out().as_deref()), ("22 of 41", Some("19 hidden")));
        (set.total, set.capped) = (200, true);
        let capped = Listed::new(&set, 0, 40);
        assert_eq!(capped.count(), "40 of 200+");
        assert_eq!(capped.left_out().unwrap(), "1 hidden, the search stopped at a limit after 200 flows");
        set.capped = false;
        assert_eq!(Listed::new(&set, 0, 41).left_out().unwrap(), "41 of 200 flows were read");
        assert_eq!(Listed::new(&set, 0, 1).all(), "The only listed flow");
    }

    #[test]
    fn a_call_tree_says_where_it_ends() {
        let node = |depth| CallTreeNode { depth, ..Default::default() };
        assert_eq!(of_call_tree(&[node(0), node(1)]), "1 call below the method");
        let tree: Vec<_> = (0..=TREE_CALLS).map(|i| node(i.min(TREE_DEPTH))).collect();
        assert_eq!(of_call_tree(&tree), "300 calls below the method, followed 5 deep, cut off at 300");
    }
}
