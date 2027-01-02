//! The keys of the window, as the list that `?` opens shows them. A test holds the table and what
//! the keys do together.

use crate::state::{Section, command_key, section_key};

/// One line of the list.
pub struct Line {
    /// Where the keys work; without one, everywhere.
    pub section: Option<Section>,
    /// Whether they work while a round of triage is on the Findings page.
    pub triage: bool,
    /// The keys as they are written. `mod+` is the command key of the system.
    shown: &'static str,
    pub what: &'static str,
    /// The names of the keys of the line, as [`name`] gives them.
    pub keys: &'static [&'static str],
}

impl Line {
    pub fn shown(&self) -> String {
        let words = self.shown.split(' ').map(|w| match (w.strip_prefix("mod+"), w.strip_prefix("section+")) {
            (Some(key), _) => command_key(key),
            (_, Some(number)) => section_key(number.parse().unwrap_or(1)),
            _ => w.to_string(),
        });
        words.collect::<Vec<_>>().join(" ")
    }
}

const fn line(section: Option<Section>, shown: &'static str, what: &'static str, keys: &'static [&'static str]) -> Line {
    Line { section, triage: false, shown, what, keys }
}

const fn triage(shown: &'static str, what: &'static str, keys: &'static [&'static str]) -> Line {
    Line { section: Some(Section::Findings), triage: true, shown, what, keys }
}

const ALL: Option<Section> = None;
const OVERVIEW: Option<Section> = Some(Section::Overview);
const FINDINGS: Option<Section> = Some(Section::Findings);
const FILES: Option<Section> = Some(Section::Files);
const EXPLORE: Option<Section> = Some(Section::Explore);
const COMPONENTS: Option<Section> = Some(Section::Components);
const WORKFLOWS: Option<Section> = Some(Section::Workflows);
const AGENT: Option<Section> = Some(Section::Agent);

pub const KEYS: &[Line] = &[
    line(ALL, "mod+K", "Search everything that can be done", &["mod+k"]),
    line(ALL, "mod+O", "Open a folder", &["mod+o"]),
    line(ALL, "mod+E", "Export what is shown to a file", &["mod+e"]),
    line(ALL, "mod+1  to 9", "Go to a project", &["mod+1", "mod+2", "mod+3", "mod+4", "mod+5", "mod+6", "mod+7", "mod+8", "mod+9"]),
    line(ALL, "Ctrl+Tab  Ctrl+Shift+Tab", "Next and previous project", &[]),
    line(ALL, "section+1  to 7", "Go to a section", &["alt+1", "alt+2", "alt+3", "alt+4", "alt+5", "alt+6", "alt+7"]),
    line(ALL, "mod+[  mod+]", "Back and forward", &["mod+[", "mod+]"]),
    line(ALL, "mod+T  mod+W", "New tab, close the tab (Agent, Explore, Files)", &["mod+t", "mod+w"]),
    line(ALL, "mod+Shift+[  mod+Shift+]", "Previous and next tab, also with mod+PageUp and mod+PageDown", &[]),
    line(ALL, "mod+,", "Settings", &["mod+,"]),
    line(ALL, "mod+B", "Show or hide the sidebar", &["mod+b"]),
    line(ALL, "mod+=  mod+-  mod+0", "Larger, smaller, usual code text", &["mod+=", "mod++", "mod+-", "mod+0"]),
    line(ALL, "w", "Wrap long lines of code, or not", &[]),
    line(ALL, "?", "This list", &[]),
    line(ALL, "Esc", "Close a dialog or a menu", &[]),
    line(FINDINGS, "Up  Down  j  k", "Choose a finding", &["Up", "Down", "j", "k"]),
    line(FINDINGS, "Left  Right", "Choose a step of the path", &["Left", "Right"]),
    line(FINDINGS, "Space", "Tick a finding", &[" "]),
    line(FINDINGS, "a  x  z  u", "Accept, dismiss, postpone, undo", &["a", "x", "z", "u"]),
    line(FINDINGS, "e", "Open in the editor", &["e"]),
    line(FINDINGS, "i  c  m", "Ask the agent, copy the path, copy as Markdown", &["i", "c", "m"]),
    line(FINDINGS, "p  v", "Patch, compare the ticked findings", &["p", "v"]),
    line(FINDINGS, "g", "Group by the next thing", &["g"]),
    line(FINDINGS, "T", "Triage: the undecided findings one at a time", &["T"]),
    line(FINDINGS, "/", "Filter the findings", &["/"]),
    line(FINDINGS, "Esc", "Untick all", &["Escape"]),
    triage("a  x  z  s  u", "Accept, dismiss, postpone, skip, undo", &["a", "x", "z", "s", "u"]),
    triage("p  n  Left  Right", "Choose a step of the path", &["p", "n", "Left", "Right"]),
    triage("o  e", "Open in the editor, give the words the whole page", &["o", "e"]),
    triage("Up  Down  j  k  PageUp  PageDown", "Scroll the words", &["Up", "Down", "j", "k", "PageUp", "PageDown"]),
    triage("Enter  Esc", "Leave: first the summary of the round, then the list", &["Enter", "Escape"]),
    line(FILES, "Up  Down  j  k", "Choose a file or folder", &["Up", "Down", "j", "k"]),
    line(FILES, "Left  Right  Enter", "Fold, unfold, open", &["Left", "Right", "Enter"]),
    line(FILES, "n  p  f", "Next and previous finding in the file, its page", &["n", "p", "f"]),
    line(FILES, "o", "Only files with findings", &["o"]),
    line(FILES, "e  c  r", "Open in the editor, copy the path, read the tree again", &["e", "c", "r"]),
    line(FILES, "t", "Open the file in a tab of its own", &["t"]),
    line(FILES, "/", "Filter the tree", &["/"]),
    line(EXPLORE, "/", "Go to the command line", &["/"]),
    line(EXPLORE, "Tab  Up  Down", "In the command line: complete, earlier lines", &[]),
    line(EXPLORE, "[  ]", "Go through the results", &["[", "]"]),
    line(EXPLORE, "p  o", "Pin the tab, open the result in a new tab", &["p", "o"]),
    line(EXPLORE, "c  C", "Copy the row or the steps, copy all rows", &["c", "C"]),
    line(EXPLORE, "e", "Show the code in Files", &["e"]),
    line(EXPLORE, "Up  Down  Left  Right", "Choose a flow and its step", &["Up", "Down", "Left", "Right"]),
    line(EXPLORE, "s  m", "Parts of flows, flows with a check", &["s", "m"]),
    line(EXPLORE, "Space  A", "Tick a flow, tick all that are listed", &[" ", "A"]),
    line(EXPLORE, "x  u  i", "Dismiss the ticked or the chosen flow, open it again or undo, investigate", &["x", "u", "i"]),
    line(EXPLORE, "H", "Show or hide the flows that are set aside", &["H"]),
    line(EXPLORE, "E", "Explain the flow or the node, or close the explanation", &["E"]),
    line(EXPLORE, "r  b", "In the explanation: ask the model, go back to the flow before", &["r", "b"]),
    line(EXPLORE, "Esc", "Close what failed or the row, untick the flows, cancel a request", &["Escape"]),
    line(EXPLORE, "g", "Show a result as a graph, or as its list", &["g"]),
    line(EXPLORE, "Up  Down  Left  Right", "In a graph: follow edges or step aside, Shift pans", &[]),
    line(EXPLORE, "t", "Show the call tree of the chosen method as a graph", &[]),
    line(EXPLORE, "v", "In a graph: show or hide the code", &["v"]),
    line(EXPLORE, "+  -  0", "In a graph: zoom in, out, fit", &["+", "-", "0"]),
    line(EXPLORE, "a  n  N", "In a graph of flows: this flow or all, next and previous flow", &["a", "n", "N"]),
    line(EXPLORE, "f  o  Enter", "In a graph: find a node, open or close a group, open the code", &["f", "o", "Enter"]),
    line(COMPONENTS, "Up  Down  j  k", "Choose a component", &["Up", "Down", "j", "k"]),
    line(COMPONENTS, "s  d", "Sort by the next column, turn the order around", &["s", "d"]),
    line(COMPONENTS, "c  /", "Copy the purl, search", &["c", "/"]),
    line(COMPONENTS, "a", "Show what dep-scan found, or the components", &["a"]),
    line(COMPONENTS, "Left  Right  Enter  o", "In what dep-scan found: another part, the code", &["Left", "Right", "Enter", "o"]),
    line(COMPONENTS, "t", "What depends on what as a tree, or the list", &["t"]),
    line(COMPONENTS, "Left  Right  Enter", "In the tree: fold, unfold, go to where it is unfolded", &["Left", "Right", "Enter"]),
    line(COMPONENTS, "+  -", "In the tree: unfold all, fold all", &["+", "-"]),
    line(OVERVIEW, "f  b", "Show the findings, the components", &["f", "b"]),
    line(WORKFLOWS, "Up  Down  j  k", "Choose a run", &["Up", "Down", "j", "k"]),
    line(WORKFLOWS, "s  a  p  q  b  e  f", "Scan, audit, patch, question, SBOM, review, fuzz", &["s", "a", "p", "q", "b", "e", "f"]),
    line(WORKFLOWS, "Enter  l  o", "Its result, its log, its folder", &["Enter", "l", "o"]),
    line(WORKFLOWS, "v", "What a partial run did not cover", &["v"]),
    line(WORKFLOWS, "x  r  Del", "Stop, run again, remove", &["x", "r", "Delete"]),
    line(WORKFLOWS, "Left  Right  c  C", "Files of a patch, copy one, copy all", &["Left", "Right", "c", "C"]),
    line(WORKFLOWS, "d  u", "Compare with another run, show what is unchanged", &["d", "u"]),
    line(WORKFLOWS, "Esc", "Back to the run", &["Escape"]),
    line(WORKFLOWS, "Up  Down  j  k  PageUp  PageDown", "In a review: go through its lines", &["Up", "Down", "j", "k", "PageUp", "PageDown"]),
    line(WORKFLOWS, "n  p", "In a review: next and previous remark", &["n", "p"]),
    line(WORKFLOWS, "Space  e  c", "In a review: post a remark or not, change its words, add one", &[" ", "e", "c"]),
    line(WORKFLOWS, "Enter  P  Esc", "In a review: fold a file, post the chosen remarks, close", &["Enter", "P", "Escape"]),
    line(WORKFLOWS, "Up  Down  j  k  o  Esc", "In fuzz: choose a line, show its code, close", &["Up", "Down", "j", "k", "o", "Escape"]),
    line(WORKFLOWS, "r  c  p  s", "In fuzz: run, go on, pause, stop and judge", &["r", "c", "p", "s"]),
    line(WORKFLOWS, "w  t", "In fuzz: have a model write a harness, or use a template", &["w", "t"]),
    line(WORKFLOWS, "a  m", "In fuzz: repeat a result, make its input smaller", &["a", "m"]),
    line(WORKFLOWS, "h  v", "In fuzz: have hunters look for targets, try to disprove a result", &["h", "v"]),
    line(AGENT, "/", "Go to the question", &["/"]),
    line(AGENT, "F2", "Rename the conversation", &[]),
    line(AGENT, "h", "Open an earlier conversation", &["h"]),
    line(AGENT, "Esc", "Stop the agent", &["Escape"]),
    line(AGENT, "Home  End  PageUp  PageDown", "Move through the conversation", &["Home", "End", "PageUp", "PageDown"]),
];

/// The name of a key in [`Line::keys`].
pub fn name(key: &rune::Key) -> Option<String> {
    use rune::Key;
    let fixed = match key {
        Key::Text(t) => return Some(t.to_string()),
        Key::Command(c) => return Some(format!("mod+{c}")),
        Key::Up => "Up",
        Key::Down => "Down",
        Key::Left => "Left",
        Key::Right => "Right",
        Key::Enter => "Enter",
        Key::Delete => "Delete",
        Key::Escape => "Escape",
        Key::Home => "Home",
        Key::End => "End",
        Key::PageUp => "PageUp",
        Key::PageDown => "PageDown",
        _ => return None,
    };
    Some(fixed.into())
}
