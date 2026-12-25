//! The files of a project as a tree. What git ignores and the folders of dependencies are not
//! walked, links are not followed out of the project, and a huge project is cut off and said to
//! be. Reading it takes time, so an interface does it away from its own thread.

use crate::agent::scope::is_dependency;
use crate::agent::shell::{confine_path, git_text};
use crate::findings::per_file::Tally;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;

/// The most files and folders that are listed.
const MAX_ENTRIES: usize = 50_000;
/// Folders of tools and of installed packages, which hold nothing that the project wrote.
const SKIPPED: [&str; 6] = [".git", ".chen", ".hg", ".svn", "__pycache__", "venv"];

/// A file or a folder. Folders that hold nothing but one folder are listed as one with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    /// Relative to the project, with `/`.
    pub path: String,
    pub name: String,
    /// How many folders are above it.
    pub depth: usize,
    pub folder: bool,
}

#[derive(Debug, Default)]
pub struct Tree {
    /// In the order that they are listed: a folder, then what is in it, folders before files.
    pub nodes: Vec<Node>,
    /// What is not listed, in sentences.
    pub left_out: Vec<String>,
}

/// What git ignores below `root`, as paths without a final `/`. Nothing outside a repository, or
/// without git.
fn ignored(root: &Path) -> BTreeSet<String> {
    let args = ["ls-files", "-z", "--others", "--ignored", "--exclude-standard", "--directory"];
    git_text(root, &args)
        .map(|out| out.split('\0').map(|p| p.trim_end_matches('/').to_string()).filter(|p| !p.is_empty()).collect())
        .unwrap_or_default()
}

fn count(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// The tree of `root`. The files of `keep`, such as those with findings, are listed even when
/// they are in a folder that is not walked.
pub fn read(root: &Path, keep: &BTreeSet<String>) -> Tree {
    walk(root, &ignored(root), keep, MAX_ENTRIES)
}

/// The name of the folder that is all there is in `folder`.
fn only_folder<'a>(inside: &'a BTreeMap<String, BTreeSet<(bool, String, String)>>, folder: &str) -> Option<&'a str> {
    let children = inside.get(folder)?;
    match children.first() {
        Some((false, _, name)) if children.len() == 1 => Some(name),
        _ => None,
    }
}

fn walk(root: &Path, ignored: &BTreeSet<String>, keep: &BTreeSet<String>, limit: usize) -> Tree {
    // Each folder with its folders and files.
    let mut inside: BTreeMap<String, BTreeSet<(bool, String, String)>> = BTreeMap::new();
    let mut listed = 0;
    let mut add = |inside: &mut BTreeMap<String, BTreeSet<(bool, String, String)>>, path: &str, folder: bool| {
        let (parent, name) = path.rsplit_once('/').unwrap_or(("", path));
        if inside.entry(parent.to_string()).or_default().insert((!folder, name.to_lowercase(), name.to_string())) {
            listed += 1;
        }
        listed
    };
    let mut pending = VecDeque::from([String::new()]);
    let (mut skipped, mut dependencies, mut links, mut full) = (0, 0, 0, false);
    let text = root.to_str();
    // By level, so that a project that is cut off still shows its top.
    'walk: while let Some(folder) = pending.pop_front() {
        let Ok(entries) = std::fs::read_dir(root.join(&folder)) else { continue };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = if folder.is_empty() { name.clone() } else { format!("{folder}/{name}") };
            // `file_type` does not follow links, so a link to a parent cannot loop.
            let Ok(kind) = entry.file_type() else { continue };
            if ignored.contains(&path) {
                skipped += 1;
                continue;
            }
            if kind.is_dir() {
                if SKIPPED.contains(&name.as_str()) {
                    continue;
                }
                // What a file in the folder would be taken for.
                if is_dependency(text, &format!("{path}/x")) {
                    dependencies += 1;
                    continue;
                }
            } else if kind.is_symlink() && !confine_path(root, &path).is_ok_and(|to| to.is_file()) {
                links += 1;
                continue;
            }
            let listed = add(&mut inside, &path, kind.is_dir());
            if kind.is_dir() {
                pending.push_back(path);
            }
            if listed >= limit {
                full = true;
                break 'walk;
            }
        }
    }
    for file in keep {
        if confine_path(root, file).is_ok_and(|p| p.is_file()) {
            for (at, _) in file.match_indices('/').filter(|(at, _)| *at > 0) {
                add(&mut inside, &file[..at], true);
            }
            add(&mut inside, file, false);
        }
    }
    let mut nodes = Vec::new();
    let mut stack: Vec<Node> = Vec::new();
    let push = |folder: &str, depth: usize, stack: &mut Vec<Node>| {
        let children = inside.get(folder).into_iter().flatten().rev();
        stack.extend(children.map(|(file, _, name)| {
            let mut path = if folder.is_empty() { name.clone() } else { format!("{folder}/{name}") };
            let mut name = name.clone();
            while !file && let Some(only) = only_folder(&inside, &path) {
                path = format!("{path}/{only}");
                name = format!("{name}/{only}");
            }
            Node { path, name, depth, folder: !file }
        }));
    };
    push("", 0, &mut stack);
    while let Some(node) = stack.pop() {
        if node.folder {
            push(&node.path, node.depth + 1, &mut stack);
        }
        nodes.push(node);
    }
    let mut left_out = Vec::new();
    if full {
        left_out.push(format!("Only {limit} files and folders are listed. The project has more."));
    }
    if skipped > 0 {
        left_out.push(format!("{} that git ignores.", count(skipped, "file or folder", "files or folders")));
    }
    if dependencies > 0 {
        left_out.push(format!("{} of dependencies.", count(dependencies, "folder", "folders")));
    }
    if links > 0 {
        left_out.push(format!("{} to a folder or out of the project.", count(links, "link", "links")));
    }
    Tree { nodes, left_out }
}

impl Tree {
    /// The nodes to list, as indexes. `open` are the folders that are unfolded. With words to
    /// filter by, or with `only` the places that have findings, every folder above a match is
    /// shown unfolded.
    pub fn shown(&self, open: &BTreeSet<String>, filter: &str, only: Option<&BTreeMap<String, Tally>>) -> Vec<usize> {
        let words: Vec<String> = filter.to_lowercase().split_whitespace().map(String::from).collect();
        if words.is_empty() && only.is_none() {
            let mut closed = None;
            return self
                .nodes
                .iter()
                .enumerate()
                .filter_map(|(i, node)| {
                    if closed.is_some_and(|depth| node.depth > depth) {
                        return None;
                    }
                    closed = (node.folder && !open.contains(&node.path)).then_some(node.depth);
                    Some(i)
                })
                .collect();
        }
        let matches = |node: &Node| {
            let path = node.path.to_lowercase();
            !node.folder
                && words.iter().all(|w| path.contains(w))
                && only.is_none_or(|t| t.contains_key(&node.path))
        };
        let mut out = Vec::new();
        // The folders above the node that is looked at, which are listed with the first match.
        let mut above: Vec<usize> = Vec::new();
        for (i, node) in self.nodes.iter().enumerate() {
            above.truncate(node.depth);
            if node.folder {
                above.push(i);
            } else if matches(node) {
                out.extend(above.iter().copied().filter(|a| out.last().is_none_or(|last| a > last)).collect::<Vec<_>>());
                out.push(i);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::finding::Severity;

    fn made(files: &[&str]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for file in files {
            let path = dir.path().join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "x").unwrap();
        }
        dir
    }

    fn paths(tree: &Tree, shown: &[usize]) -> Vec<String> {
        shown.iter().map(|&i| tree.nodes[i].path.clone()).collect()
    }

    fn all(tree: &Tree) -> Vec<String> {
        tree.nodes.iter().map(|n| n.path.clone()).collect()
    }

    #[test]
    fn folders_come_before_files_and_tools_and_dependencies_are_not_walked() {
        let dir = made(&["z.go", "src/b.go", "src/A.go", "node_modules/x/i.js", ".git/config", "a.txt"]);
        let tree = read(dir.path(), &BTreeSet::new());
        assert_eq!(all(&tree), ["src", "src/A.go", "src/b.go", "a.txt", "z.go"]);
        assert_eq!(tree.left_out, ["1 folder of dependencies."]);
    }

    #[test]
    fn what_is_ignored_is_left_out_unless_it_has_a_finding() {
        let dir = made(&["a.go", "build/gen.go", "build/other.go"]);
        let ignored = BTreeSet::from(["build".to_string()]);
        let keep = BTreeSet::from(["build/gen.go".to_string(), "../outside".to_string()]);
        let tree = walk(dir.path(), &ignored, &keep, 100);
        assert_eq!(all(&tree), ["build", "build/gen.go", "a.go"]);
        assert_eq!(tree.left_out, ["1 file or folder that git ignores."]);
    }

    #[test]
    fn a_repository_leaves_out_what_its_gitignore_names() {
        let dir = made(&["a.go", "out/x.bin", "app.log"]);
        std::fs::write(dir.path().join(".gitignore"), "out/\n*.log\n").unwrap();
        let git = std::process::Command::new("git").arg("-C").arg(dir.path()).args(["init", "-q"]).status();
        assert!(git.unwrap().success());
        let tree = read(dir.path(), &BTreeSet::new());
        assert_eq!(all(&tree), [".gitignore", "a.go"]);
        assert_eq!(tree.left_out, ["2 files or folders that git ignores."]);
    }

    #[test]
    fn a_huge_project_is_cut_off_and_says_so() {
        let dir = made(&["a", "b", "c", "d"]);
        let tree = walk(dir.path(), &BTreeSet::new(), &BTreeSet::new(), 2);
        assert_eq!(tree.nodes.len(), 2);
        assert!(tree.left_out[0].starts_with("Only 2 files"), "{:?}", tree.left_out);
    }

    #[cfg(unix)]
    #[test]
    fn links_are_not_followed_out_of_the_project() {
        let outside = made(&["secret"]);
        let dir = made(&["a.go"]);
        std::os::unix::fs::symlink(outside.path(), dir.path().join("out")).unwrap();
        std::os::unix::fs::symlink(outside.path().join("secret"), dir.path().join("secret")).unwrap();
        std::os::unix::fs::symlink("a.go", dir.path().join("b.go")).unwrap();
        let tree = read(dir.path(), &BTreeSet::from(["secret".to_string()]));
        assert_eq!(all(&tree), ["a.go", "b.go"]);
        assert_eq!(tree.left_out, ["2 links to a folder or out of the project."]);
    }

    #[test]
    fn folders_with_nothing_but_a_folder_are_listed_as_one() {
        let dir = made(&["src/main/java/A.java", "src/main/java/B.java", "z"]);
        let tree = read(dir.path(), &BTreeSet::new());
        assert_eq!(all(&tree), ["src/main/java", "src/main/java/A.java", "src/main/java/B.java", "z"]);
        assert_eq!((tree.nodes[0].name.as_str(), tree.nodes[1].depth), ("src/main/java", 1));
    }

    #[test]
    fn folded_folders_hide_what_is_in_them_and_a_filter_unfolds() {
        let dir = made(&["src/deep/x.go", "src/y.go", "z.go"]);
        let tree = read(dir.path(), &BTreeSet::new());
        let none = BTreeSet::new();
        assert_eq!(paths(&tree, &tree.shown(&none, "", None)), ["src", "z.go"]);
        let open = BTreeSet::from(["src".to_string()]);
        assert_eq!(paths(&tree, &tree.shown(&open, "", None)), ["src", "src/deep", "src/y.go", "z.go"]);
        assert_eq!(paths(&tree, &tree.shown(&none, "X.GO", None)), ["src", "src/deep", "src/deep/x.go"]);
        let only = BTreeMap::from([("src/y.go".to_string(), Tally { count: 1, worst: Severity::Low })]);
        assert_eq!(paths(&tree, &tree.shown(&none, "", Some(&only))), ["src", "src/y.go"]);
    }
}
