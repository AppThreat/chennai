//! Expected results of a mode that gives the same answer every time. A run is compared with them, so
//! that a weakness that is no longer found, or a new false positive, fails the build.

use crate::report::{ModeStats, Rollup};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Expected {
    mode: String,
    /// The ground-truth entries that are found, as `case id`.
    found: BTreeSet<String>,
    /// How many false positives a case has. A case that is not named has none.
    #[serde(default)]
    false_positives: BTreeMap<String, usize>,
}

/// What differs from the expected results.
#[derive(Debug, Default, PartialEq)]
pub struct Difference {
    pub worse: Vec<String>,
    /// Better results, which the file does not know yet.
    pub better: Vec<String>,
}

impl Expected {
    pub fn read(path: &Path) -> Result<Expected, String> {
        let in_file = |e: String| format!("{}: {e}", path.display());
        let text = std::fs::read_to_string(path).map_err(|e| in_file(e.to_string()))?;
        toml::from_str(&text).map_err(|e| in_file(e.to_string()))
    }

    pub fn compare(&self, rollup: &Rollup) -> Difference {
        let mut difference = Difference::default();
        match rollup.modes.iter().find(|m| m.mode == self.mode) {
            Some(mode) => self.compare_mode(mode, &mut difference),
            None => difference.worse.push(format!("there are no results for the mode {}", self.mode)),
        }
        difference
    }

    fn compare_mode(&self, mode: &ModeStats, difference: &mut Difference) {
        let Difference { worse, better } = difference;
        for run in &mode.run_details {
            let Some(score) = &run.score else {
                let why = run.error.as_deref().unwrap_or("no result");
                worse.push(format!("{} was not scored: {why}", run.case));
                continue;
            };
            let expected = self.false_positives.get(&run.case).copied().unwrap_or(0);
            let actual = score.fp + score.regression_fp;
            let text = format!("{} has {actual} false positive(s) and not {expected}", run.case);
            match actual.cmp(&expected) {
                std::cmp::Ordering::Greater => worse.push(text),
                std::cmp::Ordering::Less => better.push(text),
                std::cmp::Ordering::Equal => {}
            }
        }
        let mut known = BTreeSet::new();
        for entry in &mode.ground_truth {
            let name = format!("{} {}", entry.case, entry.id);
            // A run that was not scored is named above.
            if self.found.contains(&name) && entry.found < entry.runs {
                worse.push(format!("{name} is no longer found"));
            } else if !self.found.contains(&name) && entry.found > 0 {
                better.push(format!("{name} is found"));
            }
            known.insert(name);
        }
        let gone = self.found.difference(&known);
        worse.extend(gone.map(|name| format!("{name} is expected, and the cases do not have it")));
        let cases: BTreeSet<&String> = mode.run_details.iter().map(|d| &d.case).collect();
        let unknown = self.false_positives.keys().filter(|c| !cases.contains(c));
        worse.extend(unknown.map(|c| format!("{c} is expected to have false positives, and is no case")));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::corpus::CorpusCase;

    fn compare(text: &str) -> Difference {
        let bench = Path::new(env!("CARGO_MANIFEST_DIR"));
        let cases = ["clean-rust", "cmdi-node", "path-traversal-go", "sqli-java", "xss-python"];
        let cases = CorpusCase::select(&bench.join("corpus"), &cases.map(String::from)).unwrap();
        let runs = crate::results::load(&bench.join("fixtures/replay/results"), &cases).unwrap();
        toml::from_str::<Expected>(text).unwrap().compare(&Rollup::new(&runs, &cases, None))
    }

    #[test]
    fn what_differs_is_named_as_better_or_worse() {
        let all = compare("mode = \"audit\"\nfound = []\n");
        assert!(all.better.iter().any(|l| l.ends_with("is found")), "{all:?}");
        assert!(all.worse.iter().any(|l| l.contains("false positive(s) and not 0")), "{all:?}");
        assert!(all.worse.iter().any(|l| l.contains("was not scored")), "{all:?}");

        let many = compare("mode = \"audit\"\nfound = [\"gone GT-001\"]\n[false_positives]\nclean-rust = 90\nnone = 1\n");
        assert!(many.better.iter().any(|l| l.starts_with("clean-rust has")), "{many:?}");
        assert!(many.worse.iter().any(|l| l.starts_with("gone GT-001 is expected")), "{many:?}");
        assert!(many.worse.iter().any(|l| l.starts_with("none is expected")), "{many:?}");

        let other = compare("mode = \"scan\"\nfound = []\n");
        assert_eq!(other.worse, ["there are no results for the mode scan"]);
    }

    #[test]
    fn the_expected_scan_results_name_cases_of_the_corpus() {
        let bench = Path::new(env!("CARGO_MANIFEST_DIR"));
        let expected = Expected::read(&bench.join("scan-expected.toml")).unwrap();
        let cases = CorpusCase::discover_all(&bench.join("corpus")).unwrap();
        let known: BTreeSet<String> =
            cases.iter().flat_map(|c| c.ground_truth.iter().map(|g| format!("{} {}", c.name, g.id))).collect();
        assert!(!expected.found.is_empty() && expected.found.is_subset(&known), "{expected:?}");
    }
}
