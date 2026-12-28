//! `chennai projects`: all the projects that chennai knows on this machine.

use super::args::ProjectsCommand;
use chennai::projects::{self, Places, Project};
use chennai::shared::programs::RealPath;
use chennai::views::{escaped_json, one_line};
use std::path::Path;

type Outcome = Result<(), Box<dyn std::error::Error>>;

pub fn run(action: Option<&ProjectsCommand>, json: bool) -> Outcome {
    let places = Places::of_user();
    if let Some(ProjectsCommand::Forget { path }) = action {
        let shown = one_line(&path.display().to_string()).to_string();
        if !chennai::hub::recent::forget(path) {
            super::exit_unreadable(&format!("{shown} is not on the list of projects"));
        }
        println!("{shown} is no longer on the list.");
        if is_open(&places.known(), path) {
            println!("An interface has it open, so it is listed until that ends.");
        }
        return Ok(());
    }
    let all = places.all();
    match json {
        true => println!("{}", escaped_json(&serde_json::to_string_pretty(&projects::json(&all))?)),
        false => print!("{}", table(&all)),
    }
    Ok(())
}

/// Whether an interface has `path` open.
fn is_open(known: &[Project], path: &Path) -> bool {
    let path = path.real_path().or_else(|_| std::path::absolute(path)).unwrap_or_else(|_| path.to_path_buf());
    known.iter().any(|p| !p.running.is_empty() && p.path == path)
}

/// Two lines for each project, so that neither the path nor the counts are cut.
fn table(all: &[Project]) -> String {
    if all.is_empty() {
        return "No projects yet. `chennai scan <folder>` or `chennai <folder>` adds one.\n".into();
    }
    let mut out = String::new();
    for project in all {
        let mut said = vec![project.findings_words()];
        said.extend(project.facts());
        out.push_str(&format!(
            "{}  {}\n    {}\n",
            one_line(&project.name),
            one_line(&project.path.display().to_string()),
            one_line(&said.join(" \u{b7} ")),
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use chennai::projects::Running;

    #[test]
    fn a_project_named_by_a_relative_path_is_known_to_be_open() {
        let mut project = Project::unread(std::env::current_dir().unwrap().real_path().unwrap());
        project.running = vec![Running { terminal: "tmux", working: None }];
        assert!(is_open(&[project], Path::new(".")));
    }
}
