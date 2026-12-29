//! The actions of the tool `project_memory` on facts in git notes.
//!
//! The agent reads the facts of the user and of trusted people, and writes only private ones. Nothing
//! that a person who is not trusted chose gets here, not even in the words of an error.

use super::notes::{Author, Found, NewFact, NoteStore, Place, Problem};
use super::record::{Audience, Origin};
use super::show;
use crate::agent::memory::FactType;
use serde_json::Value;

/// Run `action` with the input of the model. Returns the text for it and whether it failed. The
/// caller has looked at `grounded_by`.
pub fn run(notes: &NoteStore, action: &str, input: &Value) -> (String, bool) {
    let done = match action {
        "recall" => recall(notes, input),
        "search" => search(notes, input),
        "save" => save(notes, input),
        "delete" => delete(notes, input),
        _ => Err(Problem::Plain(format!("Unknown action '{action}'. Valid actions: recall, search, save, delete."))),
    };
    match done {
        Ok(text) => (text, false),
        Err(why) => (why.for_agent(), true),
    }
}

fn text<'a>(input: &'a Value, name: &str) -> &'a str {
    input.get(name).and_then(Value::as_str).unwrap_or_default()
}

fn required<'a>(input: &'a Value, name: &str, action: &str) -> Result<&'a str, Problem> {
    match text(input, name) {
        "" => Err(Problem::Plain(format!("'{name}' is required for '{action}' action."))),
        given => Ok(given),
    }
}

/// What is left out, in words that name nobody.
fn left_out(notes: &NoteStore) -> &'static str {
    match notes.trust_is_damaged() {
        true => "\n\nThe list of trusted people cannot be read, so facts of other people are left out.",
        false => "",
    }
}

fn recall(notes: &NoteStore, input: &Value) -> Result<String, Problem> {
    let name = required(input, "name", "recall")?;
    Ok(show::all(notes, &notes.view()?.find_all(name)?))
}

fn search(notes: &NoteStore, input: &Value) -> Result<String, Problem> {
    let query = required(input, "query", "search")?;
    let facts = notes.view()?.in_force();
    let found: Vec<&Found> = facts.into_iter().filter(|f| show::matches(f.payload(), query)).collect();
    let text = show::found(notes, &found);
    Ok(format!("{}{}", if text.is_empty() { "No facts matching query.".into() } else { text }, left_out(notes)))
}

fn save(notes: &NoteStore, input: &Value) -> Result<String, Problem> {
    let name = required(input, "name", "save")?;
    let given = |name: &str| input.get(name).and_then(Value::as_str).map(str::to_string);
    let refs = input.get("source_refs").and_then(Value::as_array);
    let place = match text(input, "scope") {
        "" => Place::Same,
        "project" => Place::Project,
        "commit" => Place::Commit(None),
        _ => return Err(Problem::Plain("'scope' is project or commit.".into())),
    };
    let saved = notes.save(NewFact {
        name: name.into(),
        description: text(input, "description").into(),
        fact_type: FactType::parse(text(input, "type")).unwrap_or(FactType::Project),
        grounded_by: given("grounded_by"),
        confidence: given("confidence"),
        refs: refs.into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect(),
        body: text(input, "body").into(),
        origin: Origin::Agent,
        place,
        keep_refs: true,
        by_agent: true,
    })?;
    let mut said = format!("Fact '{}' saved. It is about {}.", saved.name, saved.about);
    if saved.redacted {
        said.push_str(" What looked like a secret was taken out.");
    }
    if !saved.missing.is_empty() {
        said.push_str(&format!(" There is no file {}.", saved.missing.join(", ")));
    }
    if !saved.exposing.is_empty() {
        said.push_str(
            " Tell the user: a setting of git in this repository would send private facts with a plain `git push`. \
             `chennai memory list` names it.",
        );
    }
    Ok(said)
}

fn delete(notes: &NoteStore, input: &Value) -> Result<String, Problem> {
    let name = required(input, "name", "delete")?;
    let is_shared = |f: &&Found| f.author == Author::Me && (f.shared.is_some() || f.payload().audience == Audience::Shared);
    let shared = notes.view()?.find_all(name).is_ok_and(|facts| facts.iter().any(is_shared));
    let said = match (notes.forget_for_agent(name)?, shared) {
        (0, false) => return Err(Problem::Plain(format!("Fact '{name}' not found."))),
        (0, true) => return Err(Problem::Plain(format!("Fact '{name}' is shared, and only the user can take that back."))),
        (_, false) => format!("Fact '{name}' deleted."),
        (_, true) => format!("The private fact '{name}' is deleted. The shared one stays, which only the user can take back."),
    };
    Ok(said)
}
