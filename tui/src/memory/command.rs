//! What the user asks of the facts in git notes, for `chennai memory` and `:memory`.

use super::notes::{Author, Found, Imported, NewFact, NoteStore, Place, Problem, Saved, Spot};
use super::record::{Audience, Origin, Scope};
use super::show;
use crate::agent::memory::{FactStore, FactType};
use crate::agent::redact::redact_secrets;

/// Which facts are looked at.
#[derive(Debug, Clone, Default)]
pub struct Filter {
    pub commit: Option<String>,
    pub tag: Option<String>,
    pub branch: Option<String>,
    pub fact_type: Option<FactType>,
    /// The full key of a person, or the name that the user gave.
    pub author: Option<String>,
    /// Those of people who are not trusted, and no others.
    pub untrusted: bool,
    /// Also those that are not about the commit that is checked out.
    pub all: bool,
    pub query: Option<String>,
}

/// The facts that a filter lets through.
#[derive(Debug, Default)]
pub struct Selection {
    pub facts: Vec<Found>,
    /// Facts that were left out only because they are about other commits.
    pub elsewhere: usize,
    /// Authors who are not trusted and were not read, because there are too many.
    pub authors_left: usize,
}

pub fn select(notes: &NoteStore, filter: &Filter) -> Result<Selection, Problem> {
    let gone = |what: &str, name: &str| Problem::Plain(format!("there is no {what} '{name}'"));
    let mut objects: Vec<(Scope, String)> = Vec::new();
    if let Some(rev) = &filter.commit {
        let anchor = notes.repo().resolve_commit(rev)?.ok_or_else(|| gone("commit", rev))?;
        objects.push((Scope::Commit, anchor.object.to_string()));
    }
    if let Some(name) = &filter.tag {
        let anchor = notes.repo().resolve_tag(name)?.ok_or_else(|| gone("tag", name))?;
        objects.push((Scope::Tag, anchor.object.to_string()));
    }
    let (all, authors_left) = match filter.untrusted {
        true => {
            let only = filter.author.as_deref().map(|key| match super::record::is_key(key) {
                true => Ok(key),
                false => Err(Problem::Plain("somebody who is not trusted has no name here; give the full key".into())),
            });
            notes.untrusted(only.transpose()?)?
        }
        false => (notes.view()?.facts.clone(), 0),
    };
    let by = |f: &Found| filter.author.as_ref().is_none_or(|who| is_by(f, who));
    // A branch moves on, so its facts are found by its name. A fact about a tag without a note of its
    // own is attached to the commit, where the name tells it apart.
    let there = |f: &Found| {
        let draft = f.payload();
        let at_objects = objects.iter().all(|(scope, object)| match scope {
            Scope::Tag => draft.scope == Scope::Tag && draft.object == *object && draft.label == filter.tag,
            _ => draft.object == *object,
        });
        at_objects && filter.branch.as_ref().is_none_or(|name| draft.scope == Scope::Branch && draft.label.as_ref() == Some(name))
    };
    let typed = |f: &Found| filter.fact_type.is_none_or(|t| f.payload().fact_type == t);
    let said = |f: &Found| filter.query.as_ref().is_none_or(|query| show::matches(f.payload(), query));
    let mut facts: Vec<Found> = all.into_iter().filter(|f| by(f) && there(f) && typed(f) && said(f)).collect();
    // A shared fact of the user is seen beside the private one that it was made of.
    let private: Vec<(String, String)> = facts
        .iter()
        .filter(|f| f.author == Author::Me && f.payload().audience == Audience::Private)
        .map(|f| (f.payload().name.clone(), f.payload().object.clone()))
        .collect();
    facts.retain(|f| {
        let shared = f.author == Author::Me && f.payload().audience == Audience::Shared;
        !shared || !private.iter().any(|(name, object)| (name, object) == (&f.payload().name, &f.payload().object))
    });
    let every = filter.all || filter.untrusted || filter.commit.is_some() || filter.tag.is_some() || filter.branch.is_some();
    let before = facts.len();
    facts.retain(|f| every || f.applies);
    Ok(Selection { elsewhere: before - facts.len(), facts, authors_left })
}

/// Whether `who`, a full key or a name, wrote the fact.
fn is_by(fact: &Found, who: &str) -> bool {
    fact.record.key() == who || matches!(&fact.author, Author::Trusted(name) if name.to_lowercase() == who.to_lowercase())
}

/// The list of `selection` for a person.
pub fn list(notes: &NoteStore, selection: &Selection) -> String {
    let mut files = notes.files();
    let mut lines: Vec<String> = selection.facts.iter().map(|f| show::line(f, &mut files)).collect();
    if lines.is_empty() {
        lines.push("no facts".into());
    }
    if selection.elsewhere > 0 {
        lines.push(format!("{} more are about commits that are not checked out", selection.elsewhere));
    }
    if selection.authors_left > 0 {
        lines.push(format!("{} more authors were not read; name one by the full key", selection.authors_left));
    }
    lines.join("\n")
}

/// One fact of the user or of a trusted person.
pub fn show(notes: &NoteStore, name: &str) -> Result<String, Problem> {
    Ok(show::full(notes, notes.view()?.find(name)?))
}

/// What a person says about a fact beside its text.
#[derive(Debug, Clone, Default)]
pub struct About {
    pub description: Option<String>,
    pub fact_type: Option<FactType>,
    pub refs: Vec<String>,
}

/// The start of a text, for a fact without a description. Secrets are taken out before it is cut,
/// because the half of one is not known as a secret any more.
pub fn description_of(text: &str) -> String {
    let text = redact_secrets(text);
    text.lines().map(str::trim).find(|line| !line.is_empty()).unwrap_or_default().chars().take(80).collect()
}

/// Save a private fact in the words of the user.
pub fn save(notes: &NoteStore, name: &str, text: String, about: About, place: Place) -> Result<String, Problem> {
    let saved = notes.save(NewFact {
        name: name.into(),
        description: about.description.unwrap_or_else(|| description_of(&text)),
        fact_type: about.fact_type.unwrap_or(FactType::Project),
        grounded_by: Some("user".into()),
        confidence: Some("high".into()),
        refs: about.refs,
        body: text,
        origin: Origin::User,
        place,
        keep_refs: false,
    })?;
    Ok(said(name, &saved))
}

/// Change a private fact of the user. What is not given stays as it is.
pub fn update(notes: &NoteStore, name: &str, text: Option<String>, about: About) -> Result<String, Problem> {
    let view = notes.view()?;
    let old = view.find(name)?;
    if old.author != Author::Me {
        return Err(Problem::Plain(format!("'{name}' is a fact of somebody else, which only they can change")));
    }
    let draft = old.payload();
    let refs = if about.refs.is_empty() { draft.refs.iter().map(|r| notes.place_of(r)).collect() } else { about.refs };
    // A description that was made of the text follows it.
    let made = draft.description == super::record::clean_line(&description_of(&draft.body));
    let description = about.description.or_else(|| text.as_deref().filter(|_| made).map(description_of));
    let saved = notes.save(NewFact {
        name: draft.name.clone(),
        description: description.unwrap_or_else(|| draft.description.clone()),
        fact_type: about.fact_type.unwrap_or(draft.fact_type),
        grounded_by: draft.grounded_by.clone(),
        confidence: draft.confidence.clone(),
        refs,
        // A new text of the user makes it a fact in the words of the user.
        origin: if text.is_some() { Origin::User } else { draft.origin },
        body: text.unwrap_or_else(|| draft.body.clone()),
        place: Place::At(Spot::of(draft)),
        keep_refs: false,
    })?;
    let shared = if old.shared.is_some() || draft.audience == Audience::Shared { ". What is shared stays as it was until you share it again" } else { "" };
    Ok(format!("{}{shared}", said(name, &saved)))
}

fn said(name: &str, saved: &Saved) -> String {
    let mut lines = vec![format!("fact '{name}' saved, about {}", saved.about)];
    if saved.redacted {
        lines.push("what looked like a secret was taken out".into());
    }
    if saved.evicted > 0 {
        lines.push(format!("{} old fact(s) of the agent were forgotten, because there are too many", saved.evicted));
    }
    lines.extend(exposed(&saved.exposing));
    lines.join("\n")
}

/// The warning about settings with which a plain `git push` sends private facts.
pub fn exposed(settings: &[String]) -> Option<String> {
    (!settings.is_empty()).then(|| {
        format!(
            "warning: {} is set, so a plain `git push` to that remote sends your private facts too. Take the setting out, or keep facts in files",
            settings.join(" and ")
        )
    })
}

pub fn forget(notes: &NoteStore, name: &str) -> Result<String, Problem> {
    let shared = notes.view()?.find(name).is_ok_and(|f| f.shared.is_some() || f.payload().audience == Audience::Shared);
    match (notes.forget(name, Audience::Private)?, shared) {
        (0, false) => Err(Problem::Plain(format!("Fact '{name}' not found."))),
        (0, true) => Err(Problem::Plain(format!("'{name}' is only a shared fact; `chennai memory unshare {name}` takes it back"))),
        (_, false) => Ok(format!("fact '{name}' forgotten. Its text stays in the git objects until `chennai memory purge` and `git gc --prune=now`")),
        (_, true) => Ok(format!("the private fact '{name}' is forgotten. It is still shared; `chennai memory unshare {name}` takes it back")),
    }
}

pub fn prune(notes: &NoteStore) -> Result<String, Problem> {
    Ok(match notes.prune()? {
        0 => "prune: nothing to do".into(),
        count => format!("prune: {count} fact(s) whose files are gone have a low confidence now"),
    })
}

/// Take over the facts of the store of files, when there is one.
pub fn import(notes: &NoteStore) -> Result<String, Problem> {
    let root = notes.repo().root();
    if !crate::shared::places::facts(root).is_dir() {
        return Ok("there are no facts in files".into());
    }
    let files = root.to_str().and_then(|root| FactStore::open(Some(root))).ok_or_else(|| Problem::Plain("the files cannot be read".into()))?;
    let Imported { taken, left } = notes.import(&files)?;
    let mut lines = vec![format!("{} fact(s) taken over. The files stay as they are", taken.len())];
    lines.extend(left.iter().map(|(name, why)| format!("not taken: {name}: {why}")));
    Ok(lines.join("\n"))
}
