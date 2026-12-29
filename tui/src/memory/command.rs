//! What the user asks of the facts in git notes, for `chennai memory` and `:memory`.

use super::notes::{Author, Found, Imported, NewFact, NoteStore, Place, Problem, Saved, Spot};
use super::record::{self, Audience, Origin, Scope};
use super::show;
use crate::agent::memory::{FactStore, FactType};
use crate::agent::redact::redact_secrets;
use super::trust::TrustFile;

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
    if let Some(who) = filter.author.as_deref().filter(|who| !record::is_key(who) && !all.iter().any(|f| is_by(f, who))) {
        let list = TrustFile::of_user().map(|file| file.load()).and_then(Result::ok).unwrap_or_default();
        if !list.list().iter().any(|p| p.name.to_lowercase() == who.to_lowercase()) {
            return Err(Problem::Plain(format!("nobody by the name '{who}' is trusted; `chennai memory authors` lists the people")));
        }
    }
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
    let id = |f: &Found| (f.payload().name.clone(), f.payload().object.clone(), f.payload().id().2.map(<[String]>::to_vec));
    let private: Vec<_> = facts
        .iter()
        .filter(|f| f.author == Author::Me && f.payload().audience == Audience::Private)
        .map(id)
        .collect();
    facts.retain(|f| {
        let shared = f.author == Author::Me && f.payload().audience == Audience::Shared;
        !shared || !private.contains(&id(f))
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

/// One fact of the user or of a trusted person, or all of them where nothing tells which one counts.
pub fn show(notes: &NoteStore, name: &str) -> Result<String, Problem> {
    Ok(show::all(notes, &notes.view()?.find_all(name)?))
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

/// Whether a text has something in it that programs print and nobody types: code, a heading or a
/// table. `:memory save` without a text writes the answer of the agent into a file that names the
/// user, so the file does not tell who worded it.
pub(super) fn has_output(text: &str) -> bool {
    text.lines().any(|line| line.contains("```") || line.trim_start().starts_with(['#', '|']))
}

/// Save a private fact for the user, who worded it or only asked for it.
pub fn save(notes: &NoteStore, name: &str, text: String, about: About, place: Place, origin: Origin) -> Result<String, Problem> {
    let by_user = origin == Origin::User;
    let saved = notes.save(NewFact {
        name: name.into(),
        description: about.description.unwrap_or_else(|| description_of(&text)),
        fact_type: about.fact_type.unwrap_or(FactType::Project),
        grounded_by: by_user.then(|| "user".into()),
        confidence: by_user.then(|| "high".into()),
        refs: about.refs,
        body: text,
        origin,
        place,
        keep_refs: false,
        by_agent: false,
    })?;
    Ok(said(&saved))
}

/// Change a private fact of the user. What is not given stays as it is.
pub fn update(notes: &NoteStore, name: &str, text: Option<String>, about: About) -> Result<String, Problem> {
    let view = notes.view()?;
    if view.find_all(name)?.iter().any(|f| f.author != Author::Me) {
        return Err(Problem::Plain(format!("'{name}' is a fact of somebody else, which only they can change")));
    }
    let old = view.find(name)?;
    let draft = old.payload();
    let new_refs = !about.refs.is_empty() || draft.refs.is_empty();
    let refs = if about.refs.is_empty() { draft.refs.iter().map(|r| notes.place_of(r)).collect() } else { about.refs };
    // A description that was made of the text follows it.
    let made = draft.description == super::record::clean_line(&description_of(&draft.body));
    let description = about.description.or_else(|| text.as_deref().filter(|_| made).map(description_of));
    // It is in the words of the user when nothing of the agent is left in it.
    let by_user = draft.origin == Origin::User || text.is_some() && description.is_some() && new_refs;
    let was_agent = draft.origin == Origin::Agent;
    let saved = notes.save(NewFact {
        name: draft.name.clone(),
        description: description.unwrap_or_else(|| draft.description.clone()),
        fact_type: about.fact_type.unwrap_or(draft.fact_type),
        grounded_by: if by_user && was_agent { Some("user".into()) } else { draft.grounded_by.clone() },
        confidence: if by_user && was_agent { Some("high".into()) } else { draft.confidence.clone() },
        refs,
        origin: if by_user { Origin::User } else { Origin::Agent },
        body: text.unwrap_or_else(|| draft.body.clone()),
        place: Place::At(Spot::of(draft)),
        keep_refs: false,
        by_agent: false,
    })?;
    let shared = if old.shared.is_some() || draft.audience == Audience::Shared { ". What is shared stays as it was until you share it again" } else { "" };
    Ok(format!("{}{shared}", said(&saved)))
}

fn said(saved: &Saved) -> String {
    let mut lines = vec![format!("fact '{}' saved, about {}", saved.name, saved.about)];
    lines.extend(missing(&saved.missing));
    if saved.redacted {
        lines.push("what looked like a secret was taken out".into());
    }
    if saved.evicted > 0 {
        lines.push(format!("{} old fact(s) of the agent were forgotten, because there are too many", saved.evicted));
    }
    lines.extend(exposed(&saved.exposing));
    lines.join("\n")
}

/// What is said about files that were named for a fact and are not there.
pub fn missing(files: &[String]) -> Option<String> {
    (!files.is_empty()).then(|| format!("there is no file {}; the fact names it all the same", files.join(", ")))
}

/// The warning about settings with which a plain `git push` sends private facts.
pub fn exposed(settings: &[String]) -> Option<String> {
    (!settings.is_empty()).then(|| {
        format!(
            "warning: because of {}, `git push` can send your private facts too. Take that out, or keep facts in files",
            settings.join(" and ")
        )
    })
}

pub fn forget(notes: &NoteStore, name: &str) -> Result<String, Problem> {
    let is_shared = |f: &&Found| f.shared.is_some() || f.payload().audience == Audience::Shared;
    let shared = notes.view()?.find_all(name).is_ok_and(|facts| facts.iter().any(is_shared));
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

/// The store of files of this project. `None` when there is none, and then none is made.
fn files_of(notes: &NoteStore) -> Option<FactStore> {
    let root = notes.repo().root();
    crate::shared::places::facts(root).is_dir().then(|| FactStore::open(root.to_str())).flatten()
}

/// The names of the facts in files that an import would take.
pub fn not_imported(notes: &NoteStore) -> Result<Vec<String>, Problem> {
    let Some(files) = files_of(notes) else { return Ok(Vec::new()) };
    notes.to_import(&files)
}

/// The line about them below a list.
pub fn in_files(names: &[String]) -> Option<String> {
    (!names.is_empty()).then(|| {
        format!("{} fact(s) are only in files and not used: {}. `chennai memory import` takes them over", names.len(), names.join(", "))
    })
}

/// Take over the facts of the store of files. Those that chennai did not write for this user are left.
pub fn import(notes: &NoteStore) -> Result<Imported, Problem> {
    let Some(files) = files_of(notes) else { return Ok(Imported::default()) };
    let mut came = notes.import(&files)?;
    let why = "chennai did not write this file for you, or it was changed; read it, and then \
               `CHENNAI_MEMORY_STORE=files chennai memory trust <name>` accepts it";
    came.left.extend(files.foreign().into_iter().map(|name| (record::clean_line(&name), why.to_string())));
    Ok(came)
}

/// What an import came to, in words.
pub fn imported(came: &Imported) -> String {
    let mut lines = vec![match came.taken.len() + came.known.len() + came.forgotten.len() + came.left.len() {
        0 => "there are no facts in files".into(),
        _ => format!("{} fact(s) taken over. The files stay as they are", came.taken.len()),
    }];
    if !came.known.is_empty() {
        lines.push(format!("{} were here already", came.known.len()));
    }
    if !came.forgotten.is_empty() {
        let names = came.forgotten.join(", ");
        lines.push(format!("{} stay forgotten, as you forgot them here: {names}. `chennai memory save` adds one again", came.forgotten.len()));
    }
    lines.extend(came.left.iter().map(|(name, why)| format!("not taken: {name}: {why}")));
    lines.join("\n")
}
