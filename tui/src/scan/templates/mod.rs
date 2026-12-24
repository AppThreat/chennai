//! Templates of pages, which no analyzer reads. Each one is read with the syntax of its language for the
//! values that it writes without escaping them, the names are followed to the calls that render it, and a
//! value that a request or a query gives is a finding. No analyzer follows a value into a template, so
//! such a finding is never proven.
//!
//! A template is text of the project and is not trusted: the size of files, their number and the number of
//! templates that one of them brings in are limited, and a name only picks one of the files of the project.

mod html;
mod render;
mod syntax;
mod value;
#[cfg(test)]
mod tests;

use super::files;
use super::rules::{RULES, Rule};
use super::source::Sources;
use super::{is_example, is_test};
use crate::agent::change::Change;
use crate::agent::finding::{Confidence, Finding, Location};
use crate::agent::markdown::{clip, visible};
use crate::agent::proof::{Analyzer, FlowPath, FlowStep, Proof, ProofKind, ProofState};
use crate::agent::shell::confine_path;
use html::Context;
use regex::Regex;
use render::{Code, Global, Project, Render, Settings, extension};
use std::cell::{Cell, RefCell};
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::sync::LazyLock;
use syntax::{Lang, Template, Value};
use value::{Names, Origin, Step, origin};

/// Larger files are data or generated.
const MAX_BYTES: u64 = 1024 * 1024;
/// The most templates that are read.
const MAX_TEMPLATES: usize = 5000;
/// The most source files that are searched for the calls that render them.
const MAX_CODE: usize = 20_000;
/// The most templates that one call brings in, through includes and parents.
const MAX_REACHED: usize = 100;
/// The most calls that are read for one template.
const MAX_CALLS: usize = 100;
/// Source files with longer lines are generated, and are not searched.
const MAX_CODE_LINE: usize = 5000;
/// The most places that a sentence names.
const MAX_PLACES: usize = 20;
/// The most names of a template that follow from another one.
const MAX_ALIASES: usize = 5;
/// The rule under which the findings are reported.
const RULE: &str = "cross-site-scripting";

/// The endings of templates that are read.
const ENDINGS: &[&str] = &[
    "html", "htm", "ejs", "pug", "jade", "hbs", "handlebars", "mustache", "twig", "jinja", "jinja2", "j2", "njk",
    "swig", "erb", "jsp", "jspx", "jspf", "tmpl", "gohtml", "tpl", "cshtml", "razor",
];
/// The endings of templates that are only searched for lines that look unescaped.
const OTHER_ENDINGS: &[&str] = &["haml", "ftl", "vm"];

/// How the templates that are not read write a value as it is.
static OTHER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\?no_esc|!=|v-html=|\.html_safe|\$!?\{?\w+").unwrap());

/// What the templates of a project show.
#[derive(Default)]
pub struct Pages {
    pub findings: Vec<Finding>,
    /// What was not assessed or not reported, in sentences.
    pub notes: Vec<String>,
    /// Some templates were not read.
    pub incomplete: bool,
    /// The fingerprints of findings with a step in the change that is looked at.
    pub changed_paths: BTreeSet<String>,
}

struct Page {
    file: String,
    lang: Lang,
    template: Template,
}

/// The values of one template under the calls that render it.
struct InTemplate<'a, 'r> {
    project: &'a Project<'r>,
    globals: &'a [Global],
    page: &'a Page,
    render: Option<&'a Render>,
    line: u32,
}

impl InTemplate<'_, '_> {
    fn of(&self, expr: &str, depth: usize) -> Origin {
        let expr = plain(self.page, expr, self.line);
        origin(&expr, self, depth)
    }
}

impl Names for InTemplate<'_, '_> {
    fn name(&self, name: &str, path: &str, depth: usize) -> Origin {
        // Names that hold what every request brings.
        if matches!(name, "params" | "param") {
            return Origin::Request(self.here());
        }
        if depth <= MAX_ALIASES
            && let Some(alias) = self.page.template.alias(name, self.line)
        {
            if alias.of.ends_with("macro()") {
                return Origin::Unknown(format!("`{name}` is an argument of a macro"));
            }
            let taken = match path {
                "" => alias.of.clone(),
                path => format!("{}.{path}", alias.of),
            };
            // `{% set a = a|upper %}` names itself.
            let own = alias.of.split(['.', '|', '(']).next() == Some(name);
            if !own {
                return self.of(&taken, depth + 1);
            }
        }
        let none = |why: &str| Origin::Unknown(why.to_string());
        let Some(render) = self.render else { return none("no call that renders this template was found") };
        if !render.page {
            return none("the text that the template makes is not seen to be sent as a page");
        }
        render::passed(self.project, render, self.globals, name, path).unwrap_or(Origin::Absent)
    }

    fn here(&self) -> Step {
        Step { file: self.page.file.clone(), line: self.line }
    }
}

/// The expression of a template as one of the code: names without the marks of the language.
fn plain(page: &Page, expr: &str, line: u32) -> String {
    let expr = expr.trim();
    match page.lang {
        Lang::Go => {
            static DOT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(^|[\s(,])(\$?)\.(\w*)").unwrap());
            let dot = page.template.alias("", line).map(|a| plain(page, &a.of, a.from.saturating_sub(1)));
            DOT.replace_all(expr, |c: &regex::Captures| {
                // `$.a` is taken from what the template got, and `.a` from what is around it.
                let around = dot.as_deref().filter(|_| c[2].is_empty());
                let name = match (around, &c[3]) {
                    (Some(around), "") => around.to_string(),
                    (Some(around), name) => format!("{around}.{name}"),
                    (None, "") => "data".to_string(),
                    (None, name) => name.to_string(),
                };
                format!("{}{name}", &c[1])
            })
            .replace('$', "")
        }
        Lang::Handlebars => {
            let name = expr.trim_start_matches("../").trim_start_matches("this.");
            match page.template.alias("", line) {
                Some(of) if !expr.starts_with("../") && !name.contains('(') && !name.starts_with('@') => {
                    let of = of.of.trim_start_matches("this.");
                    if name == "this" { of.to_string() } else { format!("{of}.{name}") }
                }
                _ => name.to_string(),
            }
        }
        Lang::Thymeleaf => expr.replace('#', "").to_string(),
        Lang::Ejs => expr.replace("locals.", ""),
        // Ruby calls without brackets, as in `raw sanitize(@a)`.
        Lang::Erb => {
            let expr = expr.replace(".html_safe", "").replace('@', "");
            match expr.split_once(' ') {
                Some((call, rest)) if call.chars().all(|c| c.is_alphanumeric() || c == '_') => {
                    format!("{call}({rest})")
                }
                _ => expr,
            }
        }
        Lang::Razor => expr.replace("Model.", "").replace("ViewBag.", ""),
        Lang::Blade => expr.replace('$', "").replace("->", "."),
        _ => expr.to_string(),
    }
}

/// Filters after which a value holds no markup that it did not have.
fn cleaning_filter(filter: &str, context: Context) -> bool {
    const FILTERS: &[&str] = &[
        "e", "escape", "forceescape", "escapejs", "tojson", "json_script", "urlencode", "url_encode", "length", "count",
        "wordcount", "int", "float", "round", "abs", "filesizeformat", "date", "time", "timesince", "timeuntil",
        "number_format", "floatformat", "pluralize", "yesno", "urlize", "urlizetrunc", "linebreaks", "linebreaksbr",
        "html", "js", "urlquery", "sanitize", "bleach", "striptags_and_escape", "cgi_escape", "h", "len", "printf_q",
    ];
    // PHP writes `/` as `\/`, so the text cannot end its script.
    FILTERS.contains(&filter) || filter == "json_encode" && context == Context::Script
}

/// Whether what an expression writes is made by the framework and is no value of anybody.
fn is_helper(expr: &str) -> bool {
    static HELPER: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"(?i)^[\w.$]*(?:csrf|xsrf|authenticity)\w*|^(?:include|partial|render|yield|block|super|caller|body|content_for|csrf_meta_tags|javascript_include_tag|stylesheet_link_tag|asset|url_for|static|outlet|stylesheets|scripts|styles|flash_messages)\b\s*(?:\(|$)",
            r"|^(?:block\.super|super\(\)|csrf_field\(.*|method_field\(.*)$|\.length$|\.count\(\)$|\.size\(\)$",
        ))
        .unwrap()
    });
    HELPER.is_match(expr.trim())
}

/// What one value of a template is under one call: whether it is unescaped there, and its origin.
fn judge(context: &InTemplate, value: &Value) -> Option<Origin> {
    let plain_render = context.render.is_some_and(|r| r.plain);
    let markup = context.page.lang == Lang::Go
        && value.expr.split(['(', ' ']).next().is_some_and(|f| context.markup(f));
    let raw = value.raw || plain_render || markup;
    // Escaping as for HTML does not protect a script, nor the start of an address.
    let weak = !raw
        && context.page.lang != Lang::Go
        && matches!(value.context, Context::Script | Context::Url);
    if !raw && !weak {
        return None;
    }
    // Only what comes before the switching off of the escaping can clean the value.
    let filters: Vec<&str> =
        value.filters.iter().map(String::as_str).take_while(|f| !matches!(*f, "safe" | "raw" | "safeseq")).collect();
    let weak_cleaned = value.filters.iter().any(|f| matches!(f.as_str(), "tojson" | "urlencode" | "url_encode" | "escapejs" | "json_encode"));
    if weak && weak_cleaned {
        return Some(Origin::Cleaned("a filter for this place".into()));
    }
    if raw
        && let Some(filter) = filters.iter().find(|f| cleaning_filter(f, value.context))
    {
        return Some(Origin::Cleaned(format!("|{filter}")));
    }
    let found = if markup {
        let arguments = value.expr.split_once('(').map_or("", |(_, a)| a.trim_end_matches(')'));
        context.of(arguments, 0)
    } else {
        context.of(&value.expr, 0)
    };
    // An escaped value matters only when a request chooses it whole.
    match found {
        Origin::Request(_) if weak => Some(found),
        _ if weak => None,
        _ => Some(found),
    }
}

impl InTemplate<'_, '_> {
    fn markup(&self, function: &str) -> bool {
        self.project.markup.contains(function)
    }
}

/// The templates that `name` of a call in `caller` can stand for: the nearest of those that end so.
fn resolve(pages: &[Page], by_name: &HashMap<&str, Vec<usize>>, name: &str, caller: &str) -> Vec<usize> {
    let name = name.trim_start_matches(['/', '~', '.']).trim_start_matches('/');
    if name.is_empty() || name.contains("..") {
        return Vec::new();
    }
    // `a/b.*` of `ParseGlob`.
    if let Some((folder, end)) = name.split_once('*') {
        let found = pages.iter().enumerate().filter(|(_, p)| p.file.contains(folder) && p.file.ends_with(end));
        return found.map(|(i, _)| i).take(MAX_REACHED).collect();
    }
    let last = name.rsplit('/').next().unwrap_or(name);
    let stem = last.split('.').next().unwrap_or(last);
    let candidates = by_name.get(stem).map(Vec::as_slice).unwrap_or(&[]);
    let fits = |file: &str| {
        let ends = |whole: &str| whole == name || whole.ends_with(&format!("/{name}"));
        // With its ending, or without the endings, as `user/show` for `user/show.html.erb`.
        let without = file.rsplit_once('/').map_or_else(
            || file.split('.').next().unwrap_or(file).to_string(),
            |(folder, f)| format!("{folder}/{}", f.split('.').next().unwrap_or(f)),
        );
        ends(file) || ends(&without) || file.to_lowercase().ends_with(&format!("/{}", name.to_lowercase())) || ends(&without.to_lowercase())
    };
    let score = |file: &str| {
        let (a, b): (Vec<&str>, Vec<&str>) = (file.split('/').collect(), caller.split('/').collect());
        let common = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
        let shared = a.iter().filter(|p| b.contains(p)).count();
        let in_folder = a.iter().any(|p| matches!(*p, "templates" | "views" | "view" | "Views"));
        (common, shared, in_folder)
    };
    let mut found: Vec<usize> = candidates.iter().copied().filter(|i| fits(&pages[*i].file)).collect();
    let best = found.iter().map(|i| score(&pages[*i].file)).max();
    found.retain(|i| Some(score(&pages[*i].file)) == best);
    found
}

/// The calls that render each template, those of the templates that bring it in included.
fn reached(pages: &[Page], renders: &[Render], files: &[Code]) -> Vec<Vec<usize>> {
    let mut by_name: HashMap<&str, Vec<usize>> = HashMap::new();
    for (i, page) in pages.iter().enumerate() {
        let name = page.file.rsplit('/').next().unwrap_or(&page.file);
        by_name.entry(name.split('.').next().unwrap_or(name)).or_default().push(i);
    }
    // `views/layout.hbs` is around every view of its folder.
    let layouts: Vec<usize> = (0..pages.len())
        .filter(|i| {
            let file = &pages[*i].file;
            let name = file.rsplit('/').next().unwrap_or(file);
            matches!(pages[*i].lang, Lang::Handlebars | Lang::Ejs) && name.split('.').next() == Some("layout")
        })
        .collect();
    let mut found = vec![Vec::new(); pages.len()];
    for (r, render) in renders.iter().enumerate() {
        let caller = &files[render.file].file;
        let mut pending: Vec<usize> =
            render.templates.iter().flat_map(|n| resolve(pages, &by_name, n, caller)).collect();
        for layout in &layouts {
            let folder = pages[*layout].file.rsplit_once('/').map_or("", |(f, _)| f);
            if pending.iter().any(|i| pages[*i].file.starts_with(folder)) {
                pending.push(*layout);
            }
        }
        let mut seen = BTreeSet::new();
        while let Some(i) = pending.pop() {
            if seen.len() >= MAX_REACHED || !seen.insert(i) {
                continue;
            }
            found[i].push(r);
            for name in &pages[i].template.uses {
                pending.extend(resolve(pages, &by_name, name, &pages[i].file));
            }
        }
    }
    found
}

struct Read {
    pages: Vec<Page>,
    /// Lines of templates of other languages that look unescaped.
    other: Vec<String>,
    large: Vec<String>,
}

fn read_text(root: &Path, file: &str) -> Result<String, bool> {
    let path = confine_path(root, file).map_err(|_| false)?;
    let metadata = path.metadata().map_err(|_| false)?;
    if !metadata.is_file() {
        return Err(false);
    }
    if metadata.len() > MAX_BYTES {
        return Err(true);
    }
    std::fs::read(path).map(|b| String::from_utf8_lossy(&b).into_owned()).map_err(|_| false)
}

fn templates(root: &Path, files: &[String], result: &mut Pages) -> Read {
    let go_project = files.iter().any(|f| f.ends_with(".go"));
    let mut read = Read { pages: Vec::new(), other: Vec::new(), large: Vec::new() };
    let mut unread = Vec::new();
    let mut left = 0;
    for file in files {
        let end = extension(file).to_lowercase();
        let other = OTHER_ENDINGS.contains(&end.as_str());
        if !other && !ENDINGS.contains(&end.as_str()) && !file.ends_with(".blade.php") {
            continue;
        }
        if read.pages.len() >= MAX_TEMPLATES {
            left += 1;
            continue;
        }
        let text = match read_text(root, file) {
            Ok(text) => text,
            Err(true) => {
                read.large.push(file.clone());
                continue;
            }
            Err(false) => {
                unread.push(file.clone());
                continue;
            }
        };
        if other {
            let lines = text.lines().enumerate().filter(|(_, l)| l.len() <= 1000 && OTHER.is_match(l));
            read.other.extend(lines.map(|(i, _)| format!("{file}:{}", i + 1)));
        } else if let Some(lang) = syntax::language(file, &text, go_project) {
            read.pages.push(Page { file: file.clone(), lang, template: syntax::read(lang, &text) });
        }
    }
    let mut too = |places: &[String], what: &str| {
        if !places.is_empty() {
            result.incomplete = true;
            result.notes.push(format!("{} template(s) {what}, so they were not assessed: {}.", places.len(), first_of(places)));
        }
    };
    too(&unread, "could not be read");
    too(&read.large, "are too large");
    if left > 0 {
        result.incomplete = true;
        result.notes.push(format!("{left} template(s) were not read, because a scan reads no more than {MAX_TEMPLATES}."));
    }
    read
}

fn first_of(places: &[String]) -> String {
    let more = places.len().saturating_sub(MAX_PLACES);
    let shown = places.iter().take(MAX_PLACES).cloned().collect::<Vec<_>>().join(", ");
    if more > 0 { format!("{shown} and {more} more") } else { shown }
}

/// Read the templates of the project and report where input reaches a value that they do not escape.
pub fn read(root: &Path, reports_dir: &Path, change: Option<&Change>) -> Pages {
    let mut result = Pages::default();
    // The scan of the text says when there are too many files.
    let Some(files) = files::own_files(root, reports_dir) else { return result };
    let Read { pages, other, .. } = templates(root, &files, &mut result);
    if !other.is_empty() {
        result.notes.push(format!(
            "These lines of templates that are not read may write a value without escaping it, and nobody looked \
             at where it comes from: {}.",
            first_of(&other)
        ));
    }
    if pages.is_empty() {
        return result;
    }
    let root_text = root.to_string_lossy().into_owned();
    let mut settings = Settings::default();
    let mut code = Vec::new();
    let sources = files.iter().filter(|f| files::is_source(f) && !f.ends_with(".blade.php"));
    for file in sources.take(MAX_CODE) {
        if let Ok(text) = read_text(root, file)
            && text.lines().all(|l| l.len() <= MAX_CODE_LINE)
        {
            let file = Code::new(file.clone(), &text);
            settings.read(&file);
            code.push(file);
        }
    }
    let project = Project { files: code, sources: RefCell::new(Sources::new(Some(&root_text))), markup: settings.markup.clone(), lookups: Cell::new(0) };
    let (mut renders, mut globals) = (Vec::new(), Vec::new());
    for file in 0..project.files.len() {
        render::renders(&project, file, &settings, &mut renders);
        render::globals(&project, file, &mut globals);
    }
    // ERB of Rails escapes, and plain ERB does not.
    for render in &mut renders {
        render.plain |= extension(&project.files[render.file].file) == "rb" && !settings.rails;
    }
    let reached = reached(&pages, &renders, &project.files);
    report(&project, &pages, &renders, &globals, &reached, &root_text, change, &mut result);
    result.notes.push(format!(
        "{} template(s) of pages were read for values that are written without escaping. What their scripts do \
         was not analyzed.",
        pages.len()
    ));
    result
}

/// The best origin of one value, with the call that gives it.
fn best<'a>(
    project: &'a Project,
    globals: &'a [Global],
    page: &'a Page,
    renders: &'a [Render],
    reached: &[usize],
    value: &Value,
) -> Option<(Origin, Option<&'a Render>)> {
    let calls: Vec<Option<&Render>> = match reached {
        [] => vec![None],
        calls => calls.iter().take(MAX_CALLS).map(|r| Some(&renders[*r])).collect(),
    };
    let mut found: Option<(Origin, Option<&Render>)> = None;
    for render in calls {
        let context = InTemplate { project, globals, page, render, line: value.line };
        project.lookups.set(0);
        let Some(origin) = judge(&context, value) else { continue };
        found = match found.take() {
            Some((old, call)) if old.clone().or(origin.clone()) == old => Some((old, call)),
            _ => Some((origin, render)),
        };
    }
    found
}

#[allow(clippy::too_many_arguments)]
fn report(
    project: &Project,
    pages: &[Page],
    renders: &[Render],
    globals: &[Global],
    reached: &[Vec<usize>],
    root: &str,
    change: Option<&Change>,
    result: &mut Pages,
) {
    let Some(rule) = RULES.iter().find(|r| r.id == RULE) else { return };
    let mut unknown: Vec<String> = Vec::new();
    let mut stored: BTreeSet<String> = BTreeSet::new();
    let mut left: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (page, calls) in pages.iter().zip(reached) {
        if calls.len() > MAX_CALLS && !page.template.values.is_empty() {
            result.notes.push(format!(
                "{} calls render {}, and only {MAX_CALLS} of them were read for its values.",
                calls.len(),
                page.file
            ));
        }
        // One finding for each line, with the places that the other values of the line come from.
        let mut lines: BTreeMap<u32, Finding> = BTreeMap::new();
        for value in &page.template.values {
            if is_helper(&value.expr) {
                continue;
            }
            let Some((origin, render)) = best(project, globals, page, renders, calls, value) else { continue };
            let place = format!("{}:{}", page.file, value.line);
            let shown = visible(&clip(&value.expr, 60));
            let (step, is_stored) = match origin {
                Origin::Request(step) => (step, false),
                Origin::Stored(step) => (step, true),
                Origin::Constant => {
                    left.entry("the value is a fixed text".into()).or_default().insert(place);
                    continue;
                }
                Origin::Cleaned(by) => {
                    left.entry(format!("`{}` is used on the value first", visible(&clip(&by, 40)))).or_default().insert(place);
                    continue;
                }
                Origin::Absent => {
                    unknown.push(format!("{place} (`{shown}`: no call that renders this template passes it)"));
                    continue;
                }
                Origin::Unknown(why) => {
                    unknown.push(format!("{place} (`{shown}`: {})", visible(&clip(&why, 100))));
                    continue;
                }
            };
            if is_test(&page.file) || is_test(&step.file) {
                left.entry("the template or the call is in a test".into()).or_default().insert(place);
                continue;
            }
            if is_example(&page.file) || is_example(&step.file) {
                left.entry("the template or the call is in an example".into()).or_default().insert(place);
                continue;
            }
            if is_stored {
                stored.insert(place);
            }
            let finding = finding(project, rule, page, value, &step, is_stored, render, root);
            let steps = finding.proof.witness.iter().flat_map(|w| &w.steps);
            if change.is_some_and(|c| steps.into_iter().any(|s| c.holds(&s.file, s.line))) {
                result.changed_paths.insert(finding.fingerprint.clone());
            }
            match lines.entry(value.line) {
                Entry::Vacant(line) => {
                    line.insert(finding);
                }
                Entry::Occupied(mut line) => {
                    let kept = line.get_mut();
                    // A request counts before stored data.
                    let other = match finding.confidence < kept.confidence {
                        true => std::mem::replace(kept, finding),
                        false => finding,
                    };
                    let known = std::iter::once(&kept.source).chain(&kept.other_sources);
                    if !known.into_iter().any(|s| (&s.file, s.line) == (&other.source.file, other.source.line)) {
                        kept.other_sources.push(other.source);
                    }
                }
            }
        }
        result.findings.extend(lines.into_values());
    }
    let asserted: BTreeSet<String> = result
        .findings
        .iter()
        .filter(|f| f.confidence == Confidence::Plausible)
        .map(|f| format!("{}:{}", f.sink.file, f.sink.line.unwrap_or(0)))
        .collect();
    stored.retain(|place| !asserted.contains(place));
    if !stored.is_empty() {
        let places: Vec<String> = stored.into_iter().collect();
        result.notes.push(format!(
            "{} value(s) from a query are written without escaping. Who can write the stored data was not \
             assessed, so these are findings of low confidence: {}.",
            places.len(),
            first_of(&places)
        ));
    }
    for (reason, places) in left {
        let places: Vec<String> = places.into_iter().collect();
        result.notes.push(format!(
            "The rule {RULE} did not report {} value(s) that templates write, because {reason}: {}.",
            places.len(),
            first_of(&places)
        ));
    }
    if !unknown.is_empty() {
        result.notes.push(format!(
            "{} value(s) are written into pages without escaping and were not connected with input, so they were \
             not assessed: {}.",
            unknown.len(),
            first_of(&unknown)
        ));
    }
}

#[allow(clippy::too_many_arguments)]
fn finding(
    project: &Project,
    rule: &Rule,
    page: &Page,
    value: &Value,
    from: &Step,
    stored: bool,
    render: Option<&Render>,
    root: &str,
) -> Finding {
    let code = |file: &str, line: u32| {
        let text = project.sources.borrow_mut().statement_at(file, line);
        clip(text.trim(), 200)
    };
    let step = |file: &str, line: u32| FlowStep {
        file: file.to_string(),
        line: Some(line),
        method: String::new(),
        code: code(file, line),
    };
    let mut steps = vec![step(&from.file, from.line)];
    let call = render.map(|r| (project.files[r.file].file.clone(), r.line));
    if let Some((file, line)) = &call
        && (file, *line) != (&from.file, from.line)
    {
        steps.push(step(file, *line));
    }
    if (from.file.as_str(), from.line) != (page.file.as_str(), value.line) {
        steps.push(step(&page.file, value.line));
    }
    let tag = if stored { "stored-data" } else { "framework-input" };
    let source = Location { file: from.file.clone(), line: Some(from.line), tag: Some(tag.into()) };
    let sink = Location { file: page.file.clone(), line: Some(value.line), tag: Some("template".into()) };
    let what = if stored { "Stored data" } else { "Untrusted input" };
    let place = value.context.words();
    let how = if value.raw || render.is_some_and(|r| r.plain) {
        format!("a page without being escaped, in {place}")
    } else {
        format!("{place} of a page, where escaping for HTML does not protect")
    };
    let through = match &call {
        Some((file, line)) => format!("the call at {file}:{line} passes it to the template"),
        None => "the template reads it itself".to_string(),
    };
    let reason = format!(
        "read from the text: {through}, which writes `{}`; no analyzer followed the value into the template",
        visible(&clip(&value.expr, 60))
    );
    let analyzer = Analyzer { name: "chennai".into(), version: None, roots: Vec::new() };
    let mut proof = Proof::without_witness(
        ProofKind::Dataflow,
        ProofState::NotAssessed,
        &format!("rule {RULE} in {}:{}", page.file, value.line),
        reason,
        Some(analyzer),
    );
    proof.witness = Some(FlowPath { id: None, steps });
    let mut finding = Finding {
        id: String::new(),
        fingerprint: String::new(),
        title: format!("{what} reaches {how}"),
        severity: rule.severity.clone(),
        cwe: Some(rule.cwe.to_string()),
        confidence: if stored { Confidence::Low } else { Confidence::Plausible },
        asserted: false,
        source,
        sink,
        other_sources: Vec::new(),
        other_sinks: Vec::new(),
        proof,
        sanitizers_checked: Vec::new(),
        grounded_by: Some(format!("the rule {} of chennai scan", rule.id)),
        remediation: Some(rule.remediation.to_string()),
        review: None,
        reproduction: None,
        rating: None,
        group: None,
        scope: Default::default(),
        triage: None,
        code_digest: None,
    };
    finding.settle(Some(root));
    finding
}
