use super::{Pages, read};
use crate::agent::finding::Confidence;
use crate::agent::proof::ProofState;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

fn samples() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/scan/templates")
}

fn scan(root: &Path) -> Pages {
    read(root, &root.join(".chen"), None)
}

/// The `file:line` of each line of a sample with `mark`.
fn marked(root: &Path, directory: &Path, mark: &str, found: &mut BTreeSet<String>) {
    for entry in std::fs::read_dir(directory).unwrap().flatten() {
        let path = entry.path();
        if path.is_dir() {
            marked(root, &path, mark, found);
            continue;
        }
        let file = path.strip_prefix(root).unwrap().to_string_lossy().replace('\\', "/");
        let text = std::fs::read_to_string(&path).unwrap();
        found.extend(text.lines().enumerate().filter(|(_, l)| l.contains(mark)).map(|(i, _)| format!("{file}:{}", i + 1)));
    }
}

fn lines(pages: &Pages, confidence: Confidence) -> BTreeSet<String> {
    let found = pages.findings.iter().filter(|f| f.confidence == confidence);
    found.map(|f| format!("{}:{}", f.sink.file, f.sink.line.unwrap())).collect()
}

#[test]
fn every_language_reports_the_marked_lines_of_its_sample_and_no_other() {
    for sample in ["jinja", "django", "ejs", "handlebars", "pug", "thymeleaf", "jsp", "erb", "twig", "go", "go-html", "blade"] {
        let root = samples().join(sample);
        let pages = scan(&root);
        for (mark, confidence) in [("scan: cross-site-scripting", Confidence::Plausible), ("stored: cross-site-scripting", Confidence::Low)] {
            let mut expected = BTreeSet::new();
            marked(&root, &root, mark, &mut expected);
            assert_eq!(lines(&pages, confidence), expected, "{sample}: {:#?}", pages.notes);
        }
    }
}

#[test]
fn a_finding_shows_the_input_the_call_and_the_line_of_the_template_and_is_not_proven() {
    let pages = scan(&samples().join("jinja"));
    let finding = pages.findings.iter().find(|f| f.sink.file == "templates/search.html").unwrap();
    assert_eq!(finding.proof.state, ProofState::NotAssessed);
    assert!(finding.asserted);
    let witness = finding.proof.witness.as_ref().unwrap();
    let places: Vec<_> = witness.steps.iter().map(|s| (s.file.as_str(), s.line.unwrap())).collect();
    assert_eq!(places, [("app.py", 9), ("app.py", 10), ("templates/search.html", finding.sink.line.unwrap())]);
}

#[test]
fn what_is_not_reported_is_said_with_the_reason() {
    let notes = scan(&samples().join("jinja")).notes.join("\n");
    assert!(notes.contains("`escape()` is used on the value first: templates/search.html:5"), "{notes}");
    assert!(notes.contains("the value is a fixed text: templates/base.html:2"), "{notes}");
    assert!(notes.contains("templates/part.html:3 (`unknown`: no call that renders this template passes it)"), "{notes}");
    assert!(notes.contains("from a query") && notes.contains("templates/comments.html:2"), "{notes}");
}

#[test]
fn templates_that_name_each_other_or_leave_the_project_end() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("project");
    std::fs::create_dir_all(root.join("templates")).unwrap();
    std::fs::write(dir.path().join("outside.html"), "{{ q|safe }}\n").unwrap();
    let write = |name: &str, text: &str| std::fs::write(root.join(name), text).unwrap();
    write("app.py", "@app.route('/')\ndef a():\n    return render_template('a.html', q=request.args['q'])\n");
    write("templates/a.html", "{% include \"b.html\" %}\n{% include \"../../outside.html\" %}\n");
    write("templates/b.html", "{% include \"a.html\" %}\n{{ q|safe }}\n{{ deep|safe }}\n");
    #[cfg(unix)]
    std::os::unix::fs::symlink(dir.path().join("outside.html"), root.join("templates/outside.html")).unwrap();
    let pages = scan(&root);
    let found: Vec<_> = pages.findings.iter().map(|f| (f.sink.file.as_str(), f.sink.line.unwrap())).collect();
    assert_eq!(found, [("templates/b.html", 2)], "{:?}", pages.notes);
    assert!(!pages.notes.iter().any(|n| n.contains("outside.html:")), "{:?}", pages.notes);
}

#[test]
fn a_call_over_several_lines_is_read_whole() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("templates")).unwrap();
    std::fs::write(dir.path().join("views.py"), "def read(request):\n    return render(\n        request,\n        \"read.html\",\n        {\n            \"text\": request.GET[\"t\"],\n        },\n    )\n").unwrap();
    std::fs::write(dir.path().join("urls.py"), "urlpatterns = [path(\"read\", views.read)]\n").unwrap();
    std::fs::write(dir.path().join("templates/read.html"), "{{ text|safe }}\n").unwrap();
    assert_eq!(lines(&scan(dir.path()), Confidence::Plausible), BTreeSet::from(["templates/read.html:1".to_string()]));
}

#[test]
fn a_large_template_and_code_whose_names_come_from_many_others_end() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("templates")).unwrap();
    let write = |name: &str, text: String| std::fs::write(dir.path().join(name), text).unwrap();
    let names: Vec<String> = (0..40).map(|i| format!("v{i}")).collect();
    let mut code = String::from("@app.route('/')\ndef a():\n");
    for name in &names {
        code.push_str(&format!("    {name} = {}\n", names.join(" + ")));
    }
    code.push_str("    return render_template('a.html', q=v1)\n");
    write("app.py", code);
    write("templates/a.html", "{{ q|safe }}\n".repeat(20_000));
    write("templates/b.html", "<p>[(${a})]</p><p th:text=\"x\">{{".repeat(20_000));
    let started = std::time::Instant::now();
    scan(dir.path());
    assert!(started.elapsed().as_secs() < 60, "{:?}", started.elapsed());
}

/// The files of a sample, with their text.
fn texts(directory: &Path, root: &Path, found: &mut Vec<(PathBuf, String)>) {
    for entry in std::fs::read_dir(directory).unwrap().flatten() {
        let path = entry.path();
        if path.is_dir() {
            texts(&path, root, found);
        } else {
            let text = std::fs::read_to_string(&path).unwrap();
            found.push((path.strip_prefix(root).unwrap().to_path_buf(), text));
        }
    }
    found.sort();
}

#[test]
fn broken_templates_and_code_are_read_without_a_crash() {
    const PIECES: [&str; 22] = [
        "(", ")", "[", "{", "}", "\"", "'", "`", "é", "(é", "[\"é", "{{", "{%", "<%=", "${", "!=", "#{", "{é", "=", "<", "\n", "{{{ é",
    ];
    let rounds: usize = std::env::var("CHENNAI_TEMPLATE_ROUNDS").ok().and_then(|n| n.parse().ok()).unwrap_or(60);
    std::thread::scope(|scope| {
        for sample in std::fs::read_dir(samples()).unwrap().flatten().map(|e| e.path()).filter(|p| p.is_dir()) {
            scope.spawn(move || {
                let mut files = Vec::new();
                texts(&sample, &sample, &mut files);
                let work = tempfile::tempdir().unwrap();
                for (file, text) in &files {
                    std::fs::create_dir_all(work.path().join(file).parent().unwrap()).unwrap();
                    std::fs::write(work.path().join(file), text).unwrap();
                }
                // Always the same numbers, so that a failure can be repeated.
                let mut seed = 0x9e37_79b9_u64;
                let mut next = |below: usize| {
                    seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
                    (seed >> 33) as usize % below.max(1)
                };
                for round in 0..rounds {
                    let (file, text) = &files[next(files.len())];
                    let mut broken = text.clone();
                    let mut place = |text: &str| (next(text.len() + 1)..=text.len()).find(|i| text.is_char_boundary(*i)).unwrap();
                    let at = place(&broken);
                    match round % 3 {
                        0 => broken.truncate(at),
                        _ => broken.insert_str(at, PIECES[round % PIECES.len()]),
                    }
                    let at = place(&broken);
                    broken.insert_str(at, PIECES[(round / 3) % PIECES.len()]);
                    std::fs::write(work.path().join(file), &broken).unwrap();
                    let read = std::panic::catch_unwind(|| scan(work.path()));
                    assert!(read.is_ok(), "{} of {} in round {round}:\n{broken}", file.display(), sample.display());
                    std::fs::write(work.path().join(file), text).unwrap();
                }
            });
        }
    });
}
