use super::*;

fn oid(c: char) -> String {
    c.to_string().repeat(40)
}

fn draft() -> Draft {
    Draft {
        v: 0,
        rev: 1,
        op: Op::Set,
        audience: Audience::Private,
        scope: Scope::Project,
        label: None,
        object: oid('a'),
        root: vec![oid('b')],
        commit: oid('c'),
        name: "login".into(),
        description: "How a login works".into(),
        fact_type: FactType::Project,
        grounded_by: Some("atom_flows".into()),
        confidence: Some("high".into()),
        origin: Origin::User,
        refs: vec![FileRef { path: "src/a.rs".into(), line: Some(3), sha256: Some("d".repeat(64)) }],
        created: "2026-01-02T03:04:05Z".into(),
        updated: "2026-01-02T03:04:05Z".into(),
        body: "First line\n\tsecond \"line\"".into(),
    }
}

fn with(change: impl FnOnce(&mut Draft)) -> Draft {
    let mut draft = draft();
    change(&mut draft);
    draft
}

fn me() -> Signer {
    Signer::for_test(1)
}

fn line(draft: Draft) -> String {
    me().sign(&Payload::new(draft).unwrap()).unwrap()
}

/// A line whose payload was never checked, as a hostile author can sign one.
fn unchecked(draft: &Draft) -> String {
    me().sign_json(&serde_json::to_string(draft).unwrap())
}

fn parse(text: &str) -> Parsed {
    read_as(text, &me().key(), &oid('a'))
}

fn read_as(text: &str, key: &str, object: &str) -> Parsed {
    parse_note(text, key, Audience::Private, object, &mut Checks::default())
}

fn refusal(text: &str) -> Refusal {
    let parsed = parse(text);
    assert!(parsed.records.is_empty(), "{text}");
    assert_eq!(parsed.refused.len(), 1, "{text}");
    parsed.refused[0]
}

fn record(change: impl FnOnce(&mut Draft)) -> Record {
    parse(&line(with(change))).records.remove(0)
}

#[test]
fn a_signed_fact_is_read_as_it_was_written() {
    let payload = Payload::new(draft()).unwrap();
    let line = me().sign(&payload).unwrap();
    assert!(!line.contains('\n'));
    let parsed = parse(&format!("{line}\n\n{line}\n"));
    assert!(parsed.refused.is_empty());
    assert_eq!(parsed.records.len(), 1, "a line that is there twice is read once");
    let read = &parsed.records[0];
    assert_eq!((read.payload(), read.line(), read.key()), (&payload, line.as_str(), me().key().as_str()));
    assert_eq!(**read.payload(), with(|d| d.v = VERSION));
}

#[test]
fn the_user_signs_with_a_key_that_is_derived_from_the_state_key() {
    let signer = Signer::of_user().unwrap();
    assert_eq!(signer.key(), Signer::of_user().unwrap().key());
    assert!(is_key(&signer.key()));
    assert_ne!(signer.key(), Signer::for_test(7).key(), "the state key of the tests is not the seed itself");
}

#[test]
fn a_change_to_any_part_of_a_line_is_refused() {
    let line = line(with(|d| d.label = Some("main".into())));
    let start = line.find('{').unwrap();
    let json: serde_json::Value = serde_json::from_str(&line[start..]).unwrap();
    for (field, value) in json.as_object().unwrap() {
        let mut changed = json.clone();
        changed[field] = match value {
            serde_json::Value::Number(_) => 2.into(),
            serde_json::Value::Array(_) => serde_json::json!([]),
            _ => "other".into(),
        };
        assert_eq!(refusal(&format!("{}{changed}", &line[..start])), Refusal::Signature, "{field}");
    }
    assert_eq!(refusal(&line.replace("{\"v\"", "{ \"v\"")), Refusal::Signature);
    assert_eq!(refusal(&format!("{line} ")), Refusal::Signature);
    assert_eq!(refusal(&format!("{line}\r")), Refusal::Signature);

    let words: Vec<&str> = line.splitn(4, ' ').collect();
    let put = |at: usize, word: &str| {
        let mut words = words.clone();
        words[at] = word;
        words.join(" ")
    };
    let digit = if words[2].starts_with('0') { "1" } else { "0" };
    for signature in [format!("{digit}{}", &words[2][1..]), words[2].to_uppercase(), words[2][2..].into(), "0".repeat(128), "é".repeat(64)] {
        assert_eq!(refusal(&put(2, &signature)), Refusal::Signature);
    }
    let other = Signer::for_test(2).key();
    for key in [other.as_str(), &words[1].to_uppercase(), &words[1][..12], ""] {
        assert_eq!(refusal(&put(1, key)), Refusal::OtherAuthor);
    }
    assert_eq!(refusal(&put(0, "chennai2")), Refusal::Version);
    assert_eq!(refusal(&put(0, "chennai")), Refusal::NotARecord);
    assert_eq!(refusal("a note that a person wrote"), Refusal::NotARecord);
    assert_eq!(refusal(&line[..start - 1]), Refusal::NotARecord);
}

#[test]
fn a_line_does_not_count_for_another_author_or_object() {
    let line = line(draft());
    let other = Signer::for_test(2).key();
    let read = |text: &str, key: &str, object: &str| read_as(text, key, object).refused;
    assert_eq!(read(&line, &other, &oid('a')), [Refusal::OtherAuthor]);
    // With the other name put in, the signature is still that of the first author.
    assert_eq!(read(&line.replace(&me().key(), &other), &other, &oid('a')), [Refusal::Signature]);
    assert_eq!(read(&line, &me().key(), &oid('b')), [Refusal::OtherObject]);
    let weak = format!("01{}", "0".repeat(62));
    for key in ["", "abc", &weak, &me().key().to_uppercase()] {
        assert_eq!(read(&line.replace(&me().key(), key), key, &oid('a')), [Refusal::OtherAuthor], "{key}");
    }
}

#[test]
fn a_signature_made_for_another_purpose_does_not_fit() {
    let json = serde_json::to_string(&with(|d| d.v = VERSION)).unwrap();
    let signature = me().0.sign(json.as_bytes());
    let line = format!("{MAGIC} {} {} {json}", me().key(), hex(&signature.to_bytes()));
    assert_eq!(refusal(&line), Refusal::Signature);
}

type Change = Box<dyn Fn(&mut Draft)>;

fn change(change: impl Fn(&mut Draft) + 'static) -> Change {
    Box::new(change)
}

#[test]
fn every_limit_holds_when_writing_and_when_reading() {
    let file = |path: &str| FileRef { path: path.into(), line: None, sha256: None };
    let oids = |n: usize| (0..n).map(|n| format!("{n:040x}")).collect::<Vec<_>>();
    let at: Vec<Change> = vec![
        change(|d| d.name = "n".repeat(MAX_NAME)),
        change(|d| d.description = "é".repeat(MAX_DESCRIPTION)),
        change(|d| d.grounded_by = Some("é".repeat(MAX_GROUNDED_BY))),
        change(|d| d.confidence = Some("é".repeat(MAX_CONFIDENCE))),
        change(|d| d.body = "b".repeat(MAX_BODY)),
        change(|d| d.body = "\"".repeat(MAX_BODY)),
        change(|d| d.label = Some("l".repeat(MAX_LABEL))),
        change(move |d| d.refs = vec![file(&"p".repeat(MAX_PATH)); MAX_REFS]),
        change(move |d| d.root = oids(MAX_ROOTS)),
        change(|d| d.root = Vec::new()),
        change(|d| d.rev = u64::MAX),
        change(|d| (d.object, d.commit) = (oid('a'), "c".repeat(64))),
    ];
    for (n, change) in at.iter().enumerate() {
        let parsed = parse(&line(with(change)));
        assert_eq!((parsed.records.len(), parsed.refused.len()), (1, 0), "{n}");
    }

    let over: Vec<Change> = vec![
        change(|d| d.description = "é".repeat(MAX_DESCRIPTION + 1)),
        change(|d| d.grounded_by = Some("é".repeat(MAX_GROUNDED_BY + 1))),
        change(|d| d.confidence = Some("é".repeat(MAX_CONFIDENCE + 1))),
        change(|d| d.body = "b".repeat(MAX_BODY + 1)),
        change(|d| d.label = Some("l".repeat(MAX_LABEL + 1))),
        change(|d| d.label = Some(String::new())),
        change(|d| d.label = Some("--force".into())),
        change(|d| d.label = Some("ma\u{200b}in".into())),
        change(move |d| d.refs = vec![file("p"); MAX_REFS + 1]),
        change(move |d| d.refs = vec![file(&"p".repeat(MAX_PATH + 1))]),
        change(|d| d.refs[0].sha256 = Some("D".repeat(64))),
        change(|d| d.refs[0].sha256 = Some("d".repeat(63))),
        change(|d| d.rev = 0),
        change(|d| d.name = "/../".into()),
        change(|d| d.object = "a".repeat(39)),
        change(|d| d.commit = "HEAD".into()),
        change(|d| d.commit = "C".repeat(40)),
        change(|d| d.root = vec!["b".into()]),
        change(|d| d.updated = "2026-01-02".into()),
        change(|d| d.updated = "2026-13-02T03:04:05Z".into()),
        change(|d| d.created = "+026-01-02T03:04:05Z".into()),
    ];
    for (n, change) in over.iter().enumerate() {
        let draft = with(change);
        assert!(Payload::new(draft.clone()).is_err(), "{n}");
        let draft = Draft { v: VERSION, ..draft };
        let expected = if draft.object == oid('a') { Refusal::Content } else { Refusal::OtherObject };
        assert_eq!(refusal(&unchecked(&draft)), expected, "{n}");
    }

    // What writing puts right is refused when it was not.
    let wrong: Vec<Change> = vec![
        change(|d| d.name = "n".repeat(MAX_NAME + 1)),
        change(|d| d.name = "Log in".into()),
        change(|d| d.name = "log@in".into()),
        change(|d| d.description = "two\nlines".into()),
        change(|d| d.description = "a\u{202e}b".into()),
        change(|d| d.body = "a\u{e0041}b".into()),
        change(|d| d.body = "a\r\nb".into()),
        change(|d| d.body = "a\u{1b}[31mb".into()),
        change(|d| d.confidence = Some("a\u{200b}b".into())),
        change(|d| d.refs[0].path = "./a".into()),
        change(|d| d.root = vec![oid('c'), oid('b')]),
        change(|d| d.root = vec![oid('b'), oid('b')]),
        change(move |d| d.root = oids(MAX_ROOTS + 1)),
    ];
    for (n, change) in wrong.iter().enumerate() {
        let draft = with(change);
        assert!(Payload::new(draft.clone()).is_ok(), "{n}");
        assert_eq!(refusal(&unchecked(&Draft { v: VERSION, ..draft })), Refusal::Content, "{n}");
    }
    assert_eq!(refusal(&unchecked(&Draft { v: 2, ..draft() })), Refusal::Version);
}

#[test]
fn a_payload_with_other_or_missing_fields_is_refused() {
    let json = serde_json::to_string(&with(|d| d.v = VERSION)).unwrap();
    for changed in [
        json.replacen('{', "{\"author\":\"Ada\",", 1),
        json.replacen('{', "{\"rev\":9,", 1),
        json.replace("\"rev\":1,", ""),
        json.replace("\"rev\":1", "\"rev\":-1"),
        json.replace("\"rev\":1", "\"rev\":18446744073709551616"),
        json.replace("\"set\"", "\"run\""),
        json.replace("\"type\":\"project\"", "\"type\":\"order\""),
        json.replace("\"line\":3", "\"line\":3,\"link\":\"x\""),
        "[".repeat(10_000),
        "null".into(),
        String::new(),
    ] {
        assert_ne!(changed, json);
        assert_eq!(refusal(&me().sign_json(&changed)), Refusal::Content, "{changed}");
    }
}

#[test]
fn a_long_line_or_note_is_skipped() {
    // Spaces after the document are valid JSON, so that only the length decides.
    let json = serde_json::to_string(&with(|d| d.v = VERSION)).unwrap();
    let room = MAX_LINE - me().sign_json(&json).len();
    let longest = me().sign_json(&format!("{json}{}", " ".repeat(room)));
    let longer = me().sign_json(&format!("{json}{}", " ".repeat(room + 1)));
    let parsed = parse(&format!("{longer}\n{longest}"));
    assert_eq!((parsed.records.len(), parsed.refused.as_slice()), (1, [Refusal::TooLarge].as_slice()));

    let line = line(draft());
    let full = format!("{line}{}", "\n".repeat(MAX_NOTE - line.len()));
    assert_eq!(parse(&full).records.len(), 1);
    assert_eq!(refusal(&format!("{full}\n")), Refusal::TooLarge);

    let large = with(|d| {
        d.body = "\"".repeat(MAX_BODY);
        d.refs = vec![FileRef { path: "p".repeat(MAX_PATH), line: Some(1), sha256: Some("d".repeat(64)) }; MAX_REFS];
        d.root = (0..MAX_ROOTS).map(|n| format!("{n:064x}")).collect();
        d.description = "\u{1f600}".repeat(MAX_DESCRIPTION);
        d.label = Some("\"".repeat(MAX_LABEL));
    });
    assert!(me().sign(&Payload::new(large).unwrap()).unwrap_err().contains("longer than"));
}

#[test]
fn untrusted_text_is_cleaned_before_it_is_signed() {
    let secret = format!("ghp_{}", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8");
    let split = secret.replacen('a', "a\u{200b}", 1);
    let payload = Payload::new(with(|d| {
        d.name = format!("Log_in  ../{split}");
        d.description = format!(" two\r\nlines\u{2028}\u{202e}\u{61c}and {split}\0 ");
        d.body = format!("\u{feff}one\r\ntwo\rthree\u{2029}four \u{e0049}\u{fe0f}\u{1b}[31m\n{split}\n");
        d.grounded_by = Some("\u{200b} ".into());
        d.confidence = Some(split.clone());
        d.refs[0].path = "./src/a.rs".into();
        d.root = vec![oid('c'), oid('b'), oid('c')];
    }))
    .unwrap();
    assert_eq!(payload.name, "log-in-ghp-redacted");
    assert_eq!(payload.description, "two lines and ghp_***redacted***");
    assert_eq!(payload.body, "one\ntwo\nthree\nfour [31m\nghp_***redacted***");
    assert_eq!(payload.grounded_by, None);
    assert_eq!(payload.confidence.as_deref(), Some("ghp_***redacted***"));
    assert_eq!(payload.refs[0].path, "src/a.rs");
    assert_eq!(payload.root, [oid('b'), oid('c')]);
    assert_eq!(Payload::new(payload.deref().clone()).unwrap(), payload, "cleaning twice changes nothing");
    assert!(Payload::new(with(|d| d.label = Some(secret.clone()))).is_err());
    assert!(Payload::new(with(|d| d.refs[0].path = secret.clone())).is_err());

    // Shortened in the middle of a word break.
    let name = format!("{}-b", "a".repeat(MAX_NAME - 1));
    assert_eq!(Payload::new(with(|d| d.name = name)).unwrap().name, "a".repeat(MAX_NAME - 1));
}

#[test]
fn hidden_characters_are_known() {
    let named = ['\u{200e}', '\u{200f}', '\u{61c}', '\u{feff}', '\u{2060}', '\u{ad}', '\0', '\u{7f}', '\u{9b}'];
    let ranges = ('\u{200b}'..='\u{200d}').chain('\u{202a}'..='\u{202e}').chain('\u{2066}'..='\u{2069}');
    for c in named.into_iter().chain(ranges).chain('\u{e0000}'..='\u{e01ef}') {
        assert!(is_hidden(c), "{c:?}");
    }
    assert!("aé漢ا\u{1f600} -_".chars().all(|c| !is_hidden(c)));
}

#[test]
fn changed_lines_never_panic_and_are_never_read() {
    // A small generator with a fixed start, so that a failure can be repeated.
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut random = move |below: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % below.max(1) as u64) as usize
    };
    let good = line(with(|d| d.body = "é \u{1f600} text".into()));
    let pieces = [" ", "\n", "é", "\u{202e}", "{", "\"", "chennai1", "\0", "ff", "\\u0000", "[["];
    for _ in 0..1000 {
        let mut bytes = good.clone().into_bytes();
        for _ in 0..=random(3) {
            let at = random(bytes.len());
            match random(4) {
                0 => bytes[at] = random(256) as u8,
                1 => bytes.truncate(at),
                2 => drop(bytes.drain(at..(at + random(40)).min(bytes.len()))),
                _ => drop(bytes.splice(at..at, pieces[random(pieces.len())].bytes())),
            }
            if bytes.is_empty() {
                break;
            }
        }
        let text = String::from_utf8_lossy(&bytes);
        for record in parse(&text).records {
            assert_eq!(record.line(), good);
        }
        // The same change, signed: it may be read, and then keeps every rule.
        if let Some(at) = text.find('{') {
            for record in parse(&me().sign_json(&text[at..])).records {
                assert_eq!(check(record.payload()), Ok(()));
            }
        }
    }
}

#[test]
fn the_highest_revision_counts_and_forgetting_hides_a_fact() {
    let one = record(|_| ());
    let two = record(|d| (d.rev, d.body) = (2, "new".into()));
    let gone = record(|d| (d.rev, d.op) = (3, Op::Forget));
    let again = record(|d| d.rev = 4);
    let other = record(|d| d.name = "other".into());
    let names = |records: &[&Record]| {
        let records: Vec<Record> = records.iter().map(|r| (*r).clone()).collect();
        current(&records).iter().map(|r| (r.payload().name.clone(), r.payload().rev)).collect::<Vec<_>>()
    };
    assert_eq!(names(&[&two, &one, &other]), [("login".into(), 2), ("other".into(), 1)]);
    assert_eq!(names(&[&gone, &two, &one, &other]), [("other".into(), 1)]);
    assert_eq!(names(&[&again, &gone, &two]), [("login".into(), 4)]);
    assert!(gone.payload().body.is_empty() && gone.payload().refs.is_empty() && gone.payload().description.is_empty());
    assert_eq!(next_rev(&[one, gone.clone()], "login"), 4);
    assert_eq!(next_rev(&[gone], "other"), 1);
    assert_eq!(next_rev(&[record(|d| d.rev = u64::MAX)], "login"), u64::MAX);
}

#[test]
fn two_copies_of_the_same_notes_give_the_same_facts_in_any_order() {
    let later = |d: &mut Draft| d.updated = "2026-01-03T00:00:00Z".into();
    let records = [
        record(|_| ()),
        record(|d| d.body = "same time".into()),
        record(|d| (d.body, _) = ("later".into(), later(d))),
        record(|d| (d.name, d.rev) = ("other".into(), 2)),
        record(|d| (d.name, d.rev, d.op) = ("other".into(), 3, Op::Forget)),
        record(|d| (d.name, d.rev, d.updated) = ("other".into(), 1, "2027-01-01T00:00:00Z".into())),
    ];
    let all = union(&records, &[]);
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].payload().body, "later");
    assert_eq!(all[1].payload().op, Op::Forget, "it must hide the fact in other copies as well");
    for split in 0..1usize << records.len() {
        let side = |of: bool| -> Vec<Record> {
            (0..records.len()).filter(|n| (split >> n & 1 == 1) == of).map(|n| records[n].clone()).collect()
        };
        let (a, b) = (side(true), side(false));
        assert_eq!(union(&a, &b), all);
        assert_eq!(union(&b, &a), all);
        assert_eq!(union(&union(&a, &b), &a), all);
    }
    assert_eq!(union(&all, &all), all);
    let tie = [records[0].clone(), records[1].clone()];
    assert_eq!(union(&tie, &[])[0].line(), records[0].line().max(records[1].line()));
}

#[test]
fn facts_of_other_authors_and_objects_stay_apart() {
    let bob = Signer::for_test(2);
    let theirs = bob.sign(&Payload::new(with(|d| d.rev = 9)).unwrap()).unwrap();
    let theirs = read_as(&theirs, &bob.key(), &oid('a')).records.remove(0);
    let elsewhere = line(with(|d| (d.object, d.rev) = (oid('e'), 8)));
    let elsewhere = read_as(&elsewhere, &me().key(), &oid('e')).records.remove(0);
    assert_eq!(current(&[record(|_| ()), theirs, elsewhere]).len(), 3);
}

#[test]
fn a_fact_says_when_its_files_changed() {
    let dir = tempfile::tempdir().unwrap();
    let at = |name: &str| dir.path().join(name);
    std::fs::create_dir(at("src")).unwrap();
    std::fs::write(at("src/a.rs"), "one\r\ntwo\r\n\rend\r").unwrap();
    std::fs::write(at("b.rs"), "b").unwrap();
    let files = || Files::of(dir.path()).unwrap();
    let refs = [files().reference("./src/a.rs", Some(1)), files().reference("b.rs", None)];
    assert_eq!((refs[0].path.as_str(), refs[0].line), ("src/a.rs", Some(1)));
    assert_eq!(refs[0].sha256, Some(hex(&Sha256::digest("one\ntwo\n\rend\r"))));
    assert_eq!(files().freshness(&refs), Freshness::Unchanged);

    std::fs::write(at("src/a.rs"), "one\ntwo\n\rend\r").unwrap();
    assert_eq!(files().freshness(&refs), Freshness::Unchanged, "only the line ends differ");
    std::fs::write(at("src/a.rs"), "one").unwrap();
    std::fs::remove_file(at("b.rs")).unwrap();
    let twice = [refs[0].clone(), refs[0].clone(), refs[1].clone()];
    assert_eq!(files().freshness(&twice), Freshness::Changed(vec!["src/a.rs".into(), "b.rs".into()]));

    let unread = files().reference("gone.rs", None);
    assert_eq!(unread.sha256, None);
    assert_eq!(files().freshness(std::slice::from_ref(&unread)), Freshness::NoReference);
    assert_eq!(files().freshness(&[]), Freshness::NoReference);
    let known = files().reference("src/a.rs", None);
    assert_eq!(files().freshness(&[known, unread]), Freshness::Changed(vec!["gone.rs".into()]));
}

#[test]
fn only_plain_files_inside_of_the_project_are_hashed() {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("project");
    std::fs::create_dir_all(project.join("sub")).unwrap();
    std::fs::write(dir.path().join("secret"), "s").unwrap();
    std::fs::write(project.join("in"), "i").unwrap();
    let mut files = Files::of(&project).unwrap();
    assert!(files.hash("in").is_some());
    let outside = dir.path().join("secret");
    for path in ["", ".", "..", "../secret", "sub/../in", "sub//in", "/in", "in/", "sub", "in\0", "C:in", "sub\\in", outside.to_str().unwrap()] {
        assert_eq!(files.hash(path), None, "{path:?}");
        assert_eq!(files.reference(path, None).sha256, None);
    }
    for path in ["", "..", "../secret", "a/../b", "/etc/passwd", "a//b", "a/", "C:\\a", "a:b", "a\nb"] {
        assert!(Payload::new(with(|d| d.refs[0].path = path.into())).is_err(), "{path:?}");
    }

    let large = std::fs::File::create(project.join("large")).unwrap();
    large.set_len(MAX_FILE).unwrap();
    assert!(files.hash("large").is_some());
    large.set_len(MAX_FILE + 1).unwrap();
    assert_eq!(Files::of(&project).unwrap().hash("large"), None);
}

#[cfg(unix)]
#[test]
fn a_link_out_of_the_project_and_a_pipe_are_not_read() {
    use std::os::unix::fs::symlink;
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("project");
    std::fs::create_dir(&project).unwrap();
    // Its path starts with the same letters as that of the project.
    let beside = dir.path().join("project-other");
    std::fs::create_dir(&beside).unwrap();
    std::fs::write(beside.join("secret"), "s").unwrap();
    std::fs::write(project.join("in"), "i").unwrap();
    symlink(beside.join("secret"), project.join("file")).unwrap();
    symlink(&beside, project.join("folder")).unwrap();
    symlink("/dev/zero", project.join("endless")).unwrap();
    symlink("in", project.join("inner")).unwrap();
    let pipe = std::ffi::CString::new(project.join("pipe").to_str().unwrap()).unwrap();
    // SAFETY: the path is a string that ends with a zero and outlives the call.
    assert_eq!(unsafe { libc::mkfifo(pipe.as_ptr(), 0o600) }, 0);
    let mut files = Files::of(&project).unwrap();
    for path in ["file", "folder/secret", "endless", "pipe"] {
        assert_eq!(files.hash(path), None, "{path}");
    }
    assert_eq!(files.hash("inner"), files.hash("in"));
    assert!(files.hash("in").is_some());
}

#[test]
fn a_private_line_does_not_count_among_shared_facts() {
    let private = line(draft());
    let shared = line(with(|d| d.audience = Audience::Shared));
    let read = |text: &str, audience| parse_note(text, &me().key(), audience, &oid('a'), &mut Checks::default());
    assert_eq!(read(&private, Audience::Shared).refused, [Refusal::OtherAudience]);
    assert_eq!(read(&shared, Audience::Private).refused, [Refusal::OtherAudience]);
    let relabelled = private.replace("\"private\"", "\"shared\"");
    assert_ne!(relabelled, private);
    assert_eq!(read(&relabelled, Audience::Shared).refused, [Refusal::Signature]);

    let shared = read(&shared, Audience::Shared).records.remove(0);
    assert_eq!(union(&[record(|_| ())], &[shared]).len(), 2);
}

#[test]
fn a_flood_of_bad_lines_ends_the_reading_of_a_ref() {
    let good = line(draft());
    let bad = |n: usize| me().sign_json(&format!("{{\"n\":{n}}}"));
    let flood = |n: usize| (0..n).map(bad).collect::<Vec<_>>().join("\n");
    let read = |text: &str, checks: &mut Checks| parse_note(text, &me().key(), Audience::Private, &oid('a'), checks);

    let below = read(&format!("{}\n{good}", flood(MAX_FAILED_CHECKS - 1)), &mut Checks::default());
    assert_eq!((below.records.len(), below.refused_lines), (1, MAX_FAILED_CHECKS - 1));

    let mut checks = Checks::default();
    let parsed = read(&format!("{good}\n{}\n{good}", flood(MAX_FAILED_CHECKS + 5)), &mut checks);
    assert_eq!((parsed.records.len(), parsed.refused_lines), (1, MAX_FAILED_CHECKS));
    assert_eq!(parsed.refused.len(), MAX_FAILED_CHECKS + 1);
    assert_eq!(parsed.refused.last(), Some(&Refusal::Stopped));
    let next = read(&good, &mut checks);
    assert_eq!((next.records.len(), next.refused.as_slice()), (0, [Refusal::Stopped].as_slice()), "the notes of a ref share the limit");

    // A line for another object has a good signature, and costs as much as a bad one.
    let replayed = (0..=MAX_FAILED_CHECKS).map(|n| line(with(|d| (d.object, d.rev) = (oid('e'), n as u64 + 1))));
    let parsed = read(&replayed.collect::<Vec<_>>().join("\n"), &mut Checks::default());
    assert_eq!(parsed.refused.last(), Some(&Refusal::Stopped));

    // Lines that cost nothing do not end the reading, and do not fill the memory with reasons.
    let parsed = read(&format!("{}{good}", "x\n".repeat(50_000)), &mut Checks::default());
    assert_eq!((parsed.records.len(), parsed.refused.len(), parsed.refused_lines), (1, MAX_REFUSALS, 50_000));
}

#[test]
fn a_purge_keeps_forgotten_facts_forgotten() {
    let old_copy = [record(|_| ()), record(|d| d.name = "other".into())];
    let forgotten = record(|d| (d.rev, d.op) = (2, Op::Forget));
    let kept = purged(&union(&old_copy, &[forgotten]));
    assert_eq!(kept.len(), 2);
    let gone = kept.iter().find(|r| r.payload().name == "login").unwrap();
    assert_eq!(gone.payload().op, Op::Forget);
    assert!(!gone.line().contains("First line") && !gone.line().contains("How a login works"));

    let names = |records: &[Record]| current(records).iter().map(|r| r.payload().name.clone()).collect::<Vec<_>>();
    assert_eq!(names(&union(&kept, &old_copy)), ["other"]);
    assert_eq!(next_rev(&kept, "login"), 3);
    let anew = record(|d| (d.rev, d.body) = (3, "new".into()));
    let facts = current(&union(&[kept, vec![anew]].concat(), &old_copy));
    assert_eq!(facts[0].payload().body, "new");
    // Without the record that says to forget it, the fact comes back.
    assert_eq!(names(&union(&current(&purged(&old_copy))[1..], &old_copy)), ["login", "other"]);
}
