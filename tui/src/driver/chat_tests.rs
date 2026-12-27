//! Several conversations of a session at once: what each is answered with, that one that is
//! stopped or closed leaves the others alone, and that they take their turns.

use super::*;
use crate::agent::provider::{ContentBlock, EventSink, ProviderError, TurnRequest, TurnResult};
use crate::app::{ChatId, ChatProgress};
use crate::model::Summary;
use crate::wake::Waker;
use std::collections::BTreeSet;
use std::sync::Mutex;

/// A model that begins each answer at once and ends it when the question is released.
#[derive(Default)]
struct Gated {
    released: Mutex<BTreeSet<String>>,
    asked: Mutex<Vec<String>>,
}

/// The words of the questions of the tests, such as `q-a`.
fn question_in(request: &TurnRequest) -> String {
    let messages = format!("{:?}", request.messages);
    let at = messages.rfind("q-").expect("a question of the test");
    messages[at..at + 3].to_string()
}

impl LlmProvider for Gated {
    fn stream_turn(&self, request: &TurnRequest, sink: &mut dyn EventSink) -> Result<TurnResult, ProviderError> {
        let question = question_in(request);
        self.asked.lock().unwrap().push(question.clone());
        sink.emit(AgentEvent::TextDelta(format!("begun {question}. ")));
        while !self.released.lock().unwrap().contains(&question) {
            if request.cancel.load(Ordering::SeqCst) {
                return Err(ProviderError::Stream("cancelled".into()));
            }
            thread::sleep(Duration::from_millis(5));
        }
        sink.emit(AgentEvent::TextDelta(format!("ended {question}.")));
        let content = vec![ContentBlock::Text(format!("begun and ended {question}"))];
        Ok(TurnResult { content, stop_reason: "end_turn".into(), usage: None })
    }
}

struct Session {
    driver: Driver,
    model: Arc<Gated>,
    woken: mpsc::Receiver<()>,
    dir: tempfile::TempDir,
}

fn session() -> Session {
    let dir = tempfile::tempdir().unwrap();
    let mut config = Config::load(None, None, None);
    (config.enabled, config.debug, config.orchestrate) = (false, false, false);
    config.conversations = true;
    let mut app = App::new(None, "x".into(), Summary::default(), None);
    app.non_atom = true;
    app.findings.set_root(dir.path().to_path_buf());
    let source = Some(dir.path().display().to_string());
    let mut driver = Driver::new(app, config, source, dir.path().join("reports"));
    let model = Arc::new(Gated::default());
    driver.provider = Some(model.clone());
    driver.app.enable_agent();
    let (tx, woken) = mpsc::channel();
    let tx = Mutex::new(tx);
    driver.app.waker = Waker::new(move || {
        if let Ok(tx) = tx.lock() {
            tx.send(()).ok();
        }
    });
    Session { driver, model, woken, dir }
}

impl Session {
    /// Ask `question` in a conversation of its own.
    fn ask(&mut self, question: &str) -> ChatId {
        if !self.driver.app.chat.transcript.is_empty() {
            self.driver.app.new_chat();
        }
        self.driver.app.execute(question);
        self.driver.tick();
        self.driver.app.chat.id()
    }

    fn until(&mut self, done: impl Fn(&Session) -> bool) {
        self.driver.tick();
        while !done(self) {
            self.woken.recv_timeout(Duration::from_secs(30)).expect("a wake");
            self.driver.tick();
        }
    }

    fn release(&self, question: &str) {
        self.model.released.lock().unwrap().insert(question.into());
    }

    fn said(&self, id: ChatId) -> String {
        let chat = self.driver.app.chat_of(id).expect("the conversation");
        let text = chat.transcript.iter().filter_map(|e| match e {
            AgentEntry::Text(t) => Some(t.as_str()),
            _ => None,
        });
        text.collect()
    }

    fn progress(&self, id: ChatId) -> ChatProgress {
        self.driver.app.chat_of(id).expect("the conversation").progress()
    }

    fn asked(&self, question: &str) -> bool {
        self.model.asked.lock().unwrap().iter().any(|q| q == question)
    }

    fn stopped(&self, id: ChatId) -> bool {
        let chat = self.driver.app.chat_of(id).unwrap();
        matches!(chat.transcript.last(), Some(AgentEntry::StopReason(r)) if r == "cancelled")
    }
}

#[test]
fn two_conversations_are_answered_at_once_and_keep_their_own_words() {
    let mut s = session();
    let a = s.ask("q-a");
    let b = s.ask("q-b");
    s.until(|s| s.said(a).contains("begun") && s.said(b).contains("begun"));
    assert_eq!((s.progress(a), s.progress(b)), (ChatProgress::Running, ChatProgress::Running));
    // The second one ends first, while the first is current neither before nor after.
    s.release("q-b");
    s.until(|s| s.progress(b) == ChatProgress::Idle);
    assert_eq!(s.progress(a), ChatProgress::Running);
    s.driver.app.show_chat(a);
    s.release("q-a");
    s.until(|s| s.progress(a) == ChatProgress::Idle);
    assert_eq!(s.said(a), "begun q-a. ended q-a.");
    assert_eq!(s.said(b), "begun q-b. ended q-b.");
    let history = |id| format!("{:?}", s.driver.app.chat_of(id).unwrap().history);
    assert!(history(a).contains("q-a") && !history(a).contains("q-b"));
    // Each has its report, and each is kept in a file of its own.
    let reports = std::fs::read_dir(s.dir.path().join("reports")).unwrap().count();
    assert_eq!(reports, 2);
    assert_eq!(crate::app::saved_conversations(s.dir.path()).len(), 2);
}

#[test]
fn stopping_or_closing_a_conversation_leaves_the_others_alone() {
    let mut s = session();
    let a = s.ask("q-a");
    let b = s.ask("q-b");
    let c = s.ask("q-c");
    s.until(|s| [a, b, c].iter().all(|id| s.said(*id).contains("begun")));
    s.driver.app.show_chat(a);
    s.driver.app.cancel_agent();
    s.until(|s| s.progress(a) == ChatProgress::Idle);
    assert!(s.stopped(a));
    s.driver.app.close_chat(b);
    assert!(s.driver.app.chat_of(b).is_none());
    assert_eq!(s.progress(c), ChatProgress::Running);
    s.release("q-c");
    s.until(|s| s.progress(c) == ChatProgress::Idle);
    assert_eq!(s.said(c), "begun q-c. ended q-c.");
    assert!(!s.driver.app.any_running());
    // Closing the current one leaves another one current.
    s.driver.app.close_chat(a);
    s.driver.app.close_chat(c);
    assert!(s.driver.app.chat.transcript.is_empty() && s.driver.app.chats().count() == 1);
}

#[test]
fn closing_a_conversation_that_runs_keeps_what_was_answered() {
    let mut s = session();
    let a = s.ask("q-a");
    let b = s.ask("q-b");
    s.until(|s| s.said(a).contains("begun") && s.said(b).contains("begun"));
    // The one that is not current, and then the one that is.
    s.driver.app.close_chat(a);
    assert_eq!(crate::app::saved_conversations(s.dir.path()).len(), 1);
    assert_eq!(s.progress(b), ChatProgress::Running);
    s.driver.app.close_chat(b);
    let saved = crate::app::saved_conversations(s.dir.path());
    assert_eq!(saved.len(), 2);
    s.driver.app.open_conversation(&saved[1].file).unwrap();
    let said = s.said(s.driver.app.chat.id());
    assert!(said.starts_with("begun q-a.") && said.contains("Stopped before the answer"), "{said}");
}

#[test]
fn closing_the_only_conversation_stops_its_run() {
    let mut s = session();
    let a = s.ask("q-a");
    s.until(|s| s.said(a).contains("begun"));
    let cancel = s.driver.app.chat.cancel.clone();
    s.driver.app.close_chat(a);
    assert!(cancel.load(Ordering::SeqCst), "the model is still asked");
    assert!(!s.driver.app.chat.active && s.driver.app.parked_chats().is_empty());
}

#[test]
fn the_fifth_waits_for_a_turn_and_one_that_waits_can_be_withdrawn() {
    let mut s = session();
    let chats: Vec<ChatId> = ["q-a", "q-b", "q-c", "q-d", "q-e", "q-f", "q-g"].map(|q| s.ask(q)).into();
    s.until(|s| chats[..4].iter().all(|id| s.said(*id).contains("begun")));
    for id in &chats[4..] {
        assert_eq!(s.progress(*id), ChatProgress::Waiting);
    }
    assert!(!s.asked("q-e"));
    // The sixth is withdrawn and the seventh closed while they wait.
    s.driver.app.show_chat(chats[5]);
    s.driver.app.cancel_agent();
    s.driver.app.show_chat(chats[0]);
    s.driver.app.close_chat(chats[6]);
    s.until(|s| s.progress(chats[5]) == ChatProgress::Idle);
    assert!(s.stopped(chats[5]));
    s.release("q-b");
    s.until(|s| s.said(chats[4]).contains("begun"));
    for q in ["q-a", "q-c", "q-d", "q-e"] {
        s.release(q);
    }
    s.until(|s| !s.driver.app.any_running());
    assert!(!s.asked("q-f") && !s.asked("q-g"));
}

#[test]
fn sessions_take_their_turns_from_the_same_places() {
    let places = Places::new(1);
    let (mut one, mut two) = (session(), session());
    one.driver.set_places(places.clone());
    two.driver.set_places(places.clone());
    let a = one.ask("q-a");
    let b = two.ask("q-b");
    one.until(|s| s.said(a).contains("begun"));
    two.driver.tick();
    assert_eq!(two.progress(b), ChatProgress::Waiting);
    assert_eq!(two.driver.app.status, NO_TURN);
    // More places at once let it begin without anything ending.
    places.set_most(2);
    two.until(|s| s.said(b).contains("begun"));
    assert_eq!(one.progress(a), ChatProgress::Running);
}

#[test]
fn flows_of_a_parked_conversation_reach_the_output_only_when_it_is_current() {
    let mut app = App::new(None, "x".into(), Summary::default(), None);
    let parked = app.chat.id();
    app.new_chat();
    let away = app.step_into(parked).unwrap();
    let (input, content) = (serde_json::json!({}), r#"{"title":"found","flows":[]}"#.to_string());
    app.apply_agent_event(AgentEvent::ToolCall { id: "1".into(), name: "atom_flows".into(), input });
    app.apply_agent_event(AgentEvent::ToolResult { id: "1".into(), content, is_error: false });
    app.step_back(away);
    assert!(app.flows.is_none(), "they would land under another conversation");
    app.show_chat(parked);
    assert_eq!(app.flows.map(|f| f.title), Some("found".into()));
}
