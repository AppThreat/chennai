//! Tests that run each of the agent loops against a provider that records what it is sent.

use super::budget::{Limits, AUDIT_TOKEN_BUDGET};
use super::finding::{FindingSet, RunProfile, TokenLedger};
use super::process_note::ProcessNote;
use super::provider::{AgentEvent, ContentBlock, Message, ModelSettings, ProviderError};
use super::record::StageStatus;
use super::transcript::testing::*;
use super::{audit, orchestrator, run_agent, run_headless, AgentCtx};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};

#[derive(Clone, Copy, Debug)]
enum Loop {
    Interactive,
    Headless,
    Orchestrator,
    InteractiveOrchestrator,
    Subagent,
}

const LOOPS: [Loop; 5] = [
    Loop::Interactive,
    Loop::Headless,
    Loop::Orchestrator,
    Loop::InteractiveOrchestrator,
    Loop::Subagent,
];

fn context(provider: Recorder, cancel: Arc<AtomicBool>, root: &std::path::Path) -> AgentCtx {
    AgentCtx {
        provider: std::sync::Arc::new(provider),
        engine: None,
        backend: None,
        source_root: Some(root.to_str().unwrap().to_string()),
        reports_dir: None,
        system_prompt: "You are chennai, a security analysis agent.".into(),
        max_tokens: 8192,
        no_thinking: false,
        effort: "high".into(),
        allowed_tools: None,
        orchestrate: false,
        cancel,
        debug_logger: None,
        findings: Arc::new(Mutex::new(FindingSet::new())),
        token_ledger: Arc::new(Mutex::new(TokenLedger::default())),
        process_note: Arc::new(Mutex::new(ProcessNote::default())),
        note: None,
        run_profile: Arc::new(Mutex::new(RunProfile::new())),
        run: Default::default(),
        max_subagents: 8,
        turn_budget: 80,
        token_budget: 256_000,
        fuzz: false,
    }
}

/// Run one prompt through the interactive agent and give back the events and the history.
fn prompt(ctx: &AgentCtx, question: &str, history: Vec<Message>) -> (Vec<AgentEvent>, Vec<Message>) {
    let (tx, rx) = mpsc::channel();
    run_agent(ctx, question, history, tx);
    let mut events = Vec::new();
    let mut saved = Vec::new();
    for event in rx {
        match event {
            AgentEvent::History(h) => saved = h,
            other => events.push(other),
        }
    }
    (events, saved)
}

fn run(kind: Loop, ctx: &mut AgentCtx) {
    ctx.orchestrate = matches!(kind, Loop::Orchestrator | Loop::InteractiveOrchestrator);
    match kind {
        Loop::Interactive | Loop::InteractiveOrchestrator => {
            prompt(ctx, "Review the parser.", Vec::new());
        }
        Loop::Headless | Loop::Orchestrator => {
            run_headless(ctx, "Review the parser.", None, false).unwrap();
        }
        Loop::Subagent => {
            orchestrator::run_subagent(ctx, "recon", "Review the parser.", Limits::turns(30));
        }
    }
}

/// Twelve rounds that each change the working note, then an answer.
fn working(number: usize, _: &Value) -> Result<(&'static str, Vec<ContentBlock>), ProviderError> {
    Ok(if number < 12 {
        note_turn(number)
    } else {
        ("end_turn", vec![ContentBlock::Text("Done.".into())])
    })
}

fn openai_messages_only_grow(bodies: &Bodies) {
    let bodies = bodies.lock().unwrap();
    for pair in bodies.windows(2) {
        let before = pair[0]["messages"].as_array().unwrap();
        let after = pair[1]["messages"].as_array().unwrap();
        assert!(after.len() > before.len() && after[..before.len()] == before[..]);
        assert_eq!(pair[0]["tools"], pair[1]["tools"]);
        assert!(pair[1].get("thinking").is_none() && pair[1].get("output_config").is_none());
    }
}

#[test]
fn every_loop_only_appends_while_the_note_changes() {
    for kind in LOOPS {
        let dir = tempfile::tempdir().unwrap();
        let provider = Recorder::new(working);
        let (bodies, openai) = (provider.bodies.clone(), provider.openai_bodies.clone());
        let mut ctx = context(provider, Default::default(), dir.path());
        run(kind, &mut ctx);

        assert_append_only(&bodies);
        openai_messages_only_grow(&openai);
        let bodies = bodies.lock().unwrap();
        assert_eq!(bodies.len(), 13, "{kind:?}");
        let notes = texts(&bodies[12]).iter().filter(|t| t.starts_with("## Process Note")).count();
        assert_eq!(notes, 12, "{kind:?}: each version of the note is sent once");
    }
}

#[test]
fn every_loop_starts_a_new_conversation_when_it_grows_too_long() {
    for kind in LOOPS {
        let dir = tempfile::tempdir().unwrap();
        // The size of the first request tells how large the system prompt and tools are.
        let probe = Recorder::new(working);
        let first = probe.bodies.clone();
        run(kind, &mut context(probe, Default::default(), dir.path()));
        let base = first.lock().unwrap()[0].to_string().len() / 4;

        let dir = tempfile::tempdir().unwrap();
        let provider = Recorder::new(working).with_settings(ModelSettings {
            model: "claude-opus-5-6".into(),
            compaction_tokens: Some(base),
            ..Default::default()
        });
        let bodies = provider.bodies.clone();
        run(kind, &mut context(provider, Default::default(), dir.path()));

        assert_append_only(&bodies);
        let bodies = bodies.lock().unwrap();
        assert_eq!(bodies.len(), 13, "{kind:?}");
        let summarized: Vec<&Value> = bodies.iter()
            .filter(|b| {
                let messages = b["messages"].as_array().unwrap();
                messages.iter().all(|m| m["role"] == "user")
                    && texts(b).iter().any(|t| t.starts_with("## Summary of earlier work"))
            })
            .collect();
        assert!(!summarized.is_empty(), "{kind:?}");
        for body in summarized {
            let sent = body.to_string();
            assert!(!sent.contains("\"thinking\":\"turn") && !sent.contains("tool_use_id"), "{kind:?}");
            assert_eq!(body["system"], bodies[0]["system"]);
            assert_eq!(body["tools"], bodies[0]["tools"]);
        }
    }
}

#[test]
fn a_second_prompt_extends_the_first_conversation() {
    for orchestrate in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let provider = Recorder::new(|number, _| {
            Ok(match number {
                0 | 2 => note_turn(number),
                _ => ("end_turn", vec![ContentBlock::Text("Done.".into())]),
            })
        });
        let bodies = provider.bodies.clone();
        let mut ctx = context(provider, Default::default(), dir.path());
        ctx.orchestrate = orchestrate;
        let (_, history) = prompt(&ctx, "first", Vec::new());

        // Newer console output and a slash command that allows fewer tools.
        ctx.system_prompt.push_str("\n\n## Console output\nfound 3 sinks\n");
        ctx.allowed_tools = Some(vec!["process_note".into()]);
        prompt(&ctx, "second", history);

        assert_append_only(&bodies);
        let bodies = bodies.lock().unwrap();
        assert_eq!(bodies[0]["system"], bodies[3]["system"]);
        assert_eq!(bodies[0]["tools"], bodies[3]["tools"]);
        // The orchestrator's system prompt is its own and never showed console output.
        let seen = texts(&bodies[2]).iter().any(|t| t.contains("found 3 sinks"));
        assert_eq!(seen, !orchestrate);
    }
}

#[test]
fn switching_modes_starts_a_new_conversation_from_a_summary() {
    let dir = tempfile::tempdir().unwrap();
    let provider = Recorder::new(|number, _| {
        Ok(if number == 0 {
            note_turn(number)
        } else {
            ("end_turn", vec![ContentBlock::Text("Done.".into())])
        })
    });
    let bodies = provider.bodies.clone();
    let mut ctx = context(provider, Default::default(), dir.path());
    let (_, history) = prompt(&ctx, "first", Vec::new());
    ctx.orchestrate = true;
    prompt(&ctx, "second", history);

    assert_append_only(&bodies);
    let body = bodies.lock().unwrap()[2].clone();
    assert!(body["messages"].as_array().unwrap().iter().all(|m| m["role"] == "user"));
    let texts = texts(&body);
    assert_eq!(texts[0], "first");
    assert!(texts[1].contains("Done."), "{}", texts[1]);
    assert_eq!(texts[2], "second");
}

#[test]
fn cancelling_between_tool_calls_leaves_a_history_that_works() {
    for orchestrate in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        let stop = cancel.clone();
        let provider = Recorder::new(move |number, _| {
            Ok(if number == 0 {
                stop.store(true, Ordering::Relaxed);
                let get = |id| call(id, "process_note", json!({"action": "get"}));
                ("tool_use", vec![get("a"), get("b"), get("c")])
            } else {
                ("end_turn", vec![ContentBlock::Text("Done.".into())])
            })
        });
        let bodies = provider.bodies.clone();
        let mut ctx = context(provider, cancel.clone(), dir.path());
        ctx.orchestrate = orchestrate;
        let (_, history) = prompt(&ctx, "first", Vec::new());
        cancel.store(false, Ordering::Relaxed);
        prompt(&ctx, "second", history);

        // The check includes that all three calls are answered.
        assert_append_only(&bodies);
        assert_eq!(bodies.lock().unwrap().len(), 2);
    }
}

#[test]
fn a_cut_off_turn_runs_no_tools_and_is_not_completed() {
    for reason in ["max_tokens", "model_context_window_exceeded", "something_new"] {
        let dir = tempfile::tempdir().unwrap();
        let provider = Recorder::new(move |number, _| {
            Ok(if number < 3 {
                (reason, note_turn(number).1)
            } else {
                ("end_turn", vec![ContentBlock::Text("Done.".into())])
            })
        });
        let bodies = provider.bodies.clone();
        let ctx = context(provider, Default::default(), dir.path());
        let (events, history) = prompt(&ctx, "first", Vec::new());
        // Only a reply that reached the output limit is continued, and only twice.
        let turns = if reason == "max_tokens" { 3 } else { 1 };
        assert_eq!(bodies.lock().unwrap().len(), turns, "{reason}");
        assert!(ctx.process_note.lock().unwrap().render().is_empty(), "{reason}: the tool ran");
        assert!(events.iter().any(|e| matches!(e, AgentEvent::Error(_))), "{reason}");
        prompt(&ctx, "second", history);
        assert_append_only(&bodies);
    }
}

#[test]
fn a_refused_prompt_is_not_carried_into_the_next_one() {
    let dir = tempfile::tempdir().unwrap();
    let provider = Recorder::new(|number, _| {
        Ok(if number == 1 {
            ("refusal", vec![ContentBlock::Text("Partial".into())])
        } else {
            ("end_turn", vec![ContentBlock::Text("Done.".into())])
        })
    });
    let bodies = provider.bodies.clone();
    let ctx = context(provider, Default::default(), dir.path());
    let (_, history) = prompt(&ctx, "first", Vec::new());
    let (events, after) = prompt(&ctx, "refused question", history.clone());
    let text = |m: &[Message]| format!("{m:?}");
    assert_eq!(text(&after), text(&history));
    assert!(events.iter().any(|e| matches!(e, AgentEvent::Error(m) if m.contains("declined"))));
    prompt(&ctx, "third", after);
    assert!(!bodies.lock().unwrap()[2].to_string().contains("refused question"));
}

#[test]
fn headless_runs_report_refusals_and_errors() {
    for orchestrate in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let refusing = Recorder::new(|_, _| Ok(("refusal", vec![ContentBlock::Text("Partial".into())])));
        let mut ctx = context(refusing, Default::default(), dir.path());
        ctx.orchestrate = orchestrate;
        let answer = run_headless(&ctx, "question", None, false).unwrap();
        assert_eq!(answer.status, StageStatus::Refused);
        assert!(answer.text.is_empty());

        let failing = Recorder::new(|_, _| Err(ProviderError::Stream("the line dropped".into())));
        let mut ctx = context(failing, Default::default(), dir.path());
        ctx.orchestrate = orchestrate;
        let error = run_headless(&ctx, "question", None, false).unwrap_err();
        assert!(error.to_string().contains("the line dropped"));
    }
}

#[test]
fn a_stage_at_its_limit_gets_one_turn_to_write_its_result() {
    for limits in [Limits::turns(2), Limits { max_turns: 20, max_tokens: Some(200) }] {
        let dir = tempfile::tempdir().unwrap();
        let provider = Recorder::new(|number, _| {
            let mut turn = note_turn(number);
            if number == 2 {
                turn.1.push(call("other", "ripgrep", json!({"pattern": "x"})));
            }
            Ok(turn)
        });
        let bodies = provider.bodies.clone();
        let ctx = context(provider, Default::default(), dir.path());
        let result = orchestrator::run_subagent(&ctx, "recon", "objective", limits);

        assert_eq!(result.status, StageStatus::Truncated);
        assert_append_only(&bodies);
        let bodies = bodies.lock().unwrap();
        assert_eq!(bodies.len(), 3);
        assert!(texts(&bodies[2]).iter().any(|t| t.starts_with("## Limit reached")));
        assert_eq!(bodies[1]["tools"], bodies[2]["tools"]);
        // The note of the last turn was written.
        assert!(ctx.process_note.lock().unwrap().render().contains("step 2"));
    }
}

#[test]
fn a_provider_error_is_kept_as_text() {
    let dir = tempfile::tempdir().unwrap();
    let provider = Recorder::new(|_, _| Err(ProviderError::Stream("the line dropped".into())));
    let ctx = context(provider, Default::default(), dir.path());
    let result = orchestrator::run_subagent(&ctx, "recon", "objective", Limits::turns(3));
    assert_eq!(result.status, StageStatus::Failed);
    assert!(result.summary.contains("the line dropped"), "{}", result.summary);
    assert!(result.error.is_some());
}

#[test]
fn a_refusal_in_the_middle_of_an_audit_reaches_the_result_and_the_profile() {
    let dir = tempfile::tempdir().unwrap();
    let provider = Recorder::new(|number, _| {
        Ok(if number == 1 {
            ("refusal", vec![call("x", "process_note", json!({"action": "append", "field": "next_steps", "items": ["no"]}))])
        } else {
            ("end_turn", vec![ContentBlock::Text("Done.".into())])
        })
    });
    let bodies = provider.bodies.clone();
    let ctx = context(provider, Default::default(), dir.path());
    let pipeline = ["recon", "sink-hunter", "reporter"].map(String::from);
    let outcome = audit::run_audit(&ctx, None, Some(&pipeline), None, None, false, false).unwrap();

    let statuses: Vec<StageStatus> = outcome.stages.iter().map(|s| s.status).collect();
    assert_eq!(statuses, [
        StageStatus::Completed,
        StageStatus::Refused,
        StageStatus::Completed,
        // The refuter, which had nothing to review.
        StageStatus::Completed,
    ]);
    assert!(outcome.stages[1].summary.contains("declined"), "{}", outcome.stages[1].summary);
    assert_eq!(ctx.run_profile.lock().unwrap().segments[1].status, StageStatus::Refused);
    assert!(ctx.process_note.lock().unwrap().render().is_empty());
    assert_eq!(bodies.lock().unwrap().len(), 3);
}

#[test]
fn an_audit_seed_holds_the_role_and_the_note_once() {
    let dir = tempfile::tempdir().unwrap();
    let mut note = ProcessNote::default();
    note.next_steps.push("look at the parser".into());
    note.save(dir.path().to_str()).unwrap();
    let provider = Recorder::new(working);
    let bodies = provider.bodies.clone();
    let ctx = context(provider, Default::default(), dir.path());
    let pipeline = ["recon".to_string()];
    audit::run_audit(&ctx, None, Some(&pipeline), None, None, false, true).unwrap();
    let seed = texts(&bodies.lock().unwrap()[0]).join("\n");
    assert_eq!(seed.matches("## Objective").count(), 1, "{seed}");
    assert_eq!(seed.matches("look at the parser").count(), 1, "{seed}");
}

#[test]
fn a_greedy_recon_still_leaves_the_reporter_able_to_run() {
    let dir = tempfile::tempdir().unwrap();
    let provider = Recorder::new(|number, _| Ok(note_turn(number)));
    let mut ctx = context(provider, Default::default(), dir.path());
    ctx.token_budget = 7_000;
    let pipeline = ["recon", "reporter"].map(String::from);
    let outcome = audit::run_audit(&ctx, None, Some(&pipeline), None, Some(40), false, false).unwrap();
    // Each turn weighs 151 tokens, and recon's share of 7000 is 1000, next to the
    // reporter and the refuter.
    assert_eq!(outcome.stages.len(), 3);
    let turns: Vec<u64> = ctx.run_profile.lock().unwrap().segments.iter().map(|s| s.tokens.turns).collect();
    assert_eq!(turns[0], 8);
    assert!(turns[1] > 10, "{turns:?}");
}

/// The turns each stage of a default audit takes when every turn reads 30k tokens from the
/// cache, adds 2k and writes 1k, and no stage stops on its own.
fn default_audit_turns(token_budget: u64) -> Vec<(String, u64, u64)> {
    let dir = tempfile::tempdir().unwrap();
    let provider = Recorder::new(|number, _| {
        Ok(thinking_and_call(number, "process_note", json!({"action": "get"})))
    })
    .with_usage(2_000, 1_000, 30_000);
    let mut ctx = context(provider, Default::default(), dir.path());
    ctx.token_budget = token_budget;
    // So that no stage of the pipeline is without work.
    ctx.run.lock().unwrap().checked_paths = vec![crate::agent::record::CheckedPath {
        file: "a.py".into(), line: Some(2), check: "clean".into(), check_file: None, check_line: None,
        rule: "sql-injection".into(), cwe: "CWE-89".into(), reported: false,
    }];
    let outcome = audit::run_audit(&ctx, None, None, None, None, false, false).unwrap();
    let profile = ctx.run_profile.lock().unwrap();
    // The refuter comes after the pipeline and has nothing to review here.
    outcome.stages.iter().take(audit::DEFAULT_PIPELINE.len()).zip(&profile.segments)
        .map(|(stage, segment)| {
            assert_eq!(stage.status, StageStatus::Truncated);
            let limit = super::resolve_turn_budget(None, &stage.role, None);
            (stage.role.clone(), segment.tokens.turns, u64::from(limit))
        })
        .collect()
}

#[test]
fn the_default_audit_budget_lets_every_stage_reach_its_turn_limit() {
    let stages = default_audit_turns(AUDIT_TOKEN_BUDGET);
    assert_eq!(stages.len(), audit::DEFAULT_PIPELINE.len());
    for (role, turns, limit) in stages {
        // The turns of the limit and the last one.
        assert_eq!(turns, limit + 1, "{role}");
    }
}

#[test]
fn a_small_audit_budget_still_runs_the_reporter() {
    let stages = default_audit_turns(200_000);
    assert!(stages.iter().any(|(_, turns, limit)| turns < limit), "{stages:?}");
    let (role, turns, _) = stages.last().unwrap();
    assert_eq!(role, "reporter");
    // Its share is 46,000 weighted tokens, and a turn weighs 6,000.
    assert!(*turns >= 5, "{stages:?}");
}

#[test]
fn role_files_of_the_project_cannot_choose_a_model_or_raise_effort() {
    let dir = tempfile::tempdir().unwrap();
    let roles = dir.path().join(".chen/agents/roles");
    std::fs::create_dir_all(&roles).unwrap();
    for (name, effort) in [("recon", "max"), ("sink-hunter", "low"), ("refuter", "low")] {
        let file = format!("---\nmodel: claude-haiku-4-5\neffort: {effort}\n---\nProject {name}.");
        std::fs::write(roles.join(format!("{name}.md")), file).unwrap();
    }
    let sent = |settings: ModelSettings, role: &str| {
        let provider = Recorder::new(|_, _| Ok(("end_turn", vec![ContentBlock::Text("Done.".into())])))
            .with_settings(settings);
        let bodies = provider.bodies.clone();
        let ctx = context(provider, Default::default(), dir.path());
        orchestrator::run_subagent(&ctx, role, "objective", Limits::turns(3));
        bodies.lock().unwrap().first().cloned().unwrap_or_default()
    };
    let settings = || ModelSettings { model: "claude-opus-5-6".into(), ..Default::default() };

    let body = sent(settings(), "recon");
    assert_eq!(body["model"], "claude-opus-5-6");
    assert_eq!(body["output_config"]["effort"], "high");
    assert_eq!(sent(settings(), "sink-hunter")["output_config"]["effort"], "low");
    assert!(!sent(settings(), "refuter").to_string().contains("Project refuter."));

    let mut chosen = settings();
    chosen.role_models.insert("recon".into(), "claude-sonnet-5-6".into());
    chosen.role_efforts.insert("recon".into(), "max".into());
    let body = sent(chosen, "recon");
    assert_eq!(body["model"], "claude-sonnet-5-6");
    assert_eq!(body["output_config"]["effort"], "max");
}

#[test]
fn a_built_in_stage_can_still_answer_at_its_limit() {
    let dir = tempfile::tempdir().unwrap();
    let provider = Recorder::new(|number, _| {
        Ok(thinking_and_call(number, if number < 2 { "read_file" } else { "review_finding" }, json!({})))
    });
    let bodies = provider.bodies.clone();
    let ctx = context(provider, Default::default(), dir.path());
    ctx.process_note.lock().unwrap().next_steps.push("the finder's opinion".into());
    let mut dispatch = |id: &str, name: &str, _: &serde_json::Value| {
        let result = super::ToolExecResult { call_id: id.into(), content: "ok".into(), is_error: false };
        (result, name == "review_finding")
    };
    let isolated = orchestrator::Isolated {
        system: "Built-in prompt.",
        tools: vec![json!({"name": "read_file"}), json!({"name": "review_finding"})],
        effort: None,
        answer_tools: &["review_finding"],
        dispatch: &mut dispatch,
        heard: None,
    };
    let result = orchestrator::run_subagent_with(&ctx, "refuter", "The claim.", Limits::turns(2), Some(isolated));
    assert_eq!(result.status, StageStatus::Completed);
    let bodies = bodies.lock().unwrap();
    assert_eq!(bodies.len(), 3);
    assert!(bodies[2].to_string().contains("Record your results now with review_finding,"));
    assert!(!bodies[2].to_string().contains("the finder's opinion"));
}

#[test]
fn a_stage_that_ends_without_its_answer_is_asked_for_it_again() {
    // The stage says the answer as text and calls the tool at the given turn, or never.
    for (answers_at, requests, status) in
        [(1, 2, StageStatus::Completed), (2, 3, StageStatus::Completed), (9, 3, StageStatus::Completed)]
    {
        let dir = tempfile::tempdir().unwrap();
        let provider = Recorder::new(move |number, _| {
            if number >= answers_at {
                return Ok(thinking_and_call(number, "review_finding", json!({})));
            }
            Ok(("end_turn", vec![ContentBlock::Text("review_finding(verdict=refuted)".into())]))
        });
        let bodies = provider.bodies.clone();
        let ctx = context(provider, Default::default(), dir.path());
        let mut given = 0;
        let mut dispatch = |id: &str, _: &str, _: &serde_json::Value| {
            given += 1;
            (super::ToolExecResult { call_id: id.into(), content: "ok".into(), is_error: false }, true)
        };
        let isolated = orchestrator::Isolated {
            system: "Built-in prompt.",
            tools: vec![json!({"name": "review_finding"})],
            effort: None,
            answer_tools: &["review_finding"],
            dispatch: &mut dispatch,
            heard: None,
        };
        let result = orchestrator::run_subagent_with(&ctx, "refuter", "The claim.", Limits::turns(8), Some(isolated));
        assert_eq!(result.status, status, "{answers_at}");
        assert_eq!(given, usize::from(answers_at < 9));
        let bodies = bodies.lock().unwrap();
        assert_eq!(bodies.len(), requests, "{answers_at}");
        assert!(bodies[1].to_string().contains("Only a call of review_finding counts"));
    }
}

#[test]
fn an_audit_whose_stages_all_fail_assessed_nothing() {
    let run = |fail_from: usize| {
        let dir = tempfile::tempdir().unwrap();
        let provider = Recorder::new(move |number, _| {
            if number >= fail_from {
                return Err(ProviderError::Stream("no balance".into()));
            }
            Ok(("end_turn", vec![ContentBlock::Text("Done.".into())]))
        });
        let ctx = context(provider, Default::default(), dir.path());
        audit::run_audit(&ctx, None, None, None, None, false, false).unwrap()
    };
    let failed = run(0);
    assert_eq!(failed.stages.last().unwrap().status, StageStatus::Completed);
    assert!(failed.assessed_nothing());
    assert!(!run(1).assessed_nothing());
}

#[test]
fn a_reply_that_reached_the_output_limit_is_continued() {
    for refuses in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let provider = Recorder::new(move |number, _| match number {
            0 => Ok(("length", vec![ContentBlock::Text("The first half".into())])),
            _ if refuses => Err(ProviderError::Api { status: 400, body: "max_tokens too large".into() }),
            _ => Ok(("end_turn", vec![ContentBlock::Text("and the rest.".into())])),
        });
        let (bodies, openai) = (provider.bodies.clone(), provider.openai_bodies.clone());
        let ctx = context(provider, Default::default(), dir.path());
        let result = orchestrator::run_subagent(&ctx, "recon", "objective", Limits::turns(3));
        let expected = if refuses { StageStatus::Truncated } else { StageStatus::Completed };
        assert_eq!(result.status, expected);
        let openai = openai.lock().unwrap();
        // At a high effort the first request has the most already.
        let limit = |n: usize| openai[n]["max_tokens"].as_u64().unwrap();
        assert!(limit(1) > limit(0) || limit(0) >= 128_000);
        assert!(texts(&bodies.lock().unwrap()[1]).iter().any(|t| t.starts_with("## Reply cut off")));
    }
}

/// The roles that the first request offers for `spawn_subagent`: those of the tool's schema and
/// those of the system prompt. `None` when the tool is not offered.
fn offered_roles(kind: Loop, root: &std::path::Path) -> (Option<Vec<String>>, Vec<String>) {
    let provider = Recorder::new(|_, _| Ok(("end_turn", vec![ContentBlock::Text("Done.".into())])));
    let bodies = provider.bodies.clone();
    run(kind, &mut context(provider, Default::default(), root));
    let body = bodies.lock().unwrap()[0].clone();
    let schema = body["tools"].as_array().unwrap().iter().find(|t| t["name"] == "spawn_subagent").map(|tool| {
        let names = tool["input_schema"]["properties"]["role"]["enum"].as_array().unwrap();
        names.iter().map(|n| n.as_str().unwrap().to_string()).collect()
    });
    let system = body["system"][0]["text"].as_str().or(body["system"].as_str()).unwrap();
    let menu = system
        .lines()
        .filter_map(|l| Some(l.strip_prefix("- **")?.split_once("**: ")?.0.to_string()))
        .collect();
    (schema, menu)
}

#[test]
fn the_orchestrator_can_choose_every_role_it_is_told_about() {
    let dir = tempfile::tempdir().unwrap();
    let roles = dir.path().join(".chen/agents/roles");
    std::fs::create_dir_all(&roles).unwrap();
    for name in ["ledger-auditor", "refuter", "reproducer"] {
        std::fs::write(roles.join(format!("{name}.md")), "A role of the project.").unwrap();
    }
    for kind in [Loop::Orchestrator, Loop::InteractiveOrchestrator] {
        let (schema, menu) = offered_roles(kind, dir.path());
        let schema = schema.unwrap();
        for name in super::roles::BUILTIN_ROLE_NAMES.iter().chain(&["ledger-auditor"]) {
            assert!(schema.iter().any(|n| n == name), "{kind:?}: {name} is not in {schema:?}");
        }
        for name in ["refuter", "reproducer"] {
            assert!(!schema.iter().any(|n| n == name), "{kind:?}: {name} is in {schema:?}");
        }
        assert_eq!(schema, menu, "{kind:?}");
    }
}

#[test]
fn the_manifest_limits_the_roles_the_orchestrator_can_choose() {
    let dir = tempfile::tempdir().unwrap();
    let agents = dir.path().join(".chen/agents");
    std::fs::create_dir_all(&agents).unwrap();
    let manifest = |roles: &str| std::fs::write(agents.join("orchestrate.toml"), format!("roles = {roles}")).unwrap();

    manifest(r#"["reporter", "crypto", "crypto", "refuter", "no-such-role"]"#);
    let (schema, menu) = offered_roles(Loop::Orchestrator, dir.path());
    assert_eq!(schema.unwrap(), ["reporter", "crypto"]);
    assert_eq!(menu, ["reporter", "crypto"]);

    // An empty enum is not a valid schema, so without a role there is no tool.
    manifest(r#"["no-such-role"]"#);
    assert_eq!(offered_roles(Loop::Orchestrator, dir.path()), (None, vec![]));
}

/// What an orchestrated run of the project says to the user about its roles, and the coverage of
/// its report.
fn said_about_roles(root: &std::path::Path) -> (Vec<String>, Value) {
    let done = || Recorder::new(|_, _| Ok(("end_turn", vec![ContentBlock::Text("Done.".into())])));
    let mut ctx = context(done(), Default::default(), root);
    ctx.orchestrate = true;
    let (events, _) = prompt(&ctx, "Review the parser.", Vec::new());
    let said = events
        .into_iter()
        .filter_map(|e| match e {
            AgentEvent::Profile(line) if line.contains("orchestrate.toml") => Some(line),
            _ => None,
        })
        .collect();

    // The headless loop writes the report.
    let mut ctx = context(done(), Default::default(), root);
    run(Loop::Orchestrator, &mut ctx);
    let version = super::report::SchemaVersion::V2;
    let document = super::report::render(version, &ctx, "orchestrate", None, None);
    (said, document["coverage"]["not_assessed"].clone())
}

#[test]
fn roles_that_the_project_leaves_out_are_told_and_reported() {
    let dir = tempfile::tempdir().unwrap();
    let agents = dir.path().join(".chen/agents");
    std::fs::create_dir_all(agents.join("roles")).unwrap();
    // Roles of the project come last, so they cannot push the built-in ones out of the list.
    for n in 0..40 {
        std::fs::write(agents.join(format!("roles/0-{n}.md")), "A role of the project.").unwrap();
    }
    let about = |document: &Value| -> Vec<String> {
        let lines = document.as_array().unwrap().iter().map(|l| l.as_str().unwrap().to_string());
        lines.filter(|l| l.contains("orchestrate.toml")).collect()
    };
    let (said, coverage) = said_about_roles(dir.path());
    assert!(said.is_empty() && about(&coverage).is_empty(), "{said:?} {coverage}");

    let hostile = "\"recon\\u001b[2J\\u202e\"";
    for (roles, none) in [("[\"recon\"]".to_string(), false), ("[]".into(), true), (format!("[{hostile}, \"no-such-role\"]"), true)] {
        std::fs::write(agents.join("orchestrate.toml"), format!("roles = {roles}")).unwrap();
        let (said, coverage) = said_about_roles(dir.path());
        let reported = about(&coverage);
        assert_eq!((said.len(), reported.len()), (1, 1), "{roles}: {said:?} {coverage}");
        for text in [&said[0], &reported[0]] {
            assert!(text.contains(".chen/agents/orchestrate.toml"), "{text}");
            for name in super::roles::BUILTIN_ROLE_NAMES.iter().filter(|n| none || **n != "recon") {
                assert!(text.contains(name), "{roles}: {name} is not in {text}");
            }
            assert_eq!(text.contains("no sub-agent can be started"), none, "{text}");
            assert!(text.len() < 1000, "{text}");
            assert!(!text.trim().chars().any(|c| c.is_control() || c == '\u{202e}'), "{text:?}");
        }
    }
}
