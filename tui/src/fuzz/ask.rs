//! A conversation with a model that has one question and one tool to answer with, for the roles of fuzzing that
//! only read.

use super::{known, prepare};
use crate::agent::budget::Limits;
use crate::agent::markdown::{clip, visible};
use crate::agent::orchestrator::{Isolated, run_subagent_with};
use crate::agent::review::dispatch_read_only;
use crate::agent::{AgentCtx, ToolExecResult, mentor, parse_frontmatter, tools};
use serde_json::Value;

/// Who is asked, and what.
pub struct Question<'a> {
    /// The name of the role, for the records and the lines that a person sees.
    pub name: &'a str,
    /// The file of the role.
    pub role: &'a str,
    pub objective: &'a str,
    pub tokens: u64,
    /// The tool that takes the answer.
    pub tool: Value,
}

/// Ask until `read` accepts an answer. What it refuses goes back to the model with the reason.
pub fn ask<T>(ctx: &AgentCtx, reach: &known::Reach, question: Question<'_>, tell: &dyn Fn(&str), read: &dyn Fn(&Value) -> Result<T, String>) -> Result<T, String> {
    let role = parse_frontmatter(question.role);
    let source = prepare::source(ctx, reach);
    let answer_tool = question.tool["name"].as_str().unwrap_or_default().to_string();
    let mut definitions = tools::read_only_tool_definitions(ctx);
    definitions.retain(|t| t["name"] != mentor::HELP);
    definitions.extend([prepare::facts_tool(), mentor::help_tool(), question.tool]);
    let mut outcome = None;
    let mut dispatch = |call: &str, name: &str, input: &Value| -> (ToolExecResult, bool) {
        let result = |content: String, is_error| ToolExecResult { call_id: call.into(), content, is_error };
        if let Some(answer) = prepare::helped(reach, source, name, input) {
            let is_error = answer.is_err();
            return (result(answer.unwrap_or_else(|e| e), is_error), false);
        }
        if name != answer_tool {
            let what = input.as_object().and_then(|o| o.values().find_map(|v| v.as_str())).unwrap_or_default();
            tell(&format!("the {} uses {} {}", question.name, visible(name), crate::views::one_line(&clip(&visible(what), 100))));
            return (dispatch_read_only(ctx, &definitions, call, name, input), false);
        }
        let read = match crate::agent::invalid_arguments(input) {
            Some(why) => Err(why),
            None => read(input),
        };
        match read {
            Ok(answer) => {
                outcome = Some(answer);
                (result("recorded".into(), false), true)
            }
            Err(why) => (result(format!("not recorded: {why}"), true), false),
        }
    };
    let limits = Limits { max_turns: role.max_turns.unwrap_or(20), max_tokens: Some(question.tokens) };
    let result = run_subagent_with(
        ctx,
        question.name,
        question.objective,
        limits,
        Some(Isolated {
            system: &format!("{}\n\n{}", role.body, mentor::brief(source)),
            tools: definitions.clone(),
            effort: role.effort.clone(),
            answer_tools: &[&answer_tool],
            dispatch: &mut dispatch,
            heard: None,
        }),
    );
    outcome.ok_or_else(|| format!("the {} gave no answer: {}", question.name, visible(&clip(&result.error.unwrap_or(result.summary), 400))))
}
