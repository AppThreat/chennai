//! The prompts of the server, which many clients offer as slash commands. Their text is that of the
//! skills, so an agent that has only the server works the same way.

use crate::setup::plugin;
use serde_json::{Value, json};

struct Prompt {
    name: &'static str,
    description: &'static str,
    skill: &'static str,
    argument: &'static str,
    argument_description: &'static str,
    /// The first sentence, in which `{}` is the argument.
    with: &'static str,
    without: &'static str,
}

const PROMPTS: [Prompt; 4] = [
    Prompt {
        name: "review-change",
        description: "Review the current branch or a pull request for security",
        skill: "chennai-change-review",
        argument: "base",
        argument_description: "The revision to compare with, such as origin/main",
        with: "Review what changed since `{}` in this project for its security effect.",
        without: "Review what the current branch changes in this project for its security effect. Find the base branch yourself.",
    },
    Prompt {
        name: "security-review",
        description: "Audit this project, or a part of it, for security weaknesses",
        skill: "chennai-audit",
        argument: "scope",
        argument_description: "A folder, a feature or a kind of weakness",
        with: "Audit this project for security weaknesses. Limit it to: {}.",
        without: "Audit this project for security weaknesses.",
    },
    Prompt {
        name: "check-claim",
        description: "Find out whether one suspected weakness is real",
        skill: "chennai-prove",
        argument: "claim",
        argument_description: "The suspected weakness, with its place in the code when that is known",
        with: "Find out whether this is true: {}",
        without: "Find out whether the weakness that was spoken of last is real.",
    },
    Prompt {
        name: "fuzz",
        description: "Fuzz a parser or another reader of input in a container",
        skill: "chennai-fuzz",
        argument: "target",
        argument_description: "The function, file or program to fuzz",
        with: "Fuzz this: {}",
        without: "Find the code of this project that is most worth fuzzing, and fuzz it.",
    },
];

pub fn definitions() -> Vec<Value> {
    let shown = |p: &Prompt| {
        let argument = json!({"name": p.argument, "description": p.argument_description, "required": false});
        json!({"name": p.name, "description": p.description, "arguments": [argument]})
    };
    PROMPTS.iter().map(shown).collect()
}

pub fn get(params: &Value) -> Result<Value, String> {
    let name = params["name"].as_str().unwrap_or_default();
    let prompt = PROMPTS.iter().find(|p| p.name == name).ok_or_else(|| format!("unknown prompt {name}"))?;
    let given = params["arguments"][prompt.argument].as_str().map(str::trim).filter(|s| !s.is_empty());
    let first = given.map_or_else(|| prompt.without.to_string(), |given| prompt.with.replace("{}", given));
    let text = format!("{first} Use the tools of the chennai MCP server.\n\n{}", plugin::as_prompt(prompt.skill));
    let message = json!({"role": "user", "content": {"type": "text", "text": text}});
    Ok(json!({"description": prompt.description, "messages": [message]}))
}
