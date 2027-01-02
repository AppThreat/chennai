//! `target.toml`: what is fuzzed and how.
//!
//! A person can edit it, and a project can have it in its repository, so nothing in it is trusted.
//! Its commands run only inside the container. Its limits only lower those of the run.

use super::Limits;
use crate::agent::container::valid_image;
use serde::{Deserialize, Serialize};
use std::path::{Component, Path};

pub const FILE: &str = "target.toml";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Language {
    Go,
    Rust,
    C,
    Javascript,
    Python,
    Php,
    Ruby,
    Java,
    Kotlin,
    Scala,
    /// C#, F# and Visual Basic.
    Dotnet,
    /// A program that reads a file, whatever it is written in.
    #[default]
    Program,
}

impl Language {
    pub const ALL: [Language; 12] = [
        Language::Go,
        Language::Rust,
        Language::C,
        Language::Javascript,
        Language::Python,
        Language::Php,
        Language::Ruby,
        Language::Java,
        Language::Kotlin,
        Language::Scala,
        Language::Dotnet,
        Language::Program,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Language::Go => "go",
            Language::Rust => "rust",
            Language::C => "c",
            Language::Javascript => "javascript",
            Language::Python => "python",
            Language::Php => "php",
            Language::Ruby => "ruby",
            Language::Java => "java",
            Language::Kotlin => "kotlin",
            Language::Scala => "scala",
            Language::Dotnet => "dotnet",
            Language::Program => "program",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Language::ALL.into_iter().find(|l| l.name() == name)
    }

    /// The official images that can build it, the best first.
    pub fn images(self) -> &'static [&'static str] {
        match self {
            Language::Go => &["golang"],
            Language::Rust => &["rust"],
            Language::C => &["gcc", "silkeh/clang", "rust", "golang"],
            Language::Javascript => &["node"],
            Language::Python => &["python"],
            Language::Php => &["php"],
            Language::Ruby => &["ruby"],
            Language::Java | Language::Scala => &["eclipse-temurin", "gradle", "maven", "amazoncorretto", "sapmachine"],
            // It has the compiler too.
            Language::Kotlin => &["gradle", "eclipse-temurin", "maven", "amazoncorretto", "sapmachine"],
            Language::Dotnet => &["mcr.microsoft.com/dotnet/sdk"],
            Language::Program => &[],
        }
    }

    /// The image to name where none is there.
    pub fn example_image(self) -> &'static str {
        match self {
            Language::Go => "golang:1.27",
            Language::Rust => "rust:1",
            Language::C => "gcc:15",
            Language::Javascript => "node:26",
            Language::Python => "python:3",
            Language::Php => "php:8-cli",
            Language::Ruby => "ruby:3",
            Language::Java | Language::Scala => "eclipse-temurin:25",
            Language::Kotlin => "gradle:jdk25",
            Language::Dotnet => "mcr.microsoft.com/dotnet/sdk:10.0",
            Language::Program => "debian:stable",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Spec {
    pub name: String,
    pub language: Language,
    /// What is tested, in a sentence.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub about: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub function: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub file: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    /// A fuzz test that the project has, such as `FuzzParse`, with its folder in `directory`.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub existing: String,
    /// The folder of the module, crate or package, relative to the project.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub directory: String,
    /// What the existing test takes: `bytes`, `string`, or `other`, which only its own fuzzer can make.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub input: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub image: String,
    /// A folder of the project with valid files.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub seed_directory: String,
    /// The files in `seeds/` are only something to start from, and not known to be valid.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub generic_seeds: bool,
    #[serde(skip_serializing_if = "Step::is_empty")]
    pub build: Step,
    #[serde(skip_serializing_if = "Step::is_empty")]
    pub generate: Step,
    #[serde(skip_serializing_if = "Program::is_empty")]
    pub run: Program,
    /// A second program that has to print the same.
    #[serde(skip_serializing_if = "Program::is_empty")]
    pub compare: Program,
    #[serde(skip_serializing_if = "Lower::is_empty")]
    pub limits: Lower,
    #[serde(rename = "case", skip_serializing_if = "Vec::is_empty")]
    pub cases: Vec<Case>,
}

/// A command for `/bin/sh` in the container.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Step {
    pub command: String,
}

impl Step {
    fn is_empty(&self) -> bool {
        self.command.is_empty()
    }
}

/// A program and its arguments. `{files}` stands for the inputs, and `{file}` for one.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Program {
    pub command: Vec<String>,
    /// The ending that an input needs, such as `.json`.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub ending: String,
}

impl Program {
    pub fn is_empty(&self) -> bool {
        self.command.is_empty()
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Lower {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_mb: Option<u64>,
}

impl Lower {
    fn is_empty(&self) -> bool {
        *self == Lower::default()
    }
}

/// A file in `cases/`, written there or made by the generator.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Case {
    pub file: String,
    pub about: String,
    /// A valid file, which has to be read.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub control: bool,
    /// Whether the tool that owns the format accepts the file and reads its `.records` from it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accepted: Option<bool>,
}

/// A name that can be a folder and an argument.
pub fn is_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 80
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
}

/// The name of a case. What stands before a `~` tells it apart from others.
fn is_case(name: &str) -> bool {
    let (first, rest) = name.split_once('~').unwrap_or((name, "a"));
    is_name(first) && name.len() <= 200 && super::run::seen_name(rest) == rest && !rest.is_empty()
}

/// A relative path that stays below its folder. An empty one is the folder itself.
pub fn is_inside(path: &str) -> bool {
    !path.contains(['\\', '\0', '\n', '\'', '"', '$', '`'])
        && path.len() <= 300
        && Path::new(path).components().all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
}

impl Spec {
    pub fn read(text: &str) -> Result<Spec, String> {
        let spec: Spec = toml::from_str(text).map_err(|e| format!("{FILE}: {}", e.message()))?;
        spec.check()?;
        Ok(spec)
    }

    pub fn check(&self) -> Result<(), String> {
        let wrong = |what: &str| Err(format!("{FILE}: {what}"));
        if !is_name(&self.name) {
            return wrong("the name may have letters, digits, '-', '_' and '.'");
        }
        if !self.image.is_empty() && !valid_image(&self.image) {
            return wrong("the image is not an image reference");
        }
        for path in [&self.directory, &self.seed_directory] {
            if !is_inside(path) {
                return wrong(&format!("'{path}' is not a folder below the project"));
            }
        }
        if !self.existing.is_empty() && !is_name(&self.existing) {
            return wrong("the name of the existing test is not plain");
        }
        if !matches!(self.input.as_str(), "" | "bytes" | "string" | "other") {
            return wrong("input is 'bytes', 'string' or 'other'");
        }
        if self.cases.len() > 500 {
            return wrong("there are more than 500 cases");
        }
        if let Some(case) = self.cases.iter().find(|c| !is_case(&c.file)) {
            return wrong(&format!("the case '{}' is not the name of a file in cases/", case.file));
        }
        for program in [&self.run, &self.compare] {
            if program.command.iter().any(|a| a.contains(['\n', '\0'])) {
                return wrong("an argument of a program has a line break");
            }
            let takes = |what: &str| program.command.iter().any(|a| a.contains(what));
            if !program.is_empty() && !takes("{file}") && !takes("{files}") {
                return wrong("the command needs {file} or {files} where the input goes");
            }
            let plain = program.ending.chars().all(|c| c.is_ascii_alphanumeric() || ".-_".contains(c));
            if !plain || program.ending.len() > 20 {
                return wrong("the ending of the inputs is not plain");
            }
        }
        if self.language == Language::Program && self.run.is_empty() {
            return wrong("a program needs [run] with its command");
        }
        Ok(())
    }

    pub fn write(&self) -> String {
        toml::to_string_pretty(self).unwrap_or_default()
    }

    /// `limits`, lowered to what the target asks for.
    pub fn lower(&self, limits: Limits) -> Limits {
        let less = |now: u64, asked: Option<u64>, least: u64| asked.map_or(now, |a| a.max(least).min(now));
        Limits {
            seconds: less(limits.seconds, self.limits.seconds, 1),
            input_ms: less(limits.input_ms, self.limits.input_ms, 50),
            memory_mb: less(limits.memory_mb, self.limits.memory_mb, 128),
            ..limits
        }
    }
}
