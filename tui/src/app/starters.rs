//! The questions offered before anything was asked.

use super::*;

impl App {
    /// The language of the project in words, where the analysis names it by the frontend of atom.
    /// Empty when it is not known.
    pub fn language_in_words(&self) -> String {
        let named = self.project_language.as_deref().unwrap_or(&self.summary.language);
        let words = match named.to_ascii_uppercase().as_str() {
            "PYTHONSRC" | "PYTHON" => "Python",
            "JSSRC" | "JAVASCRIPT" => "JavaScript",
            "JAVASRC" | "JAVA" | "JAR" => "Java",
            "NEWC" | "C" => "C/C++",
            "PHP" => "PHP",
            "RUBYSRC" | "RUBY" => "Ruby",
            "RUST" => "Rust",
            "GO" => "Go",
            _ => named,
        };
        words.to_string()
    }

    /// Generate contextual starter questions based on the loaded backend, summary, and BOM data.
    /// Only generates questions when the agent is available or in non-atom mode.
    pub fn generate_starter_questions(&mut self) {
        let mut questions: Vec<StarterQuestion> = Vec::new();
        let bom_note = self.bom_store.as_ref().map(|s| s.total_components).filter(|&c| c > 0);

        if let Some(ref backend) = self.backend {
            let lang = self.project_language.as_deref().unwrap_or("the");
            match backend.backend_name() {
                "rusi" => {
                    questions.push(StarterQuestion {
                        label: format!("Summarize this {lang} project"),
                        command: "Provide a high-level summary of this Rust project — its main modules, packages, and architecture.".into(),
                    });
                    questions.push(StarterQuestion {
                        label: "List security signals".into(),
                        command: "What security signals and vulnerabilities were detected? Show me the details.".into(),
                    });
                    if let Some(n) = bom_note {
                        questions.push(StarterQuestion {
                            label: format!("Explore {n} dependencies"),
                            command: format!("Explore the {n} dependencies in this project. Are there any vulnerable components?"),
                        });
                    }
                    questions.push(StarterQuestion {
                        label: "Show data flows".into(),
                        command: "Trace the data flows through this application and highlight injection paths.".into(),
                    });
                }
                "golem" => {
                    questions.push(StarterQuestion {
                        label: format!("Summarize this {lang} project"),
                        command: "Provide a high-level summary of this Go project — its main packages, modules, and architecture.".into(),
                    });
                    questions.push(StarterQuestion {
                        label: "Show vulnerabilities".into(),
                        command: "What vulnerabilities were found in this Go project? Show me the details.".into(),
                    });
                    if let Some(n) = bom_note {
                        questions.push(StarterQuestion {
                            label: format!("Explore {n} dependencies"),
                            command: format!("Explore the {n} dependencies in this project. Are there any vulnerable components?"),
                        });
                    }
                    questions.push(StarterQuestion {
                        label: "Explore call graph".into(),
                        command: "Show me the call graph and function entry points in this project.".into(),
                    });
                }
                "kosi" => {
                    questions.push(StarterQuestion {
                        label: format!("Summarize this {lang} project"),
                        command: "Provide a high-level summary of this Kotlin project — its main modules, packages, and architecture.".into(),
                    });
                    questions.push(StarterQuestion {
                        label: "Show data flows".into(),
                        command: "Trace the data flows through this Kotlin project and highlight injection paths.".into(),
                    });
                    if let Some(n) = bom_note {
                        questions.push(StarterQuestion {
                            label: format!("Explore {n} dependencies"),
                            command: format!("Explore the {n} dependencies in this project. Are there any vulnerable components?"),
                        });
                    }
                    questions.push(StarterQuestion {
                        label: "Explore the API".into(),
                        command: "Which HTTP endpoints does this project expose, and which of them reach a dangerous sink?".into(),
                    });
                }
                "dosai" => {
                    questions.push(StarterQuestion {
                        label: format!("Summarize this {lang} project"),
                        command: "Provide a high-level summary of this .NET application — its main data flows, entry points, and architecture.".into(),
                    });
                    questions.push(StarterQuestion {
                        label: "Trace data flows".into(),
                        command: "Trace the data flows through this .NET application. Show me sources, sinks, and paths.".into(),
                    });
                    if let Some(n) = bom_note {
                        questions.push(StarterQuestion {
                            label: format!("Explore {n} dependencies"),
                            command: format!("Explore the {n} dependencies in this project. Are there any vulnerable components?"),
                        });
                    }
                    questions.push(StarterQuestion {
                        label: "Find weaknesses".into(),
                        command: "What security weaknesses and dangerous API reachability were discovered?".into(),
                    });
                }
                "blint" => {
                    questions.push(StarterQuestion {
                        label: "Summarize this binary".to_string(),
                        command: "Summarize this binary — what type is it and what capabilities does it have?".into(),
                    });
                    questions.push(StarterQuestion {
                        label: "Show findings".into(),
                        command: "What security findings and capabilities were detected in this binary?".into(),
                    });
                    if let Some(n) = bom_note {
                        questions.push(StarterQuestion {
                            label: format!("Explore {n} components"),
                            command: format!("Explore the {n} SBOM components in this binary."),
                        });
                    }
                    questions.push(StarterQuestion {
                        label: "List symbols".into(),
                        command: "List the symbols, imports, and exports in this binary.".into(),
                    });
                }
                _ => {}
            }
        }

        // Atom mode with agent enabled: generate questions based on summary rows.
        if questions.is_empty() && !self.non_atom && self.agent_enabled {
            let lang = match self.language_in_words().as_str() {
                "" => String::new(),
                known => format!("{known} "),
            };
            questions.push(StarterQuestion {
                label: format!("Summarize this {lang}project"),
                command: format!("Provide a high-level summary of this {lang}project — its main modules, classes, and architecture."),
            });
            // Mention interesting summary figures.
            for row in &self.summary.rows {
                if row.count > 0 && matches!(row.label.as_str(), "classes" | "methods" | "files") {
                    questions.push(StarterQuestion {
                        label: format!("List {label} ({count})", label = row.label.to_lowercase(), count = row.count),
                        command: format!("Show me the {count} {label} in this project.", label = row.label.to_lowercase(), count = row.count),
                    });
                    if questions.len() >= 3 { break; }
                }
            }
            if questions.len() < 2 && let Some(n) = bom_note {
                questions.push(StarterQuestion {
                    label: format!("Explore {n} dependencies"),
                    command: format!("Explore the {n} dependencies in this project."),
                });
            }
            if questions.is_empty() {
                questions.push(StarterQuestion {
                    label: "Explore the codebase".into(),
                    command: "Help me explore and understand this codebase.".into(),
                });
            }
        }

        // Fallback: generic questions if none were generated above.
        if questions.is_empty() {
            // With a space, so that nothing is left of it when the language is not known.
            let lang = self.project_language.as_ref().map(|l| format!("{l} ")).unwrap_or_default();
            questions.push(StarterQuestion {
                label: format!("Summarize this {lang}project"),
                command: format!("Provide a high-level summary of this {lang}project — its main modules and architecture."),
            });
            if let Some(n) = bom_note {
                questions.push(StarterQuestion {
                    label: format!("Explore {n} dependencies"),
                    command: format!("Explore the {n} dependencies in this project."),
                });
            }
            questions.push(StarterQuestion {
                label: "Explore the codebase".into(),
                command: "Help me explore and understand this codebase.".into(),
            });
        }

        self.starter_questions = questions;

        // Ask the driver to refine these into context-aware questions via a one-shot LLM
        // call (best-effort, time-boxed). Templates above show instantly meanwhile.
        if self.agent_enabled && !self.starter_refined {
            self.starter_refine_pending = true;
        }
    }

    /// Compact, factual context for the starter-question refinement prompt: language,
    /// summary counts, backend digest, and the BOM component count + a few names.
    pub fn starter_question_context(&self) -> String {
        let mut out = String::new();
        if let Some(ref backend) = self.backend {
            let lang = self.project_language.as_deref().unwrap_or("unknown");
            out.push_str(&format!("Backend: {} | Language: {lang}\n", backend.backend_name()));
            out.push_str(&backend.summary());
            out.push('\n');
        } else {
            let lang = if self.summary.language.is_empty() { "unknown" } else { &self.summary.language };
            out.push_str(&format!("Language: {lang}\n"));
            for row in &self.summary.rows {
                out.push_str(&format!("{}: {}\n", row.label, row.count));
            }
        }
        if let Some(ref store) = self.bom_store
            && store.total_components > 0 {
                out.push_str(&format!(
                    "\nSBOM: {} components, {} dependencies, {} services\n",
                    store.total_components, store.total_dependencies, store.total_services,
                ));
                let names: Vec<String> = store.components.iter().take(15)
                    .map(|r| format!("{} {}", r.name_display(), r.version_display()))
                    .collect();
                if !names.is_empty() {
                    out.push_str(&format!("Sample components: {}\n", names.join(", ")));
                }
            }
        out
    }

    /// Replace the displayed starter questions with LLM-refined ones, but only while the
    /// empty-state is still showing (no agent run started, no output displacing it).
    pub fn apply_refined_starter_questions(&mut self, questions: Vec<StarterQuestion>) {
        if questions.is_empty() { return; }
        if self.chat.active || !self.chat.transcript.is_empty() { return; }
        self.starter_questions = questions;
    }

    /// Execute a starter question: fill the REPL with its command and submit.
    pub(crate) fn run_starter_question(&mut self, idx: usize) {
        let command = match self.starter_questions.get(idx) {
            Some(q) => q.command.clone(),
            None => return,
        };
        self.repl.set_text(&command);
        self.execute(&command);
        self.repl.clear();
        // Switch focus to Output so the user sees the result.
        self.focus = Panel::Output;
    }
}
