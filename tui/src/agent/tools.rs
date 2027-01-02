//! Tool definitions (JSON Schemas) and the dispatch function for executing tools.
//!
//! The LLM sees these schemas and can request tool calls. [`dispatch_tool`] routes each call to
//! either the engine (NDJSON) or a local shell command, enforcing access controls and timeouts.

use crate::config::{Config, MemoryStore};
use serde_json::{json, Value};

/// The tools a session offers: atom's when an atom is open, the loaded backend's, and the shared
/// ones.
pub fn session_tool_definitions(ctx: &crate::agent::AgentCtx) -> Vec<Value> {
    let mut tools = match (ctx.engine.is_some(), ctx.backend.as_ref()) {
        // Atom + backend (e.g. APK/JAR with both atom and blint): atom-primary, both toolsets.
        (true, Some(backend)) => atom_plus_backend_tool_definitions(backend),
        (false, Some(backend)) => backend_tool_definitions(backend),
        (true, None) => all_tool_definitions(),
        (false, None) => non_atom_tool_definitions(),
    };
    if ctx.engine.is_some() || ctx.backend.is_some() {
        tools.push(super::mentor::help_tool());
    }
    tools.append(&mut crate::fuzz::client::tools(ctx.fuzz));
    tools
}

/// Return the tool definitions for a given backend (shell + backend-specific).
#[allow(clippy::borrowed_box)]
pub fn backend_tool_definitions(backend: &Box<dyn crate::shared::backend::Backend>) -> Vec<Value> {
    let mut tools = non_atom_tool_definitions();
    tools.append(&mut backend.tool_definitions());
    tools
}

/// Combined toolset for an atom that ALSO has a loaded analysis backend (e.g. an
/// APK/JAR analyzed by both atom and blint). Atom is primary; the backend's own
/// tools are appended. The shared shell/BOM tools (already in `all_tool_definitions`)
/// are filtered out of the backend set so they aren't duplicated.
#[allow(clippy::borrowed_box)]
pub fn atom_plus_backend_tool_definitions(backend: &Box<dyn crate::shared::backend::Backend>) -> Vec<Value> {
    let mut tools = all_tool_definitions();
    let shared = non_atom_tool_definitions();
    let shared_names: std::collections::HashSet<&str> =
        shared.iter().filter_map(|t| t["name"].as_str()).collect();
    for t in backend.tool_definitions() {
        let dup = t["name"].as_str().map(|n| shared_names.contains(n)).unwrap_or(false);
        if !dup {
            tools.push(t);
        }
    }
    tools
}

/// Return the full set of tool definitions sent to the LLM on every turn.
pub fn all_tool_definitions() -> Vec<Value> {
    vec![
        atom_traversal_docs(),
        atom_summary(),
        atom_query(),
        atom_dsl_eval(),
        atom_flows(),
        atom_flows_through(),
        atom_callsites(),
        atom_callgraph(),
        atom_controlflow(),
        atom_reaches(),
        atom_trace_back(),
        atom_access_map(),
        atom_detail(),
        atom_algorithms(),
        project_memory(),
        report_finding_tool(),
        process_note_tool(),
        atom_package_uses(),
        bom_query(),
        evidence_query(),
        ripgrep_tool(),
        read_file_tool(),
        git_diff_tool(),
        git_log_tool(),
        git_show_tool(),
    ]
}

/// Return the set of tool definitions for non-atom analysis modes (e.g., rusi).
/// These exclude atom_* engine tools and include tool-specific tools.
pub fn non_atom_tool_definitions() -> Vec<Value> {
    vec![
        project_memory(),
        report_finding_tool(),
        process_note_tool(),
        bom_query(),
        evidence_query(),
        ripgrep_tool(),
        read_file_tool(),
        git_diff_tool(),
        git_log_tool(),
        git_show_tool(),
    ]
}

/// The tools that only read, for a stage that must not change anything. Left out are the tools that
/// record (`report_finding`, `process_note`, `project_memory`) and those that run an expression of
/// the model's in the engine (`atom_dsl_eval`, `atom_flows`, `atom_algorithms`).
pub fn read_only_tool_definitions(ctx: &crate::agent::AgentCtx) -> Vec<Value> {
    // Every definition is sent with every turn, so only what one claim needs is here.
    const READ_ONLY: [&str; 12] = [
        super::mentor::HELP, "evidence_query", "atom_query", "atom_callsites", "atom_callgraph", "atom_controlflow",
        "atom_reaches", "atom_trace_back", "atom_access_map", "atom_detail", "ripgrep", "read_file",
    ];
    session_tool_definitions(ctx)
        .into_iter()
        .filter(|tool| {
            let name = tool["name"].as_str().unwrap_or_default();
            READ_ONLY.contains(&name) || crate::shared::backend::backend_command(name).is_some()
        })
        .collect()
}

/// The `review_finding` tool, offered to the refuter only.
pub fn review_finding_tool() -> Value {
    json!({
        "name": "review_finding",
        "description": "Give your verdict on the finding under review. A refutation needs a ground and at \
least one citation of a file and line that exist in the source root. The ground is then checked in code, \
and the finding stays when that does not confirm it.",
        "input_schema": {
            "type": "object",
            "properties": {
                "finding_id": { "type": "string" },
                "verdict": { "type": "string", "enum": ["upheld", "refuted", "not_assessed"] },
                "ground": {
                    "type": "string",
                    "enum": ["sanitized", "authorized", "dead_code", "test_code", "trusted_input", "duplicate", "out_of_scope"]
                },
                "reason": { "type": "string", "description": "What the code shows, in a few sentences" },
                "citations": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "file": { "type": "string", "description": "Path relative to the source root, or the id of an evidence record (E-...), which has no line" },
                            "line": { "type": "integer" }
                        },
                        "required": ["file"]
                    }
                }
            },
            "required": ["finding_id", "verdict", "reason"]
        }
    })
}

/// The `run_reproducer` tool, offered to the reproducer only.
pub fn run_reproducer_tool() -> Value {
    json!({
        "name": "run_reproducer",
        "description": "Write test files and run a command on them in a container without a network. The \
project is at /src and the files at /repro, both read-only; /tmp is writable. The marker to be \
printed by the claimed effect is in $CHENNAI_MARKER.",
        "input_schema": {
            "type": "object",
            "properties": {
                "finding_id": { "type": "string" },
                "files": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "path": { "type": "string", "description": "Relative path below /repro" },
                            "content": { "type": "string" }
                        },
                        "required": ["path", "content"]
                    }
                },
                "command": { "type": "string", "description": "A shell command, run by /bin/sh in /repro. For the TypeScript of a project: node --experimental-transform-types --import /repro/load-ts.mjs /repro/t.mjs, where chennai adds load-ts.mjs and the test does process.chdir('/src') and await import('/src/routes/a.ts')" },
                "image": { "type": "string", "description": "One of the images listed as available" }
            },
            "required": ["finding_id", "files", "command"]
        }
    })
}

/// The `run_bypass` tool, offered to the reproducer only. `prove_bypass` of the MCP server has the
/// same arguments.
pub fn run_bypass_tool() -> Value {
    let mut properties = run_reproducer_tool()["input_schema"]["properties"].clone();
    properties["check"] = json!({
        "type": "object",
        "description": "The one check to take out for a run: its lines, their code as the file has it, and what stands there without it",
        "properties": {
            "file": { "type": "string", "description": "Path relative to the source root" },
            "line": { "type": "integer" },
            "end_line": { "type": "integer" },
            "code": { "type": "string", "description": "The code at these lines" },
            "without": { "type": "string", "description": "What replaces these lines, indented as the file needs it" }
        },
        "required": ["file", "line", "code", "without"]
    });
    properties["plain"] = json!({ "type": "string", "description": "The plain attack input, which the check stops" });
    properties["bypass"] = json!({ "type": "string", "description": "The input that gets through the check" });
    properties["reasons"] = json!({
        "type": "array",
        "description": "For each check on the path, why the bypass input passes it",
        "items": {
            "type": "object",
            "properties": { "check": { "type": "string" }, "why_passed": { "type": "string" } },
            "required": ["check", "why_passed"]
        }
    });
    json!({
        "name": "run_bypass",
        "description": "Prove that an input gets through a check. The test reads the input from the file \
named in $CHENNAI_INPUT and drives the project's own code; the claimed effect prints $CHENNAI_MARKER. \
It catches a refusal and prints $CHENNAI_DONE as the last thing in every run. chennai runs it four times: the plain input (no marker), the plain input with the check replaced by \
`without` (marker), the bypass input (marker), and the bypass input with the sink's file emptied (no \
marker). Project at /src and files at /repro, both read-only, no network.",
        "input_schema": {
            "type": "object",
            "properties": properties,
            "required": ["finding_id", "files", "command", "check", "plain", "bypass", "reasons"]
        }
    })
}

/// The `run_access` tool, offered to the reproducer only. `prove_access` of the MCP server has the
/// same arguments.
pub fn run_access_tool() -> Value {
    let mut properties = run_reproducer_tool()["input_schema"]["properties"].clone();
    properties["kind"] = json!({
        "type": "string",
        "enum": ["owner", "role", "anonymous", "logic"],
        "description": "What is missing: an owner check, a role check, a login, or a rule of the program"
    });
    properties["reference"] = json!({
        "type": "object",
        "description": "The handler of a route that does check this. The test drives it as the same attacker when CHENNAI_CASE is reference. Not for logic",
        "properties": { "file": { "type": "string" }, "line": { "type": "integer" } },
        "required": ["file", "line"]
    });
    properties["left_out"] = json!({
        "type": "array",
        "description": "Access checks that the program runs before the handler (middleware of the route or of a part of its path) and that the test does not run, each with why the attacker gets past it with the request unchanged. The others the test runs on the request, in the order of the program",
        "items": {
            "type": "object",
            "properties": { "check": { "type": "string" }, "why": { "type": "string" } },
            "required": ["check", "why"]
        }
    });
    json!({
        "name": "run_access",
        "description": "Prove that a caller gets what an access rule should keep from them. The test reads \
$CHENNAI_CASE, drives the project's own code as that caller, and prints $CHENNAI_MARKER only when the \
caller gets the protected thing. It prints $CHENNAI_DONE as the last thing in every case. For owner, role and anonymous the cases are allowed (the rightful \
user, marker), attack (the other one, marker) and reference (no marker); for logic they are normal (no \
marker) and attack (marker). chennai also runs attack with the sink's file emptied (no marker). \
Project at /src and files at /repro, both read-only, no network.",
        "input_schema": {
            "type": "object",
            "properties": properties,
            "required": ["finding_id", "files", "command", "kind"]
        }
    })
}

// Tool definitions for atom (engine) operations.

fn atom_traversal_docs() -> Value {
    json!({
        "name": "atom_traversal_docs",
        "description": "Look up the chen DSL traversal reference: traversal roots, step methods, and generic operations (filter, where, repeat, collect, path tracking, etc.) with examples. CALL THIS FIRST before writing any non-trivial atom_dsl_eval expression, and whenever an atom_dsl_eval call returns a parser error — it is the fastest way to write a correct query instead of guessing. Cheap, always available, and one lookup typically saves several failed eval attempts. Pass 'all' or omit to see the full index.",
        "input_schema": {
            "type": "object",
            "properties": {
                "root": {
                    "type": "string",
                    "description": "Topic to look up. Traversal roots: 'method', 'call', 'tag', 'file', 'literal', 'annotation', 'imports', 'typeDecl', etc. Generic operations: 'filter', 'where', 'repeat', 'transform', 'combine', 'dedup', 'flow', 'path', etc. Use 'all' to list every available topic."
                }
            },
            "required": []
        }
    })
}

fn atom_summary() -> Value {
    json!({
        "name": "atom_summary",
        "description": "Return a summary of the open atom: language, version, and counts of files, methods, calls, tags, etc. Call this once at the start of a session to understand the codebase under analysis.",
        "input_schema": {
            "type": "object",
            "properties": {},
            "required": []
        }
    })
}

fn atom_query() -> Value {
    json!({
        "name": "atom_query",
        "description": "Query flat tables from the atom: files, methods, calls, tags, imports, literals, config files, namespaces, annotations, overlays. Results are paged; use offset to paginate.",
        "input_schema": {
            "type": "object",
            "properties": {
                "kind": {
                    "type": "string",
                    "description": "The kind of entity to list: files, methods, externalMethods, internalMethods, calls, namespaces, annotations, imports, literals, configFiles, overlays, tags",
                    "enum": ["files", "methods", "externalMethods", "internalMethods", "calls", "namespaces", "annotations", "imports", "literals", "configFiles", "overlays", "tags"]
                },
                "pattern": {
                    "type": "string",
                    "description": "Optional regex: a tag name pattern when kind is 'tags' (e.g. 'framework.*', 'crypto.*'), a file name pattern when kind is 'configFiles' (e.g. '.*pom\\.xml')"
                },
                "offset": {
                    "type": "integer",
                    "description": "Row offset for pagination (default: 0)",
                    "default": 0
                },
                "limit": {
                    "type": "integer",
                    "description": "Max rows to return (default: 100, max: 5000)",
                    "default": 100,
                    "maximum": 5000
                }
            },
            "required": ["kind"]
        }
    })
}

fn atom_dsl_eval() -> Value {
    json!({
        "name": "atom_dsl_eval",
        "description": "Evaluate an arbitrary chen DSL expression against the open atom. The DSL is based on the Joern/semanticcpg query language. Common patterns:\n  - atom.method.name('foo').caller.toJson\n  - atom.call.name('exec').toJson\n  - atom.tag.name('framework-input').call.toJson\n  - atom.method.name('.*auth.*').callee.toJson\n  - atom.literal.code('.*password.*').toJson\n  - atom.method.isExternal.toJson\n  - atom.imports.toJson\nThe expression must be valid chen DSL. The result is a JSON table with columns and rows.",
        "input_schema": {
            "type": "object",
            "properties": {
                "expr": {
                    "type": "string",
                    "description": "A chen DSL expression (e.g., 'atom.method.name(\"main\").caller.toJson'). The engine auto-appends .toJson if omitted."
                }
            },
            "required": ["expr"]
        }
    })
}

fn atom_flows() -> Value {
    json!({
        "name": "atom_flows",
        "description": "Compute data flows (source-to-sink paths) in the atom. THIS IS THE PRIMARY TOOL for any question about reachability, taint, 'can untrusted input reach X', injection, or whether a sink is exploitable — ripgrep CANNOT answer these, only atom_flows can prove an end-to-end path. Reach for it whenever the user asks about vulnerabilities, exploitability, or how data moves through the app. Each flow is an ordered list of steps (source -> propagation -> ... -> sink).\n\nThe 'dataflows' and 'reachables' presets are PAGINATED and BOUNDED, so they are safe to run on large codebases: path enumeration stops at the 'take' budget (default 100) and you page the result with 'offset'/'limit'. The highest-value flows — untrusted framework/CLI input reaching SQL, command-execution, file-io, and deserialization sinks — are returned FIRST, so the first page is the most useful. The result reports 'capped' (the take budget was hit, so more flows likely exist — raise 'take') and 'nextOffset' (pass it back as 'offset' for the next page). Start with the default 'reachables' or 'dataflows' preset; raise 'take' or scope with 'sourceTags'/'sinkTags' to dig deeper.\n\nFor a SPECIFIC source→sink question, scope precisely with a targeted 'expr' (or 'source'+'sink'). The engine resolves flows with `(sink).reachableByFlows(source)`. Scope both ends to tags (`atom.tag.name(\"<tag>\")`) plus a node kind (`.call`, `.parameter`, `.identifier`, `.literal`). Cheat sheet of targeted between-tags queries (pass as 'expr'):\n  // untrusted framework input -> SQL sink\n  atom.tag.name(\"sql\").call.reachableByFlows(atom.tag.name(\"framework-input\").parameter, atom.tag.name(\"framework-input\").identifier, atom.tag.name(\"framework-input\").call)\n  // any tagged source -> command-execution sink (call args too)\n  atom.tag.name(\"exec\").call.argument.isIdentifier.reachableByFlows(atom.tag.name(\"cli-source\").parameter)\n  // sensitive/PII data -> network/tracker egress (JVM/Android)\n  atom.tag.name(\"(service-egress|tracker)\").call.reachableByFlows(atom.tag.name(\"(sensitive-data|pii)\").identifier, atom.tag.name(\"(sensitive-data|pii)\").parameter)\n  // crypto key/IV generation reachable from a weak algorithm literal\n  atom.tag.name(\"crypto-generate\").call.reachableByFlows(atom.tag.name(\"crypto-algorithm\").literal)\nUse atom_query on tags first (`kind:tags`) to discover which source/sink tags actually exist in THIS atom before composing the query. Use a preset ('reachables', 'dataflows', 'cryptos'), provide a scoped DSL 'expr', or specify explicit 'source'+'sink' expressions.",
        "input_schema": {
            "type": "object",
            "properties": {
                "preset": {
                    "type": "string",
                    "description": "One of the built-in flow presets, all paginated/bounded by 'take': 'reachables' (flows attributable to a known package/dependency — start here), 'dataflows' (all default source→sink flows), 'cryptos' (crypto flows). High-value flows are returned first.",
                    "enum": ["dataflows", "reachables", "cryptos"]
                },
                "take": {
                    "type": "integer",
                    "description": "Cap on the number of source-to-sink paths ENUMERATED for a preset (default 100). This is the responsiveness lever on large atoms. If the result is 'capped', raise this to find more flows.",
                    "default": 100
                },
                "offset": {
                    "type": "integer",
                    "description": "Row offset into the computed flows, for pagination (default 0). Pass the result's 'nextOffset' to get the next page without recomputing.",
                    "default": 0
                },
                "limit": {
                    "type": "integer",
                    "description": "Max flows to return in this page (default 50).",
                    "default": 50
                },
                "sourceTags": {
                    "type": "string",
                    "description": "Override the default source tag set for 'dataflows'/'reachables'. A '|'- or ','-delimited list, e.g. 'framework-input,cli-source'. Use atom_query kind:tags to discover available tags."
                },
                "sinkTags": {
                    "type": "string",
                    "description": "Override the default sink tag set for 'dataflows'/'reachables'. A '|'- or ','-delimited list, e.g. 'sql|code-execution|file-io'."
                },
                "expr": {
                    "type": "string",
                    "description": "Arbitrary dataflow DSL expression to evaluate. E.g., '(sink).reachableByFlows(source)' where source and sink are chen DSL traversals."
                },
                "source": {
                    "type": "string",
                    "description": "Source expression for a custom source-to-sink flow query (must be paired with 'sink')."
                },
                "sink": {
                    "type": "string",
                    "description": "Sink expression for a custom source-to-sink flow query (must be paired with 'source')."
                }
            }
        }
    })
}

fn atom_flows_through() -> Value {
    json!({
        "name": "atom_flows_through",
        "description": "Find data flows that pass through (or exclude) specific method calls, files, or code patterns. Returns only flows where at least one step matches the 'passesThrough' pattern and no step matches 'doesNotPassThrough'. Use this whenever you have a suspect method/sink (e.g. from atom_query or ripgrep) and need to confirm it is actually on a tainted path; it turns a name match into proven reachability, and 'doesNotPassThrough' sets aside flows through a method, which says nothing about whether that method is enough. Prefer this over re-running ripgrep to 'check' a finding.",
        "input_schema": {
            "type": "object",
            "properties": {
                "passesThrough": {
                    "type": "string",
                    "description": "Case-insensitive substring match: only keep flows where at least one step's method name, code snippet, or file path contains this string. Example: 'executeQuery', 'sql'."
                },
                "doesNotPassThrough": {
                    "type": "string",
                    "description": "Case-insensitive substring match: exclude flows where any step's method name, code snippet, or file path contains this string. Use to leave out flows through a method. A flow that is left out for a call is not shown to be safe. Example: 'escape', 'encode'."
                },
                "preset": {
                    "type": "string",
                    "description": "Optional base preset to narrow the search space before filtering. Bounded by 'take' (default 100); 'reachables' is a good default on large atoms.",
                    "enum": ["dataflows", "reachables", "cryptos"]
                },
                "take": {
                    "type": "integer",
                    "description": "Cap on the number of source-to-sink paths enumerated before filtering (default 100). Raise it if filtering leaves too few flows.",
                    "default": 100
                },
                "offset": {
                    "type": "integer",
                    "description": "Row offset into the filtered flows, for pagination (default 0)."
                },
                "limit": {
                    "type": "integer",
                    "description": "Max flows to return in this page (default 50)."
                }
            }
        }
    })
}

fn atom_callsites() -> Value {
    json!({
        "name": "atom_callsites",
        "description": "Find the CALL SITES of a function/method — every place it is actually INVOKED, not where it is declared. THIS IS THE TOOL TO REACH FOR when you catch yourself wanting 'where is X called'. A plain atom_query/atom_dsl_eval on `atom.method.name(...)` returns the DEFINITION (one node); this returns the call nodes (potentially many, across files) so you can see real usage, count callers, and pick a sink to trace. Works for both app-defined and external/library functions (e.g. os.system, eval, executeQuery) because it matches on the call's callee name and needs no call-graph resolver. Each row is a call site: code, file, line, and resolved methodFullName.",
        "input_schema": {
            "type": "object",
            "properties": {
                "name": {
                    "type": "string",
                    "description": "Regex matched against the callee's SHORT name (anchored — wrap partials in .*). Examples: 'system', '(?i).*exec.*', 'executeQuery|query'. This is the common case."
                },
                "fullName": {
                    "type": "string",
                    "description": "Alternative to 'name': regex matched against the call's methodFullName (the fully-qualified target). Use when the short name is ambiguous, e.g. 'java.sql.Statement.execute.*' or '.*os\\.system.*'. If both are given, 'name' wins."
                },
                "limit": {
                    "type": "integer",
                    "description": "Max call sites to return (default 50).",
                    "default": 50
                }
            }
        }
    })
}

fn atom_callgraph() -> Value {
    json!({
        "name": "atom_callgraph",
        "description": "Navigate the CALL GRAPH around a method: its callers (who calls it) or callees (what it calls). Use this for 'what is the blast radius of X', 'who can invoke X', or 'what does X depend on / call into'. The anchor is a method matched by name; results are Method nodes (name, fullName, file, line). The call-graph edges are resolved with NoResolve (fast, no points-to analysis) — this is automatic, you do not write any DSL. For the raw call SITES of a method (Call nodes, not Methods) use atom_callsites instead; for outgoing call sites within the method body use direction 'calls'.",
        "input_schema": {
            "type": "object",
            "properties": {
                "name": {
                    "type": "string",
                    "description": "Regex matched against the anchor method's name (anchored — wrap partials in .*). Example: 'main', '(?i).*handler.*', 'authenticate'."
                },
                "direction": {
                    "type": "string",
                    "description": "Which edges to follow:\n- 'callers' — methods that CALL the anchor method (incoming). Answers 'who calls X / can reach X'.\n- 'callees' — methods CALLED BY the anchor method (outgoing). Answers 'what does X call'.\n- 'calls' — the outgoing call SITES inside the anchor method's body (Call nodes). Answers 'what calls does X make, with arguments'.",
                    "enum": ["callers", "callees", "calls"]
                },
                "limit": {
                    "type": "integer",
                    "description": "Max results to return (default 50).",
                    "default": 50
                }
            },
            "required": ["name", "direction"]
        }
    })
}

fn atom_controlflow() -> Value {
    json!({
        "name": "atom_controlflow",
        "description": "Inspect intra-procedural CONTROL-FLOW and DOMINANCE relationships around a statement/call. Use this to answer 'is this sink GUARDED by a check', 'what does this condition control', or 'does an auth/validation check always run before this call' — questions about ordering and guarding that data-flow alone does not answer. The anchor is a call matched by its source code (or callee name); results are the related CFG nodes (code, file, line). All relations are computed on the CFG/dominator trees and need no resolver (automatic).",
        "input_schema": {
            "type": "object",
            "properties": {
                "code": {
                    "type": "string",
                    "description": "Regex matched against the anchor call's source CODE (anchored — wrap partials in .*). Example: '.*strcmp.*', '.*executeQuery.*'. Prefer this for control-flow questions since conditions are usually identified by their code."
                },
                "name": {
                    "type": "string",
                    "description": "Alternative to 'code': regex matched against the anchor call's callee name. If both are given, 'code' wins."
                },
                "relation": {
                    "type": "string",
                    "description": "Which relation to compute from the anchor:\n- 'controls': nodes whose execution the anchor decides (the anchor is a guard/condition).\n- 'controlledBy': guard/condition nodes the anchor is control-dependent on with the value each condition has where the anchor is reached, and the calls that always run before it (check for missing auth/validation here).\n- 'dominates' / 'dominatedBy': nodes the anchor must precede / that must precede the anchor on every path.\n- 'postDominates' / 'postDominatedBy': nodes the anchor must follow / that must follow the anchor on every path.",
                    "enum": ["controls", "controlledBy", "dominates", "dominatedBy", "postDominates", "postDominatedBy"]
                },
                "limit": {
                    "type": "integer",
                    "description": "Max related nodes to return (default 50).",
                    "default": 50
                }
            },
            "required": ["relation"]
        }
    })
}

fn atom_reaches() -> Value {
    json!({
        "name": "atom_reaches",
        "description": "PROVE whether untrusted input can reach a specific dangerous SINK — the end-to-end taint path, not a guess. Use this the moment you have a candidate sink (e.g. from atom_callsites: a subprocess/exec/yaml.load/open/requests.get call) and need to confirm it is actually exploitable. It builds and runs `(sink).reachableByFlows(source)` for you, so you do NOT hand-assemble caller chains with atom_callgraph + read_file (that proves nothing about taint). Returns the data-flow path(s) source→sink, or an empty result. An EMPTY result is a real answer: the sink is NOT reachable from the given untrusted sources — report it as not-exploitable / LOW confidence rather than reconstructing a speculative chain. Prefer this (or atom_flows_through) over manually tracing reachability.",
        "input_schema": {
            "type": "object",
            "properties": {
                "name": {
                    "type": "string",
                    "description": "Regex matched against the SINK call's short name (anchored). Example: '(?i).*(system|popen|exec)', 'load|loads', 'open'."
                },
                "code": {
                    "type": "string",
                    "description": "Alternative to 'name': regex matched against the sink call's source CODE. Use when the sink is best identified by its code. If both given, 'name' wins."
                },
                "sourceTags": {
                    "type": "string",
                    "description": "'|'- or ','-delimited untrusted-source tags to start from (default 'framework-input|framework-route|cli-source'). Use atom_query kind:tags to see which exist; widen or change these if the default yields nothing."
                },
                "sourceCall": {
                    "type": "string",
                    "description": "Instead of sourceTags: regex for a call whose ANSWER is untrusted, such as a request to an AI model ('create|generate') or to another service, matched against its short name or its whole code. A flow does not continue from the arguments of such a call to its answer, so start here. When nothing comes back, name the expression that reads the answer, such as '.*choices.*content'."
                },
                "limit": {
                    "type": "integer",
                    "description": "Max flow paths to return (default 20).",
                    "default": 20
                }
            }
        }
    })
}

fn atom_trace_back() -> Value {
    json!({
        "name": "atom_trace_back",
        "description": "Work backwards from a dangerous call: every path to it from untrusted input, with each check and change of the value in order from the sink to the source, the code of the project's own functions that check or change it, the quote context at the sink, and where a value is changed after its check. Use it after atom_reaches shows a path and before deciding whether a check on it holds. It gives facts and no verdict. Name the sink by 'name' or by 'file' and 'line'.",
        "input_schema": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "Short name of the sink's call, such as 'open' or 'execute'"},
                "file": {"type": "string", "description": "File of the sink, relative to the source root"},
                "line": {"type": "integer", "description": "Line of the sink"},
                "sourceTags": {"type": "string", "description": "'|'- or ','-delimited source tags; the default is framework-input, framework-route and cli-source"},
                "offset": {"type": "integer", "description": "Paths to skip (default 0)"},
                "limit": {"type": "integer", "description": "Paths to show (default 5)"},
                "take": {"type": "integer", "description": "Cap on the paths enumerated (default 100)"},
                "all": {"type": "boolean", "description": "Also list the steps that neither check nor change the value"}
            }
        }
    })
}

fn atom_access_map() -> Value {
    json!({
        "name": "atom_access_map",
        "description": "List the routes of a web application with their protections (decorators, annotations, middleware) and the data operations they run, and compare similar routes: what one lacks that its siblings have, operations that take request input without the signed-in user, and protections that read a role or owner from the request. The differences are leads to read, not findings. Use it to look for missing access checks.",
        "input_schema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Only routes whose path or handler has this text"},
                "offset": {"type": "integer", "description": "Routes to skip (default 0)"},
                "limit": {"type": "integer", "description": "Routes to list (default 30)"}
            }
        }
    })
}

fn atom_detail() -> Value {
    json!({
        "name": "atom_detail",
        "description": "Retrieve detailed information about a specific node in the atom: properties, children, call tree, and source code. Use this to drill into a method, call, or file returned by atom_query.",
        "input_schema": {
            "type": "object",
            "properties": {
                "kind": {
                    "type": "string",
                    "description": "The kind of entity: files, methods, externalMethods, internalMethods, calls",
                    "enum": ["files", "methods", "externalMethods", "internalMethods", "calls"]
                },
                "key": {
                    "type": "string",
                    "description": "The identifier of the entity (file path for files, full name for methods, code for calls)"
                },
                "file": {
                    "type": "string",
                    "description": "Optional file path, required when kind is 'calls'"
                },
                "line": {
                    "type": "integer",
                    "description": "Optional line number, used for calls"
                }
            },
            "required": ["kind", "key"]
        }
    })
}

/// Algorithmic analysis tool: graph algorithms (pagerank, scc, dominators, toposort,
/// shortest-path, reachable-by) as a callable tool so the LLM can reason about structural
/// properties of the codebase.
fn atom_algorithms() -> Value {
    json!({
        "name": "atom_algorithms",
        "description": "Run graph algorithms on the atom's call graph. Returns a table of results. Reach for this on structural questions that text search cannot answer: 'which methods are most central' (pagerank), 'does X call into Y, and how' (shortest-path), 'which functions must every call chain from an entry point pass to reach X' (dominators), recursion (scc), call order (toposort) and tag-based data flow (reachable-by).\n\nAlgorithms:\n- pagerank: rank methods by centrality in the call graph.\n- scc: groups of two or more methods that call each other in a cycle.\n- toposort: methods ordered caller before callee; fails when the calls form a cycle.\n- dominators: the functions on every call chain from the entry points (or from 'from') to the methods matching 'to'; without 'to', the immediate dominator of each reached method. It reads the call graph only: a check that returns before the sink is called is not on the chain, so use atom_controlflow for that.\n- shortest-path: shortest chain of calls, caller to callee, from 'from' to 'to'.\n- reachable-by: tag-based reachability via the dataflow engine; give 'sourceTag' and/or 'sinkTag'.\n\nCallbacks and lambdas that are only passed on have no call edge, so chains do not go into them that way.",
        "input_schema": {
            "type": "object",
            "properties": {
                "name": {
                    "type": "string",
                    "description": "Algorithm name: pagerank, scc, dominators, toposort, shortest-path, reachable-by",
                    "enum": ["pagerank", "scc", "dominators", "toposort", "shortest-path", "reachable-by"]
                },
                "scope": {
                    "type": "string",
                    "description": "Methods for pagerank/scc/toposort: 'internal' or 'external'; all methods when left out",
                    "enum": ["internal", "external"]
                },
                "limit": {
                    "type": "integer",
                    "description": "Max rows to return (default: 50, max: 500)",
                    "default": 50
                },
                "from": {
                    "type": "string",
                    "description": "Full name or regex of the methods to start from, for shortest-path (required) and dominators (default: the entry points)"
                },
                "to": {
                    "type": "string",
                    "description": "Full name or regex of the methods to reach, for shortest-path (required) and dominators"
                },
                "maxDepth": {
                    "type": "integer",
                    "description": "Most calls a shortest-path chain may have (default: 20)",
                    "default": 20
                },
                "sourceTag": {
                    "type": "string",
                    "description": "Source tag pattern for reachable-by (tag-based reachability)"
                },
                "sinkTag": {
                    "type": "string",
                    "description": "Sink tag pattern for reachable-by"
                }
            },
            "required": ["name"]
        }
    })
}

// Tool definitions for shell (local) operations.

fn ripgrep_tool() -> Value {
    json!({
        "name": "ripgrep",
        "description": "FALLBACK text search (regex) over raw source files. Prefer the structured analysis tools first — the atom_* tools (atom mode) or the rusi_*/golem_*/kosi_*/dosai_*/blint_* tools (non-atom mode): they locate calls, methods, and tags structurally, and their flow/dataflow tools prove reachability, whereas a ripgrep match is only a text hit and is weaker evidence. Use ripgrep ONLY when: (1) those tools have been tried and lack the data you need, (2) you need to grep non-code/config/comment text they don't model, or (3) you need a quick literal-string locate before drilling in with a detail tool. Do NOT use ripgrep to 'double-check' a structured-analysis result. Confined to the project source root.",
        "input_schema": {
            "type": "object",
            "properties": {
                "pattern": {
                    "type": "string",
                    "description": "The regex pattern to search for (rust regex syntax)"
                },
                "glob": {
                    "type": "string",
                    "description": "Optional file glob filter (e.g., '*.py', '*.{js,ts}')"
                },
                "path": {
                    "type": "string",
                    "description": "Optional subdirectory or file path to scope the search to"
                },
                "max_count": {
                    "type": "integer",
                    "description": "Maximum number of matches to return (default: 50)",
                    "default": 50
                }
            },
            "required": ["pattern"]
        }
    })
}

fn read_file_tool() -> Value {
    json!({
        "name": "read_file",
        "description": "Read raw source lines from a file. Use this to pull a short snippet of surrounding context AFTER a structured-analysis tool has located the file:line of interest (e.g. confirming the code around a flow step or a flagged call). Prefer a detail tool (atom_detail, or <backend>_detail) for a node's signature, location, and call-graph neighbors; reach for read_file only when you need adjacent lines those tools don't expose. Path is relative to the project source root; optionally specify start and end line numbers.",
        "input_schema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Relative path to the file within the source root (e.g., 'src/main.rs', 'lib/utils.js')"
                },
                "start": {
                    "type": "integer",
                    "description": "Optional starting line number (1-indexed, inclusive)"
                },
                "end": {
                    "type": "integer",
                    "description": "Optional ending line number (1-indexed, inclusive)"
                }
            },
            "required": ["path"]
        }
    })
}

fn git_diff_tool() -> Value {
    json!({
        "name": "git_diff",
        "description": "Show uncommitted changes (working tree diff) or changes between revisions in the project's git repository.",
        "input_schema": {
            "type": "object",
            "properties": {
                "rev_range": {
                    "type": "string",
                    "description": "Optional revision range (e.g., 'HEAD~3..HEAD', 'main..feature'). When omitted, shows working tree diff."
                },
                "path": {
                    "type": "string",
                    "description": "Optional file path to scope the diff to"
                }
            }
        }
    })
}

fn git_log_tool() -> Value {
    json!({
        "name": "git_log",
        "description": "Show the git commit log, optionally filtered by revision range and/or file path. Returns commit hashes, authors, dates, and subjects.",
        "input_schema": {
            "type": "object",
            "properties": {
                "rev": {
                    "type": "string",
                    "description": "Optional revision range (default: HEAD~20..HEAD for recent 20 commits)"
                },
                "path": {
                    "type": "string",
                    "description": "Optional file path to filter commits by"
                },
                "max_count": {
                    "type": "integer",
                    "description": "Maximum number of commits to return (default: 20)",
                    "default": 20
                }
            }
        }
    })
}

fn git_show_tool() -> Value {
    json!({
        "name": "git_show",
        "description": "Show the full diff and metadata for a specific git commit or object.",
        "input_schema": {
            "type": "object",
            "properties": {
                "rev": {
                    "type": "string",
                    "description": "The revision/commit to show (e.g., 'abc123', 'HEAD~1')"
                }
            },
            "required": ["rev"]
        }
    })
}

fn atom_package_uses() -> Value {
    json!({
        "name": "atom_package_uses",
        "description": "Where the project uses its third-party packages, from atom's callsites slice: calls, references, decorators and base classes, each with file, line and the member used. Without arguments it lists the packages with the number of uses. No use found does not prove that a package is unused. This is about packages; atom_callsites finds the calls of one function. The first call can take a minute.",
        "input_schema": {
            "type": "object",
            "properties": {
                "package": { "type": "string", "description": "A module, package name or purl, such as lodash or pkg:maven/org.yaml/snakeyaml" },
                "file": { "type": "string", "description": "Only the uses in this file" },
                "include_builtins": { "type": "boolean", "description": "Also list the language's standard library" },
                "limit": { "type": "integer", "description": "Lines to show, 30 by default" }
            }
        }
    })
}

fn bom_query() -> Value {
    json!({
        "name": "bom_query",
        "description": "Query the CycloneDX SBOM (Software Bill of Materials) for project dependencies. Returns components filtered by an optional search term. Use this to identify third-party libraries, their versions, licenses, and PURLs.",
        "input_schema": {
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "Optional case-insensitive search term to filter components by name, type, version, PURL, or license. Omit to list all components."
                },
                "type_filter": {
                    "type": "string",
                    "description": "Optional component type filter (e.g., 'library', 'framework', 'container', 'application', 'cryptographic-asset')"
                }
            }
        }
    })
}

fn evidence_query() -> Value {
    json!({
        "name": "evidence_query",
        "description": "Look up what BOM tools (cdxgen, cdx-audit, dep-scan) recorded: cryptography, services, AI components, package risks, and hosts or containers. A record marked `lead` is a rule or advisory that matched, and is worth checking in the code. Other records only say that something exists. The id of a lead (E-...) can be the proof_ref of report_finding.",
        "input_schema": {
            "type": "object",
            "properties": {
                "kind": { "type": "string", "enum": crate::evidence::Kind::NAMES },
                "leads_only": { "type": "boolean", "description": "Only records of a rule or an advisory" },
                "query": { "type": "string", "description": "Text to find in the name, rule, place or facts of a record" },
                "limit": { "type": "integer", "description": "Default 30, at most 100" }
            }
        }
    })
}

/// Tool for persistent per-project memory of durable facts (architecture,
/// entrypoints, auth boundaries, confirmed/refuted findings, user corrections).
/// The index of known facts is injected into the system prompt; this tool is
/// used to read full bodies, search, save new facts, or update existing ones.
fn project_memory() -> Value {
    let mut tool = facts_tool();
    if Config::memory_store().0 == MemoryStore::GitNotes {
        tool["input_schema"]["properties"]["scope"] = json!({
            "type": "string",
            "description": "What a saved fact is about: project (all versions, the default) or commit (only the code \
that is checked out now and what is built on it)",
            "enum": ["project", "commit"]
        });
        tool["input_schema"]["properties"]["name"]["description"] = json!(
            "Fact slug (required for recall, save, delete). name@key is a fact of another person, which can only be read"
        );
    }
    tool
}

fn facts_tool() -> Value {
    json!({
        "name": "project_memory",
        "description": "Persistent per-project memory of durable facts (architecture, entrypoints, \
auth boundaries, confirmed/refuted findings, user corrections). The index of known facts is \
ALREADY in your system prompt — call this only to (a) read a full fact body by name \
('recall'), (b) search bodies for a keyword ('search'), or (c) save a NEW durable fact, or \
UPDATE an existing one by reusing its name, that you just learned and verified ('save'). Save \
sparingly and prefer facts grounded in CALLGRAPH or DATAFLOW results (atom_flows / \
atom_algorithms / rusi_flows / golem_dataflow / blint_dataflow) — proven reachability, \
taint paths, entrypoints, auth boundaries. Do NOT save facts grounded only in a ripgrep/text \
match. A recalled fact is a HINT; re-verify it before reporting.",
        "input_schema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "description": "The operation to perform: 'recall' (read a fact body), 'search' (keyword search), 'save' (create or update), 'delete' (remove)",
                    "enum": ["recall", "search", "save", "delete"]
                },
                "name": {
                    "type": "string",
                    "description": "Fact slug (required for recall, save, delete)"
                },
                "query": {
                    "type": "string",
                    "description": "Keyword search string (required for search)"
                },
                "description": {
                    "type": "string",
                    "description": "One-line summary of the fact (required for save)"
                },
                "type": {
                    "type": "string",
                    "description": "Fact category: project (structural), finding (confirmed/refuted), reference (external context), feedback (user corrections)",
                    "enum": ["project", "finding", "reference", "feedback"]
                },
                "grounded_by": {
                    "type": "string",
                    "description": "The tool that produced this fact, e.g. atom_flows, golem_dataflow, atom_algorithms, rusi_flows"
                },
                "confidence": {
                    "type": "string",
                    "description": "Confidence level: high, medium, low",
                    "enum": ["high", "medium", "low"]
                },
                "source_refs": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "File:line anchors this fact is grounded in (save)"
                },
                "body": {
                    "type": "string",
                    "description": "The fact text / detailed description (required for save)"
                }
            },
            "required": ["action"]
        }
    })
}

/// Tool for managing the Process Note (durable working memory for the current
/// analysis session). The Process Note records what the model has confirmed,
/// ruled out, is investigating, entrypoints found, and next steps. It survives
/// compaction and is persisted under `.chen/agent-state/` for resume after
/// interruption. Unlike `project_memory` (cross-session) and `report_finding`
/// (results), the Process Note is the model's own scratchpad — updated as work
/// progresses. Ruling something out here prevents re-investigation in later turns.
fn process_note_tool() -> Value {
    json!({
        "name": "process_note",
        "description": "Manage the Process Note — durable working memory for this analysis session. \
Use this to record confirmed findings, ruled-out leads, open questions, entrypoints, candidate \
dangerous sink call sites, and next steps as you progress. The note is re-injected before every \
turn so you always see your own progress. Ruling something out here prevents re-investigation.\n\
  - action: 'get' → return the current note\n\
  - action: 'append' → add items to a field (no duplicates)\n\
  - action: 'replace' → overwrite a field entirely\n\
Fields:\n\
  - confirmed: verified findings\n\
  - ruled_out: leads ruled out\n\
  - open_questions: still investigating\n\
  - entrypoints: actual program entrypoints/tags\n\
  - candidate_sinks: candidate dangerous sink call sites (structured: \"file:line sink_api\", e.g. \
\"commoncode/command.py:42 subprocess.Popen(shell=True)\") — NOT general entrypoints\n\
  - next_steps: planned next actions",
        "input_schema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["get", "append", "replace"]
                },
                "field": {
                    "type": "string",
                    "enum": ["confirmed", "ruled_out", "open_questions", "entrypoints", "candidate_sinks", "next_steps"],
                    "description": "Required for append and replace."
                },
                "items": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "Items to append or set (required for append and replace)."
                }
            },
            "required": ["action"]
        }
    })
}

/// Tool for submitting a structured security finding. An analyzer checks that the proof
/// connects the claimed source to the claimed sink; see [`crate::agent::submit`].
fn report_finding_tool() -> Value {
    json!({
        "name": "report_finding",
        "description": "Record a security finding and have it checked. A finding is something an attacker gains from: \
untrusted input that reaches a call which is safe as written, such as a query with bound parameters or \
a fixed program with an argument list, is not one, nor is an error that nobody handles or an empty \
setting when you cannot say who gains what from it. Record a weakness once, at the place where it does \
harm. Give the title, severity, confidence, \
CWE, source and sink, and what proves them: `proof_expr`, a chen data-flow expression, when an atom \
is open (the expression you would give atom_reaches or atom_flows), or `proof_ref`, the slice or \
evidence id another analyzer reported. The result is one of: proven (a path starts at your source \
and ends at your sink, within two lines; your confidence stands), mismatch (paths came back, none of \
them this one), refuted (the analyzer found nothing), error (the analyzer failed; nothing is known \
and you may retry), or not assessed (nothing could check it, or there were too many paths to search). \
Mismatch and refuted findings are recorded as Low and left out of the report. Error and not assessed \
findings are at most Plausible, and neither means the path is unreachable. Use full file paths and \
line numbers: a path that only starts or ends somewhere nearby does not count.",
        "input_schema": {
            "type": "object",
            "properties": {
                "title": {
                    "type": "string",
                    "description": "Short finding title, e.g. 'Command Injection in executeCommand'"
                },
                "severity": {
                    "type": "string",
                    "description": "Critical | High | Medium | Low | Info",
                    "enum": ["Critical", "High", "Medium", "Low", "Info"]
                },
                "cwe": {
                    "type": "string",
                    "description": "CWE identifier, e.g. 'CWE-78'. Give one whenever it applies; it tells findings on one line apart."
                },
                "confidence": {
                    "type": "string",
                    "description": "Your confidence before the check: Confirmed | Plausible | Low. The check may lower it.",
                    "enum": ["Confirmed", "Plausible", "Low"]
                },
                "source": {
                    "type": "object",
                    "description": "Where the untrusted input enters",
                    "properties": {
                        "file": { "type": "string", "description": "Path relative to the source root" },
                        "line": { "type": "integer" },
                        "tag": { "type": "string" }
                    },
                    "required": ["file"]
                },
                "sink": {
                    "type": "object",
                    "description": "The vulnerable sink",
                    "properties": {
                        "file": { "type": "string", "description": "Path relative to the source root" },
                        "line": { "type": "integer" },
                        "tag": { "type": "string" }
                    },
                    "required": ["file"]
                },
                "proof_expr": {
                    "type": "string",
                    "description": "A chen data-flow expression, e.g. 'atom.call.name(\"system\").reachableByFlows(...)'. Run against the open atom."
                },
                "proof_ref": {
                    "type": "string",
                    "description": "The slice or evidence id from another analyzer's report, or the id of an evidence_query lead (E-...), that supports the finding. Leave out to have that analyzer search its report for the claim."
                },
                "sanitizers_checked": {
                    "type": "string",
                    "description": "Optional: list of sanitizer methods/routes checked that confirm no encoding/escaping is in place"
                },
                "grounded_by": {
                    "type": "string",
                    "description": "The tool(s) that produced the evidence for this finding, e.g. 'atom_flows, atom_callsites'"
                },
                "remediation": {
                    "type": "string",
                    "description": "Optional remediation advice"
                }
            },
            "required": ["title", "severity", "confidence", "source", "sink"]
        }
    })
}

/// Tool definition for `spawn_subagent` — used by the orchestrator only.
/// Not included in the normal tool definitions; the orchestrator injects it itself, with the roles
/// of [`super::roles::spawnable_roles`].
pub fn spawn_subagent_tool(roles: &[String]) -> Value {
    json!({
        "name": "spawn_subagent",
        "description": "Dispatch a focused sub-agent with its own toolset and context, \
returning its plain-text summary. The sub-agent shares the same findings pool and process note.",
        "input_schema": {
            "type": "object",
            "properties": {
                "role": {
                    "type": "string",
                    "description": "Which sub-agent role to spawn",
                    "enum": roles
                },
                "objective": {
                    "type": "string",
                    "description": "The specific task or question for this sub-agent"
                },
                "max_turns": {
                    "type": "integer",
                    "description": "Maximum turns for the sub-agent (default 10)",
                    "default": 10
                }
            },
            "required": ["role", "objective"]
        }
    })
}

#[cfg(test)]
mod tests {
    use super::{
        all_tool_definitions, atom_plus_backend_tool_definitions, non_atom_tool_definitions,
        spawn_subagent_tool,
    };

    #[test]
    fn spawn_subagent_tool_has_correct_schema() {
        let def = spawn_subagent_tool(&["recon".into(), "ledger-auditor".into()]);
        assert_eq!(def["name"], "spawn_subagent");
        let props = &def["input_schema"]["properties"];
        assert_eq!(props["role"]["enum"], serde_json::json!(["recon", "ledger-auditor"]));
        assert!(props["objective"].is_object());
        assert!(props["max_turns"].is_object());
        let required = def["input_schema"]["required"].as_array().unwrap();
        assert!(required.contains(&serde_json::Value::String("role".into())));
        assert!(required.contains(&serde_json::Value::String("objective".into())));
    }

    #[test]
    fn spawn_subagent_not_in_standard_toolsets() {
        let all = all_tool_definitions();
        let names: Vec<&str> = all.iter().filter_map(|t| t["name"].as_str()).collect();
        assert!(!names.contains(&"spawn_subagent"), "spawn_subagent must not be in all_tool_definitions");
        let non_atom = non_atom_tool_definitions();
        let non_atom_names: Vec<&str> = non_atom.iter().filter_map(|t| t["name"].as_str()).collect();
        assert!(!non_atom_names.contains(&"spawn_subagent"));
    }
    use super::*;

    #[test]
    fn report_finding_is_offered_without_an_atom() {
        let names: Vec<_> = non_atom_tool_definitions().iter().map(|t| t["name"].clone()).collect();
        assert!(names.contains(&Value::from("report_finding")));
    }

    #[test]
    fn report_finding_tool_is_in_all_definitions() {
        let defs = all_tool_definitions();
        let names: Vec<&str> = defs.iter().filter_map(|t| t["name"].as_str()).collect();
        assert!(names.contains(&"report_finding"), "report_finding should be in all_tool_definitions");
        let rf: &Value = defs.iter().find(|t| t["name"].as_str() == Some("report_finding")).unwrap();
        assert!(rf["input_schema"]["required"].as_array().map(|a| a.len()).unwrap_or(0) >= 5);
    }

    #[test]
    fn atom_plus_backend_merges_without_duplicating_shared_tools() {
        let backend: Box<dyn crate::shared::backend::Backend> =
            Box::new(crate::blint::BlintCtx {
                reports: crate::blint::BlintReports {
                    metadata: crate::shared::LoadedReport { report: serde_json::json!({}).into(), report_path: String::new() },
                    findings: None, reviews: None, fuzzables: None, sbom: None,
                    callgraph_path: None, extra_callgraphs: Vec::new(), artifact_type: "apk".into(),
                },
                artifact_path: "app.apk".into(),
            });

        let combined = atom_plus_backend_tool_definitions(&backend);
        let names: Vec<&str> = combined.iter().filter_map(|t| t["name"].as_str()).collect();

        // Atom tools present.
        assert!(names.contains(&"atom_flows"));
        assert!(names.contains(&"atom_dsl_eval"));
        // Call-graph / control-flow convenience tools present.
        assert!(names.contains(&"atom_callsites"));
        assert!(names.contains(&"atom_callgraph"));
        assert!(names.contains(&"atom_controlflow"));
        assert!(names.contains(&"atom_reaches"));
        // Backend-specific tools present.
        assert!(names.contains(&"blint_callgraph"));
        assert!(names.contains(&"blint_disassembly"));
        // Shared tools appear exactly once (not duplicated by the backend set).
        assert_eq!(names.iter().filter(|&&n| n == "ripgrep").count(), 1);
        assert_eq!(names.iter().filter(|&&n| n == "bom_query").count(), 1);
        assert_eq!(names.iter().filter(|&&n| n == "read_file").count(), 1);
    }
}
