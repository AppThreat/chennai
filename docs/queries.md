# Queries, data flows and graph algorithms

These are the ways to ask questions of an atom from the REPL of the terminal interface. The lesson [follow input through the code](lessons/follow-input.md) runs each of them.

## The query language (atom mode)

The full chen DSL is available through the eval command in atom mode. The reference documentation for all traversal steps and node types is maintained in the chen repository at `docs/TRAVERSAL.md`; the copy that the agent reads is [TRAVERSAL.md](../tui/docs/TRAVERSAL.md), with the [generic operations](../tui/docs/DSL_OPERATIONS.md) beside it. The atom repository at `docs/lessons/` has nineteen lessons covering everything from frontend setup through data-flow analysis and graph algorithms.

The entry point for queries is `atom`, representing the root of the Code Property Graph. Common starters include `atom.file`, `atom.method`, `atom.call`, `atom.literal`, `atom.tag`, and `atom.namespace`. These can be chained with steps like `.name(".*Handler")`, `.isExternal(false)`, `.callee`, `.caller`, `.cfgNext`, `.dominatedBy`, and many others.

For type-based filtering the DSL provides `.isCall`, `.isLiteral`, `.isIdentifier`, `.isMethod`, `.isFile`, and similar predicates on any AST node.

A step that goes from a method to its callers or callees needs a call resolver in the query language. Write `.caller(using NoResolve)` and `.callee(using NoResolve)`, as in `atom.method.name("find_user").caller(using NoResolve).fullName.l`.

## Data flows

chennai supports three flow presets accessible from the REPL or the summary panel:

- `dataflows`: Runs reachableByFlows from framework-input tagged sources to framework-output tagged sinks.
- `reachables`: Runs reachableByFlows using the default reachables configuration.
- `cryptos`: Runs crypto-related data-flow analysis.

Custom flow queries use the `reachableByFlows` or `df` steps. For example:

```
atom.call.name(".*execute.*").reachableByFlows(atom.call.name(".*getInput.*"))
```

The flow view groups results by source-sink pair, shows each step in the path, and indicates methods that have sanitization or validation tags. The engine supports two reaching-definitions solvers: the default Flux solver (low-allocation, fast on large methods) and a classic solver for comparison.

## Data flows in Rust mode

Data-flow analysis in Rust mode is provided by rusi's security data-flow engine. The agent uses `rusi_flows` to query source-to-sink slices from the rusi report. Each slice carries a source name, sink name, source category, sink category, rule name, and path length. The agent can also use `rusi_callgraph` to trace call relationships and `rusi_query` to inspect declarations and usages around a flow.

## Graph algorithms

`:atom_algorithms name=<algorithm>` runs one of these on an atom. The agent has the same tool.

| Name | What it does |
| --- | --- |
| `pagerank` | Ranks methods by PageRank score and in-degree centrality on the call graph |
| `scc` | Finds recursion clusters (strongly connected components) in the call graph |
| `toposort` | Orders methods callee before caller, grouped by component |
| `dominators` | Computes immediate dominators on the call graph |
| `shortest-path` | Finds a shortest call chain (breadth-first, with a limit) between `from=` and `to=`, two full method names |
| `reachable-by` | Reachability between `sourceTag=` and `sinkTag=` through the data-flow engine |

## Call graphs in Rust mode

Rusi provides call graph analysis through the `rusi_callgraph` tool. The agent can query call graph nodes and edges by name pattern. The rusi report includes call graph mode, node metadata (name, qualified name, kind, file path, local/external status), and edge metadata (source, target, call type, position).
