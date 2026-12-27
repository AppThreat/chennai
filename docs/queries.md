# Queries, data flows and graph algorithms

These are the ways to ask questions of an atom from the REPL of the terminal interface. The lesson [follow input through the code](lessons/follow-input.md) runs each of them.

## The query language (atom mode)

The full chen DSL is available through the eval command in atom mode. The reference documentation for all traversal steps and node types is maintained in the chen repository at `docs/TRAVERSAL.md`; the copy that the agent reads is [TRAVERSAL.md](../tui/docs/TRAVERSAL.md), with the [generic operations](../tui/docs/DSL_OPERATIONS.md) beside it. The atom repository at `docs/lessons/` has nineteen lessons covering everything from frontend setup through data-flow analysis and graph algorithms.

The entry point for queries is `atom`, representing the root of the Code Property Graph. Common starters include `atom.file`, `atom.method`, `atom.call`, `atom.literal`, `atom.tag`, and `atom.namespace`. These can be chained with steps like `.name(".*Handler")`, `.isExternal(false)`, `.callee`, `.caller`, `.cfgNext`, `.dominatedBy`, and many others.

For type-based filtering the DSL provides `.isCall`, `.isLiteral`, `.isIdentifier`, `.isMethod`, `.isFile`, and similar predicates on any AST node.

A step that goes from a method to its callers or callees needs a call resolver in the query language. Write `.caller(using NoResolve)` and `.callee(using NoResolve)`, as in `atom.method.name("find_user").caller(using NoResolve).fullName.l`.

The desktop interface saves the result of a query to a file, with the whole JSON of an expression and, for nodes of the code graph, the edges among them as GraphML: see [saving to a file](desktop.md#saving-to-a-file).

## Data flows

chennai supports three flow presets accessible from the REPL or the summary panel:

- `dataflows`: Runs reachableByFlows from framework-input tagged sources to framework-output tagged sinks.
- `reachables`: Runs reachableByFlows using the default reachables configuration.
- `cryptos`: Runs crypto-related data-flow analysis.

Custom flow queries use the `reachableByFlows` or `df` steps. For example:

```
atom.call.name(".*execute.*").reachableByFlows(atom.call.name(".*getInput.*"))
```

The flow view groups results by source-sink pair, shows each step in the path, and marks the steps that are in a check or a change by the project's own code. A mark does not say that the check is enough; `:atom_trace_back` shows its code. The engine supports two reaching-definitions solvers: the default Flux solver (low-allocation, fast on large methods) and a classic solver for comparison.

## Data flows in Rust mode

Data-flow analysis in Rust mode is provided by rusi's security data-flow engine. The agent uses `rusi_flows` to query source-to-sink slices from the rusi report. Each slice carries a source name, sink name, source category, sink category, rule name, and path length. The agent can also use `rusi_callgraph` to trace call relationships and `rusi_query` to inspect declarations and usages around a flow.

## Graph algorithms

`:atom_algorithms name=<algorithm>` runs one of these on an atom. The agent has the same tool.

| Name | What it does |
| --- | --- |
| `pagerank` | Ranks methods by their PageRank score on the call graph |
| `scc` | Finds groups of two or more methods that call each other in a cycle |
| `toposort` | Orders methods caller before callee; it fails when the calls form a cycle |
| `dominators` | Finds the functions that every call chain from an entry point passes |
| `shortest-path` | Finds a shortest call chain from the methods matching `from=` to those matching `to=` |
| `reachable-by` | Reachability between `sourceTag=` and `sinkTag=` through the data-flow engine |

`pagerank`, `scc` and `toposort` take all methods of the atom, operators of the language included;
`scope=internal` or `scope=external` narrows them.

`from=` and `to=` are a full method name or a regular expression for the whole name, and the signature
after the name can be left out, as in `from=org.example.Login.check`.

`shortest-path` follows calls from caller to callee, breadth-first, from every match of `from=` to any
match of `to=`. When there are several matches, the title names the pair that was found. `maxDepth=`
is the most calls a chain may have (20 by default), and the answer says whether no chain exists or the
shortest one is longer than that.

`dominators` starts from the entry points: methods tagged `framework-input` or `framework-route`, and
top-level code such as `main`. `from=` starts from other methods instead. With `to=` it lists, for each
match, the functions that every call chain to it passes, nearest to the entry point first. Without `to=`
it lists the immediate dominator of each method that an entry point reaches. "no single function is on
every path" means the chains to a method have no function in common before it. The answer is about the
call graph only: a check that a function calls and then returns from, before it calls the sink itself,
is not on the chain. `:atom_controlflow` answers that question within a function.

Both follow the call edges of the atom. A function that is only passed on, such as a callback or a
lambda, has no call edge from the function that passes it, so a chain does not continue into it that
way. It can still be given as `from=`.

## Call graphs in Rust mode

Rusi provides call graph analysis through the `rusi_callgraph` tool. The agent can query call graph nodes and edges by name pattern. The rusi report includes call graph mode, node metadata (name, qualified name, kind, file path, local/external status), and edge metadata (source, target, call type, position).
