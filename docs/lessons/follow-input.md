# Lesson 5: follow input through the code

You will ask your own questions about the sample shop: which functions there are, who calls what, which values reach
a dangerous call and which methods matter most. You need the `shop` folder of [lesson 1](../first-finding.md).

## Open the project and go to the REPL

```bash
cd shop
chennai
```

Press Tab until the status line starts with `[REPL]`. Without that, letters act as keys of the interface. Each
command below is one line followed by Enter. Ctrl+Space completes.

## What is there

```
atom.method.internal
```

A table lists the 16 methods of the project, among them `app.ping`, `app.print_page` and `store.find_user`. Press
Enter on a row for its details, `/` to filter and 1 to 9 to sort. Press `[` to go back.

```
:atom_query kind=tags pattern=framework.*
```

The rows with `framework-input` are the places where a request is read, on lines 18, 23, 28, 34, 39, 40, 45 and 50
of `app.py`, and the rows with `framework-route` are the handlers.

## Who calls what

```
:atom_callsites name=check_output
:atom_callgraph name=find_user direction=callers
```

The first lists two calls, at lines 6 and 10 of `helpers.py`. The second shows that `app.user` at `app.py:33` calls
`find_user`. The same question in the query language is:

```
atom.method.name("find_user").caller(using NoResolve).fullName.l
```

`(using NoResolve)` is needed for `.caller` and `.callee`.

## Does input reach a call

```
:atom_reaches name=check_output
```

```
Data flows: 2 flow(s) shown of 2
```

One flow goes from `app.py:18` to `helpers.py:6`. The other goes from `app.py:23` to `helpers.py:10` and has a step
through `int(...)`, which is why the scan did not report it.

## Flows of your own

Name a source and a sink with calls:

```
atom.call.name("execute").reachableByFlows(atom.call.name("get"))
```

The flow view shows one flow from `app.py:34` to `store.py:8`. Press Enter to walk its steps and see the code at
each. The word `reachables` shows the flows that have to do with a package, here 5 shown of 9, with the sub-flows
hidden until you press `s`.

## Which methods matter

```
:atom_algorithms name=toposort limit=10
:atom_algorithms name=pagerank limit=8
```

`toposort` orders callers and callees. `pagerank` ranks methods by how much of the call graph leads to them; in a
small program, operators of the language such as `<operator>.assignment` come first, and `subprocess.check_output`
is among the next.

## What to notice

The findings are a few queries of this kind with rules about which paths count. Every tool here is one the agent can
call too, and you get the same result without a model or a key. When a query fails, the panel shows the whole
message.

## What to try next

`:atom_controlflow code=.*execute.* relation=controlledBy` asks which conditions guard the query; in the sample
there are none, and the table is empty. The [query reference](../queries.md) and the
[tools](../agent.md#running-tools-directly-tool) list what else there is.
