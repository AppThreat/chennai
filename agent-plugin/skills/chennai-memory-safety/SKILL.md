---
name: chennai-memory-safety
description: "Hunts for memory-safety defects in C and C++ and at the unsafe borders of Rust, Go, Kotlin and .NET: out-of-bounds access, integer overflow in sizes, use after free, uninitialized memory and wrong FFI contracts. Use when the user asks about buffer overflows, unsafe blocks, native code or parser hardening in source. For compiled files use chennai-binary."
---

# Hunt for memory-safety defects

Read [../../reference/safety.md](../../reference/safety.md) first and follow its rules. [../../reference/tools.md](../../reference/tools.md) lists the tools.

1. Call `open_project`. For C and C++, find where outside bytes enter: file and packet parsers, decoders, IPC and command lines. For Rust and Go, `query` with the kinds the project has for security signals, and search for `unsafe`, raw pointers and foreign functions.
2. In C and C++, start from the operations: copies, allocations, array indexes and pointer arithmetic. Use `callsites` for `memcpy`, `strcpy`, `sprintf`, `malloc`, `realloc`, `free` and the project's own wrappers. Ask `flows` whether the length or the index comes from input.
3. For each, answer four questions: How large is the buffer? Where does the length come from? What checks it, in which type, and before which use? What happens on the error path? `guards` shows the conditions around the call.
4. Look for the classic mistakes: a product or sum that overflows before the allocation, a signed length compared with an unsigned one, a check that is off by one for the terminator, a sentinel such as -1 used as an index, `realloc` that moves memory while an old pointer is kept, and a double free on the cleanup path.
5. At an unsafe border, find the safety contract, stated or not, and look for a safe public function that lets a caller break it. Check lifetimes, alignment, aliasing, thread rules, and panics or exceptions that cross the border.
6. Call `report_finding` with the operation as `sink_call`. A flow shows that input arrives, and not that the bound can be exceeded: give the concrete value that breaks it.

When the arithmetic is unclear, offer to fuzz the function with chennai-fuzz, which builds it with sanitizers in a container, and ask before you build the project in any other way. An unsafe block is a place to read and not a defect.
