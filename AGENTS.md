# Working in this repository

Notes for anyone, person or agent, changing the code here. The README says what the nodes do; this file says how the code is kept.

## Comments

- Write a comment only for what the code cannot show: a reason, a trap, an order that matters, a security point, or what a caller must know (units, what null or empty means, what is promised). Do not repeat the name or the code; no decoration banners.
- No names of people or bots, clock times, commit ids, review rounds or record numbers. Name the owner of a decision by role.
- When you change code, correct or delete its comments in the same change; never add a second comment beside an old one. When you remove or rename a concept, search the whole repository for its name, logs and docs included.
- Describe only the code beside the comment. For a rule that lives elsewhere, link to it; do not restate a default or a limit that a constant or a check states.
- A measurement, test output or a long design account goes to `docs/notes/`, with its date and conditions. The code keeps the reason, the known limit and the unit, and names the note.
- A comment is a claim, not a fact: before you rely on one about limits or behaviour elsewhere, open that code. If two things must stay the same, write a test.
- Never remove a reason, a trap, a security note, the contract of a public or plugin-facing API, a licence header, or a comment a tool reads.
- A comment-only commit proves itself: with comments stripped, the trees before and after are identical.

## Tests

- See every new test fail once: break the line it protects, run it, restore the line. Say which line you broke and what went red.
- A test checks what its name says. When a test says something is absent, check with the same search text that it can be present.
- A regression test names the fault it guards, in words.
- The same steps with other input are a new named row, not a new method. Pin exact wording in one test; elsewhere check the key fact.
- Do not wait for real time: pass in a clock or a short interval. Do not rest on one step of a fake clock, a fixed sleep, or a status read before the start has settled.
- A test that fails once is examined and explained, not rerun until it passes.
- A measurement is not a test: give it a limit that means something, or run it only on request.
- Delete a test only with proof: name the test that still covers the behaviour, break the code and see that one fail, and say so in the commit. Never delete a test for memory limits, restarts, saved state or races, or one that names a fault.

## What fails the build

| What | Found by |
|---|---|
| A doc comment attached to nothing, or before a closing brace | `DocCommentsAttachedTest` |
| A `{@link}`, `@param` or `@throws` that names nothing | the compiler (`-Xdoclint:reference`) |
| A parameter of a private method that nothing reads | PMD, at `verify` |
| A source that PMD cannot parse | PMD, at `verify` |

Before you remove an unused parameter, look at the arguments its callers pass: one may do work. Do not add a list of exceptions to any of these checks.
