# Assay: the plan

*Working title. An assay office tests metal and stamps its purity on it; this does the same to a push.*

## What it is

One program that runs on every push, reads what the push changed, and stamps it **A to F for security**. Below the pass mark, the push stops.

It runs in two places from the same binary: a **pre-push hook** on the laptop (before the code leaves), and a **GitHub Action** (which nobody can skip with `--no-verify`).

## Where it sits next to the others

| Tool | When | Question it answers |
|---|---|---|
| **Assay** | every push | Did this push make us less secure? |
| Clash | open PRs | Do these PRs break each other? |
| Shipshape Customs | imports change | Is this package safe to bring in? |
| Watertight | PR marked ready | Is the code proven to work? |

Assay does not look at packages. Customs does that.

## What makes it worth having

Scanners that check changed code exist already (Semgrep, SonarQube, CodeQL, Codacy). Assay does six things aimed at pushes in particular:

1. **It reads every commit in the push, not just the end result.** A password added in one commit and deleted in the next is still in the history, and still leaked.
2. **It grades what a push takes away.** Deleting a login check adds no bad code, so a scanner of new code sees nothing. Assay does.
3. **A push cannot lower its own bar.** Settings come from the main branch, never from the push. An ignore comment that arrives with the problem it hides does not count for anything High or Critical.
4. **No false A.** Files it cannot read are listed, and a push with nothing it can check gets "-", not an A.
5. **It tries things out instead of guessing.** Slow patterns are run, and repairs are graded again before anybody sees them.
6. **It learns what a project calls its own checks**, so a missing one is noticed whatever its name is.

## How the grade works

Start at 100. Each finding takes points off: critical 45, high 20, medium 8, low 2. The worst finding also sets a ceiling, so a big clean push cannot water down one bad line:

| Worst finding | Best grade possible |
|---|---|
| Critical | F |
| High | D |
| Medium | B |
| Low or none | A |

Problems in test and example code count as low.

Low findings never cost more than 16 points together. A is 90+, B 75+, C 60+, D 40+, F below. The pass mark is C unless the settings say otherwise.

## The parts

| Folder | Does |
|---|---|
| `internal/finding` | The types every part shares |
| `internal/lex` | Tells code from comments and strings |
| `internal/secrets` | Passwords, tokens and keys |
| `internal/rules` | Settings and calls that are risky on their own |
| `internal/taint` | Follows user input to where it does damage, and learns what the routes of a project check |
| `internal/redos` | Finds the worst text for a pattern, and counts the steps |
| `internal/fix` | Writes repairs; the engine decides which ones hold up |
| `internal/gitx` | Reads what a push contains |
| `internal/engine` | Works out what is new, finds removed protections, applies the settings |
| `internal/grade` | Turns findings into a grade |
| `internal/suppress` | Ignore comments, the baseline and `.assay.json` |
| `internal/report` | Terminal, JSON, SARIF, Markdown and GitHub annotations |
| `cmd/assay` | The command line, the push hook and the CI entry point |
| `cmd/playground` | The engine in a web page |
| `cmd/bench` | Measures it on known holes; see [docs/BENCHMARK.md](docs/BENCHMARK.md) |

## How "new" is worked out

Assay scans each changed file before and after the push and reports what is only in the second. That way a line that moved is not blamed on the push, and a problem caused by *deleting* a line is caught.

A protection that was removed is matched to what it protected: the route, function or class it stood in. It is excused only if that is gone too, is still protected, or moved with its check. The number of checks in the file does not matter, because a push could make up for a removed one with one that protects something else.

It then looks at unchanged files that import the changed ones. If a push turns a safe helper into a dangerous one, the finding is reported where the user input is handed over, even though that file did not change.

## How a value is followed into another file

Imports and exports in JavaScript, TypeScript and Python, and packages in Go, are resolved from the files of the same commit. Each function is summed up once: which parameters reach something dangerous, and what comes back. A caller uses that summary, up to two files away. The result does not depend on the order files are read in, so runs are repeatable.

## Where input comes in

In most frameworks it is an object: `req.body`, `request.args`, `c.Param("id")`. In others it is a plain parameter, and only its surroundings say that a stranger fills it in: a function under `"use server"`, a resolver in `Query: { … }`, a tRPC procedure with an `input`, a method with `@Body()` in front of a parameter, a listener on a socket. `internal/taint/doors.go` lists those doors. A parameter that is turned into a number at the door, by `ParseIntPipe` or `z.number()`, is left alone.

## How a way to the prototype is found

`target[key]` leads to the object that all others inherit from when the key is `__proto__`, and a write there changes the whole program. No single line shows that: one line takes the step and a later one writes, often after a loop, a callback or a round of recursion. So Assay works out for every variable of a file whether it can be a list of keys from outside, one such key, or an object that was reached with one, and keeps going over the file until nothing new is learned. A write with such a key to such an object is the finding, and the two steps are shown with it. Code that looks out for the dangerous names, asks an object whether the key is its own, or has just made the object itself is left alone.

## How a pattern is found to be slow

The pattern is read into a graph. Where two ways through it can match the same text, that text is a candidate for the pump: the part that is repeated to make the worst input. Then the guess is tested. The pattern runs on a small matcher that works the way the ones in JavaScript and Python do and counts its steps, on longer and longer input. Only when the count really doubles, or grows with a power of the length, is there a finding, and it carries the input that did it.

## How a repair is found

For each kind of problem there are a few changes that could take it away. Each is made on a copy of the file and the copy is graded. It counts when that problem is gone, there is not more of anything else, and the file still reads as a program. For a pattern, the old and the new one have to give the same answer on 20,000 texts as well. When the damage is done in another file than the input comes in through, the repair is made there.

## How a login check is learned

Every route of a project is listed, with what it calls. A function that answers 401 or 403, throws, or sends people to a login page is a check, whatever it is called, and so is a function that calls one. When three in four routes make a check and a new one does not, that is a finding. So is a route that turned people away before the push and does not any more.

## How it stays quick

Work is counted, not timed, so a file gets the same answer on every machine. A file that needs more than six million steps is given up on, and the report says so and holds the grade at B. `internal/engine/giant_test.go` has files with thousands of the same thing, one of each kind that once took minutes.

## What comes next

1. PHP and Java.
2. Reading what the shared middleware of a project covers, so that moving a check there needs no confirmation.
3. An editor plugin that draws the way the input takes, as the playground does.
