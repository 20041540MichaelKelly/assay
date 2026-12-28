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

Scanners that check changed code exist already (Semgrep, SonarQube, CodeQL, Codacy). Assay does four things aimed at pushes in particular:

1. **It reads every commit in the push, not just the end result.** A password added in one commit and deleted in the next is still in the history, and still leaked.
2. **It grades what a push takes away.** Deleting a login check adds no bad code, so a scanner of new code sees nothing. Assay does.
3. **A push cannot lower its own bar.** Settings come from the main branch, never from the push. An ignore comment that arrives with the problem it hides does not count for anything High or Critical.
4. **No false A.** Files it cannot read are listed, and a push with nothing it can check gets "-", not an A.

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
| `internal/taint` | Follows user input to where it does damage |
| `internal/gitx` | Reads what a push contains |
| `internal/engine` | Works out what is new, finds removed protections, applies the settings |
| `internal/grade` | Turns findings into a grade |
| `internal/suppress` | Ignore comments, the baseline and `.assay.json` |
| `internal/report` | Terminal, JSON, SARIF, Markdown and GitHub annotations |
| `cmd/assay` | The command line, the push hook and the CI entry point |

## How "new" is worked out

Assay scans each changed file before and after the push and reports what is only in the second. That way a line that moved is not blamed on the push, and a problem caused by *deleting* a line is caught.

A protection that was removed is matched to what it protected: the route, function or class it stood in. It is excused only if that is gone too, is still protected, or moved with its check. The number of checks in the file does not matter, because a push could make up for a removed one with one that protects something else.

It then looks at unchanged files that import the changed ones. If a push turns a safe helper into a dangerous one, the finding is reported where the user input is handed over, even though that file did not change.

## How a value is followed into another file

Imports and exports in JavaScript, TypeScript and Python, and packages in Go, are resolved from the files of the same commit. Each function is summed up once: which parameters reach something dangerous, and what comes back. A caller uses that summary, up to two files away. The result does not depend on the order files are read in, so runs are repeatable.

## What comes next

1. Learn a repo's own login check, so that a missing one is noticed even in a new file.
2. PHP and Java.
3. Suggest the fix as a patch.
