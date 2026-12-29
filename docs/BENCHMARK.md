# How well does it find real holes?

Test cases that someone writes for a tool are easy for that tool. So Assay was tried on the [OpenSSF CVE Benchmark](https://github.com/ossf-cve-benchmark/ossf-cve-benchmark): 223 security holes that were found and repaired in real JavaScript and TypeScript packages, each with the file and line it was in, the commit before the repair and the repair itself. Four of the projects are no longer on GitHub, which leaves 219.

## Two halves

The holes are split in two by the hash of their CVE number, so nobody picked which goes where. While the rules were written, only one half was looked at case by case: that is the **seen** half. For the **unseen** half there were only totals. A tool gets better at what its maker looks at, so the unseen half is the one to go by.

## Results

A hit is any alert on the line that has the hole in it, whatever the alert says. A line that Assay shows on the way from input to damage counts too, and so does every line of an alert that spans more than one. "Quiet after the fix" is for the hits where the same alert is gone from the repaired code: the tool saw the hole, and not just the line. Alerts are counted in the files that hold the holes.

**The unseen half, 121 holes**

| Tool | On the line | Within 5 lines | Quiet after the fix | Alerts per 1,000 lines |
| --- | --- | --- | --- | --- |
| Assay | 31 (26%) | 38 (31%) | 21 (17%) | 1.1 |
| ESLint | 48 (40%) | 59 (49%) | 11 (9%) | 31.8 |
| njsscan | 8 (7%) | 10 (8%) | 3 (2%) | 1.0 |
| Semgrep | 30 (25%) | 38 (31%) | 8 (7%) | 7.4 |

**The seen half, 98 holes**

| Tool | On the line | Within 5 lines | Quiet after the fix | Alerts per 1,000 lines |
| --- | --- | --- | --- | --- |
| Assay | 49 (50%) | 53 (54%) | 38 (39%) | 1.0 |
| ESLint | 35 (36%) | 44 (45%) | 9 (9%) | 24.4 |
| njsscan | 6 (6%) | 8 (8%) | 3 (3%) | 0.6 |
| Semgrep | 24 (24%) | 27 (28%) | 12 (12%) | 3.1 |

## What that means

- **Three in four of these holes get past it.** No grade is a proof that a push is safe.
- **It is no better than Semgrep at pointing to the line, and it needs a seventh of the alerts for it.** ESLint's plugins point to more of them by pointing at almost everything: 1 line in 31.
- **It tells a hole from its repair more often than the others**, though still not often.
- **The seen half looks twice as good.** That gap is what looking at the cases does. If a tool shows you one number, ask which half it is.

## What to keep in mind

- These are holes in libraries. Assay was made for pushes to applications, where the input comes from a request and is easier to follow.
- CodeQL is not in the table. The benchmark describes its holes in the words of CodeQL's own queries, and it has to build a database of each project first.
- The holes are from 2016 to 2020. Some are of a kind that no rule looks for, such as a missing check on who may do what.

## Run it yourself

```sh
go run ./cmd/bench
```

It fetches the projects (about 1 GB) and grades each one four times: before the repair, after it, and the two pushes between them. That takes about 20 minutes on two cores. The alerts of the other tools are in [cmd/bench/others](../cmd/bench/others), and they are scored by the same code. They were made with:

- **ESLint** 8.57.1 with `eslint-plugin-security` 1.7.1 and `eslint-plugin-security-node` 1.1.4, all their recommended rules, through [eslint.js](../cmd/bench/others/eslint.js). One rule of the second plugin crashes on 12 of the files and was left out there.
- **Semgrep** 1.190.0 with the `javascript` and `typescript` folders of its public [rules](https://github.com/semgrep/semgrep-rules) at `bcee624`, category security.
- **njsscan** 0.4.2 as it comes.
