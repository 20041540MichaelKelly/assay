# How well does it find real holes?

Test cases that someone writes for a tool are easy for that tool. So Assay was tried on security holes that were found in real JavaScript and TypeScript packages, from two public collections:

- **Projects:** the [OpenSSF CVE Benchmark](https://github.com/ossf-cve-benchmark/ossf-cve-benchmark), 223 holes, each with the file and line it was in, the commit before the repair and the repair itself. Four of the projects are no longer on GitHub, which leaves 219.
- **Packages:** [SecBench.js](https://github.com/cristianstaicu/SecBench.js), holes in mostly small packages on npm, each with the line where the attack strikes. The 53 that are in the first collection too are only counted there, and 6 are gone from npm. That leaves 511. For 201 of them npm also has a version with the repair. Nothing was run, only read.

## Two halves

The holes are split in two by the hash of their name, so nobody picked which goes where. While the rules were written, only one half was looked at case by case: that is the **seen** half. For the **unseen** half there were only totals. A tool gets better at what its maker looks at, so the unseen half is the one to go by.

## Results

A hit is any alert on the line that has the hole in it, whatever the alert says. A line that Assay shows on the way from input to damage counts too, and so does every line of an alert that spans more than one. "Quiet after the fix" is for the hits where the same alert is gone from the repaired code: the tool saw the hole, and not just the line. Alerts are counted in the files that hold the holes.

**Projects, the unseen half, 121 holes**

| Tool | On the line | Within 5 lines | Quiet after the fix | Alerts per 1,000 lines |
| --- | --- | --- | --- | --- |
| Assay | 44 (36%) | 46 (38%) | 29 (24%) | 2.1 |
| ESLint | 48 (40%) | 59 (49%) | 11 (9%) | 31.8 |
| njsscan | 8 (7%) | 10 (8%) | 3 (2%) | 1.0 |
| Semgrep | 30 (25%) | 38 (31%) | 8 (7%) | 7.4 |

**Packages, the unseen half, 261 holes**

| Tool | On the line | Within 5 lines | Quiet after the fix | Alerts per 1,000 lines |
| --- | --- | --- | --- | --- |
| Assay | 171 (66%) | 173 (66%) | 42 (42%) | 2.8 |
| ESLint | 184 (70%) | 196 (75%) | 11 (11%) | 61.8 |
| njsscan | 66 (25%) | 68 (26%) | 2 (2%) | 1.1 |
| Semgrep | 100 (38%) | 116 (44%) | 7 (7%) | 4.3 |

**Projects, the seen half, 98 holes**

| Tool | On the line | Within 5 lines | Quiet after the fix | Alerts per 1,000 lines |
| --- | --- | --- | --- | --- |
| Assay | 55 (56%) | 56 (57%) | 41 (42%) | 1.3 |
| ESLint | 35 (36%) | 44 (45%) | 9 (9%) | 24.4 |
| njsscan | 6 (6%) | 8 (8%) | 3 (3%) | 0.6 |
| Semgrep | 24 (24%) | 27 (28%) | 12 (12%) | 3.1 |

**Packages, the seen half, 250 holes**

| Tool | On the line | Within 5 lines | Quiet after the fix | Alerts per 1,000 lines |
| --- | --- | --- | --- | --- |
| Assay | 183 (73%) | 185 (74%) | 48 (48%) | 6.8 |
| ESLint | 178 (71%) | 197 (79%) | 17 (17%) | 55.1 |
| njsscan | 56 (22%) | 57 (23%) | 3 (3%) | 2.3 |
| Semgrep | 93 (37%) | 111 (44%) | 8 (8%) | 10.8 |

## At first sight

When the second collection came in, nobody had looked at any of it. So all of it was graded with the version of that day, before a single rule was changed for it. That version pointed to the line of 274 of the 511 holes, **54%**. Two of the packages were too large for it then and count as missed.

On the projects, the version before this one pointed to 31 of the 121 unseen holes, 26%. This one points to 44.

## What that means

- **It misses many.** In larger projects, two in three of these holes get past it. No grade is a proof that a push is safe.
- **It points to more of them than Semgrep, with fewer alerts.** ESLint's plugins point to a few more still, by pointing at almost everything: 1 line in 31, and 1 in 16.
- **It tells a hole from its repair more often than the others**: after 71 of 222 repairs, against 22, 15 and 5.
- **It still stops some good pushes.** Of the 121 pushes that repaired an unseen hole in a project, 17 got a D or an F.
- **The seen half looks better.** That gap is what looking at the cases does. If a tool shows you one number, ask which half it is.

## What to keep in mind

- The unseen halves were measured twice, once for each of the last two versions. After the second time nothing was changed in how it finds holes.
- The more careful it got, the more it said: its alerts in the projects went from 1.1 to 2.1 per 1,000 lines.
- These are holes in libraries. Assay was made for pushes to applications, where the input comes from a request and is easier to follow.
- Most packages of the second collection are small, and many are little more than the hole.
- CodeQL is not in the table. The first collection describes its holes in the words of CodeQL's own queries, and CodeQL has to build a database of each project first.
- Some holes are of a kind that no rule looks for, such as a missing check on who may do what.

## Run it yourself

```sh
go run ./cmd/bench                  # both collections
go run ./cmd/bench -set packages    # only one of them
```

It fetches the code (about 2 GB) and grades each hole four times: before the repair, after it, and the two pushes between them. That takes about half an hour on two cores, and two of the packages need some gigabytes of memory. The alerts of the other tools are in [cmd/bench/others](../cmd/bench/others), and they are scored by the same code. They were made with:

- **ESLint** 8.57.1 with `eslint-plugin-security` 1.7.1 and `eslint-plugin-security-node` 1.1.4, all their recommended rules, through [eslint.js](../cmd/bench/others/eslint.js). One rule of the second plugin crashes on some of the files and was left out there.
- **Semgrep** 1.190.0 with the `javascript` and `typescript` folders of its public [rules](https://github.com/semgrep/semgrep-rules) at `bcee624`, category security.
- **njsscan** 0.4.2 as it comes.
