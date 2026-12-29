# Assay

**Every push gets a security grade, A to F. The ones that make things worse are stopped.**

![The playground: a push graded F, with the way the input takes drawn over two files, and a repair ready](docs/playground.jpg)

*Working title. An assay office tests metal and strikes its purity into it.*

```
Assay  grade F  39/100  FAIL
Why: One critical problem decides it. The pass mark is C.

critical  T201  SQL injection
  at routes/users.js:9
  code: res.json(await findUser(req.query.name));
  problem: Text a user controls becomes part of an SQL statement, so they can read or change any data the query can reach.
  fix: Pass the value as a query parameter ($1, ? or a tagged template) instead of building the SQL text from it.
  trace:
    line 9: user input enters here: req.query.name
    line 9: passed to findUser()
    db/users.js:4: reaches pool.query()
  repair: assay fix sends the value as a query parameter instead of as part of the statement
```

One program, no dependencies, nothing leaves your machine. It covers JavaScript and TypeScript (Vue, Svelte and Astro too), Python, Go, SQL, YAML (GitHub Actions and Kubernetes), Dockerfiles and shell.

- **It checks its own answers.** A pattern is only called slow after it was fed the worst text there is for it and the steps were counted. A repair is only offered after the repaired code was graded again.
- **It sees what a push takes away.** It works out what your project calls its own login check, and speaks up when a route loses it, or when one new route goes without.
- **It cannot be talked down by the push itself.** Settings come from your main branch, and an ignore comment that arrives with a serious problem does not count.

## Try it

In a clone of this repo:

```sh
go run ./cmd/playground
```

Then open http://localhost:8080. It is the real engine, built for the browser: change the code and it is graded as you type. The page may load its own files and talk to nobody else; the browser holds it to that.

## Start

On GitHub, copy [examples/assay.yml](examples/assay.yml) to `.github/workflows/assay.yml`. Then make the check **required** on your main branch, or a push can get past it by deleting the workflow.

On your laptop, to hear about it before the code leaves:

```sh
go install github.com/20041540MichaelKelly/assay/cmd/assay@latest
assay hook install     # grades every push from this repo
assay diff             # grade what you have not pushed yet
assay scan             # grade the whole repo
```

Adding it to a repo that already has problems? `assay baseline` records them, and only new ones count from then on. Secrets are never put in a baseline.

## Repairs

`assay fix` shows the repairs it is sure of, and `assay fix --write` makes them:

```
critical  T201  SQL injection
  at routes/users.js:9
  in db/users.js
      const { rows } = await pool.query(
  -     `SELECT * FROM users WHERE name ILIKE '${name}'`);
  +     'SELECT * FROM users WHERE name ILIKE $1', [name]);
      return rows;
  does: sends the value as a query parameter instead of as part of the statement.

Grade F 39/100 → A 100/100
```

Each one is tried on a copy first. It is only offered when the problem is gone, nothing new came in for it, and the file still reads as a program. With `--test "npm test"` your own tests have to pass as well, or it is put back. What it cannot repair for certain it leaves to you, and says so. On GitHub, the same repairs stand in the summary of the check.

## The past

`assay history --format html --out history.html` grades every commit there is, and shows when each hole got in, who took it out and how long it stayed. This is OWASP NodeGoat, a project that is full of holes on purpose:

![The holes that were open in NodeGoat after each commit since 2013](docs/history.jpg)

## How good is it?

It was tried on 730 security holes that were found in real npm packages, from two public collections. Half of each was kept out of sight while it was built. On those halves, 382 holes:

| | On the exact line, in projects | On the exact line, in small packages | Quiet after the fix | Alerts per 1,000 lines |
| --- | --- | --- | --- | --- |
| Assay | 36% | 66% | 32% | 2.1 and 2.8 |
| Semgrep, its JavaScript security rules | 25% | 38% | 7% | 7.4 and 4.3 |
| ESLint with two security plugins | 40% | 70% | 10% | 31.8 and 61.8 |
| njsscan | 7% | 25% | 2% | 1.0 and 1.1 |

So it finds more of them than Semgrep with fewer alerts, and it can tell a hole from its repair far more often than any of the others. It still misses many: two in three of those in larger projects. [How this was measured](docs/BENCHMARK.md), and how to run it yourself.

## What it looks for

- **User input reaching something dangerous**, followed through variables, functions and other files: SQL, shell commands, `eval`, HTML, file paths, server-side requests, redirects, templates, NoSQL filters, keys that reach the prototype of every object, patterns that hang, and everything that a request sends being saved as it is.
- **The same in a package that others install**, where whatever a caller passes in may come from a stranger.
- **Secrets**, in every commit of the push. One that was added and then deleted is still in the history. The keys of more than 25 services are known by their shape, and so are the ones that are meant to be public.
- **Protection being taken away**: a login check, CSRF check, rate limit, security header, row level security policy or CI scan that was there before and is not now. Adding a check somewhere else does not make up for it, and neither does swapping an admin check for a login check. Moving or renaming a protected function is fine.
- **Cleaning that does not clean**: a tag that comes back together after it was cut out, an escape that stops at the first quote, a link filter that forgets `data:`.
- **Risky settings**: TLS checks off, broken hashes and ciphers, unsigned JWTs, answers that every website may read, XML that pulls in other files, secrets in variables that end up in the browser (`VITE_…`, `NEXT_PUBLIC_…`), script injection in GitHub Actions, workflows that run a stranger's pull request with your repo's rights, over-powered containers, and hidden characters that make code read differently from how it runs.

`assay rules` lists all 69.

It knows how input comes in with Express, Fastify, Koa, Hono, hapi, Next.js with its server actions, NestJS, tRPC, GraphQL, Remix, SvelteKit, socket.io, Cloudflare Workers, AWS Lambda and Firebase; with Flask, Django, FastAPI, Tornado and aiohttp; and with `net/http`, Gin, Echo, Fiber, chi and gorilla. A small program for [each way in](internal/taint/testdata/ways-in.txtar) and [each way to do damage](internal/engine/testdata/ways-out.txt) holds it to that, and the second list also has the ones it misses.

## How the grade works

Only what the push **adds** counts. Start at 100: critical −45, high −20, medium −8, low −2. The worst finding also sets a ceiling (critical F, high D, medium B), so a big clean push cannot water down one bad line. The pass mark is C.

A push with nothing Assay can check gets **-**, not an A. If a file could not be fully checked, the best grade is B. Problems in test and example code count as low.

## A push cannot lower its own bar

- Settings and the baseline are read from your **main branch**, never from the push.
- An `assay:ignore` comment that arrives with a high or critical problem does not count, and an old one cannot be copied to a new line. A reviewer accepts the problem by adding its fingerprint to `accept` on main.
- Secrets rules cannot be switched off.
- If anything fails to run, that is an error, never a pass.

Settings live in `.assay.json`:

```json
{
  "pass": "B",
  "exclude": ["vendor/**", "*.min.js"],
  "rules": { "R102": "low", "R111": "off" },
  "accept": ["0123456789abcdef"]
}
```

For medium and low problems, a comment with a reason is enough:

```js
// assay:ignore R102 until=2027-06-01 -- cache key, not a password
```

## What it does not do

- It follows data through up to three files, and only where the import can be worked out. Frameworks that wire things together at run time can hide a path from it.
- It trusts names. A helper called `getSafeUrl` or `sanitizeInput` is taken at its word.
- It does not know your business rules, so it cannot tell that a check asks the wrong question.
- If you move login checks out of many handlers into one shared middleware file, it asks you to confirm that, because it cannot see that the middleware runs first.
- It does not check packages for known holes. Use a dependency scanner for that.
- Java, PHP, Ruby, C# and others are only checked for secrets, and the report says so. The same goes for compiled bundles, which hold the grade at B.
- A good grade means none of these problems were found. It does not mean the code is secure.

## Building it

`go test ./...` runs everything. [PLAN.md](PLAN.md) has the design.

MIT licence.
