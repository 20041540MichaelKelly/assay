# Assay

**Grades every push for security, A to F, and stops the ones that make things worse.**

*Working title. An assay office tests metal and stamps its purity on it.*

```
Assay  grade F  39/100  FAIL
Why: One critical problem decides it. The pass mark is C.

critical  T201  SQL injection
  at routes/users.js:10
  code: router.get('/find', async (req, res) => res.json(await findUser(req.query.name)));
  problem: Text a user controls becomes part of an SQL statement, so they can read or change any data the query can reach.
  fix: Pass the value as a query parameter ($1, ? or a tagged template) instead of building the SQL text from it.
  trace:
    line 10: user input enters here: req.query.name
    line 10: passed to findUser()
    line 10: reaches db.query() in db/users.js:13
```

One program, no dependencies, nothing leaves your machine. It covers JavaScript and TypeScript (Vue, Svelte and Astro too), Python, Go, SQL, YAML (GitHub Actions and Kubernetes), Dockerfiles and shell.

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

## What it looks for

- **User input reaching something dangerous**, followed through variables, functions and other files: SQL, shell commands, `eval`, HTML, file paths, server-side requests, redirects, templates, NoSQL filters.
- **Secrets**, in every commit of the push. One that was added and then deleted is still in the history.
- **Protection being taken away**: a login check, CSRF check, rate limit, security header, row level security policy or CI scan that was there before and is not now. Adding a check somewhere else does not make up for it, and neither does swapping an admin check for a login check. Moving or renaming a protected function is fine. Also a new route with no login check when its neighbours have one.
- **Risky settings**: TLS checks off, broken hashes and ciphers, unsigned JWTs, open CORS, secrets in variables that end up in the browser (`VITE_…`, `NEXT_PUBLIC_…`), script injection in GitHub Actions, workflows that run a stranger's pull request with your repo's rights, over-powered containers, and hidden characters that make code read differently from how it runs.

`assay rules` lists all of them.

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
