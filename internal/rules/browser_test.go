package rules

import (
	"strings"
	"testing"
)

// Both rules come from problems found in real projects.
func TestBrowserSecretsAndPullRequests(t *testing.T) {
	const wf = ".github/workflows/map.yml"
	head := "on:\n  pull_request_target:\n    types: [opened]\npermissions: read-all\njobs:\n  a:\n    runs-on: ubuntu-latest\n"
	steps := "    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n      - run: npm ci\n"
	runCases(t, []tc{
		{"R117", "a.ts", "js", "const s = import.meta.env.VITE_tutors_store_secret;", true},
		{"R117", "a.ts", "js", "const s = process.env.NEXT_PUBLIC_DB_PASSWORD;", true},
		{"R117", "a.ts", "js", "const s = process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY;", true},
		{"R117", "a.ts", "js", "import { PUBLIC_APP_SECRET } from '$env/static/public';", true},
		{"R117", "a.tsx", "js", "const s = process.env.REACT_APP_CLIENT_SECRET_PROD;", true},
		{"R117", ".env", "env", "EXPO_PUBLIC_API_SECRET=abc", true},
		{"R117", "Dockerfile", "docker", "ARG NEXT_PUBLIC_SIGNING_SECRET", true},
		{"R117", ".env.example", "env", "VITE_store_secret=XXX", false},
		{"R117", "a.ts", "js", "const s = process.env.STORE_SECRET;", false},
		{"R117", "a.ts", "js", "const s = import.meta.env.VITE_firebase_apiKey;", false},
		{"R117", "a.ts", "js", "const s = process.env.NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY;", false},
		{"R117", "a.ts", "js", "const s = process.env.NEXT_PUBLIC_PASSWORD_RESET_URL;", false},
		{"R117", "a.ts", "js", "const s = process.env.NEXT_PUBLIC_PASSWORD_MIN_LENGTH;", false},
		{"R117", "a.ts", "js", "// never use VITE_store_secret\nx();", false},

		{"R118", wf, "yaml", head + steps, true},
		{"R118", wf, "yaml", strings.Replace(head, "  pull_request_target:\n    types: [opened]", "  [push, pull_request_target]", 1) + strings.Replace(steps, "github.event.pull_request.head.sha", "github.head_ref", 1), true},
		{"R118", wf, "yaml", head + "    steps:\n      - uses: actions/checkout@v4\n      - run: gh pr checkout ${{ github.event.number }}\n", true},
		{"R118", wf, "yaml", "on:\n  workflow_run:\n    workflows: [ci]\njobs:\n  a:\n" + strings.Replace(steps, "pull_request.head.sha", "workflow_run.head_sha", 1), true},
		// a guard on one job says nothing about another
		{"R118", wf, "yaml", head + "    if: github.event.pull_request.head.repo.full_name == github.repository\n    steps:\n      - run: echo\n  b:\n    runs-on: x\n" + steps, true},
		{"R118", wf, "yaml", head + "    if: github.event.pull_request.head.repo.full_name == github.repository\n" + steps, false},
		{"R118", wf, "yaml", head + "    steps:\n      - uses: actions/checkout@v4\n      - uses: actions/labeler@v5\n", false},
		{"R118", wf, "yaml", strings.Replace(head, "pull_request_target", "pull_request", 1) + steps, false},
		{"R118", wf, "yaml", strings.Replace(head, "pull_request_target", "pull_request", 1) + steps + "      - run: echo pull_request_target\n", false},
		{"R118", "deploy/map.yml", "yaml", head + steps, false},
	})
}
