package engine

import (
	"strings"
	"testing"

	"github.com/20041540MichaelKelly/assay/internal/finding"
	"github.com/20041540MichaelKelly/assay/internal/lex"
	"github.com/20041540MichaelKelly/assay/internal/suppress"
)

// No input may crash a scanner, and every finding must point at a real place.
func FuzzEverything(f *testing.F) {
	for _, s := range []string{
		"password = \"tR9#kLw2$vQz\"", "postgres://a:b@c/d", "yaml.load(\n x,", "on:\n  run: |\n    echo ${{ github.event.issue.title }}\n", "apiVersion: v1\nkind: Pod\nprivileged: true",
		"cors({origin:'*',\ncredentials:true})", "GRANT ALL ON a TO PUBLIC", "curl x | sudo bash", "hashlib.md5(a, usedforsecurity=False)", "// assay:ignore R101 until=2027-01-01 -- because of this", "-----BEGIN PRIVATE KEY-----x-----END", "db.query(`a${req.query.b}`)",
	} {
		f.Add(s)
	}
	paths := []string{"a.ts", "a.py", "a.go", "a.sql", "a.yaml", ".github/workflows/a.yml", "Dockerfile", "a.sh", ".env", "a.json", "a.prisma", "a.md", "a.vue", "a.svelte", "a.astro"}
	f.Fuzz(func(t *testing.T, s string) {
		for _, p := range paths {
			x := file(p, []byte(s))
			r := scan(x, newTree(map[string]string{p: p}, func(string, string) ([]byte, bool) { return []byte(s), true }).project())
			if r.note != "" && !strings.Contains(r.note, "never ends") {
				t.Fatalf("%s: %s on %q", p, r.note, s)
			}
			n := len(x.Lines())
			for _, y := range r.fs {
				if y.Line < 1 || y.Line > n || y.Column < 1 || y.RuleID == "" || y.CWE == "" || y.Fix == "" {
					t.Fatalf("%s: bad finding %+v on %q", p, y, s)
				}
			}
			suppress.Parse(x)
			if c := lex.Code(x); len(c) != len(x.Content) {
				t.Fatal("length changed")
			}
		}
	})
}

func TestFuzzHelperKeepsNames(t *testing.T) {
	if f := file("bin/x", []byte("#!/usr/bin/env -S node --x\n")); f.Lang != "js" {
		t.Errorf("%q", f.Lang)
	}
	if f := file("x.txt", []byte("#!/bin/sh\n")); f.Lang != finding.LangOf("x.txt") {
		t.Errorf("%q", f.Lang)
	}
}
