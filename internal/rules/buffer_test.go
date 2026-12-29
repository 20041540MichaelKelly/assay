package rules

import (
	"testing"

	"github.com/20041540MichaelKelly/assay/internal/finding"
)

func TestBufferAndStrictSSL(t *testing.T) {
	for _, c := range []struct{ src, want string }{
		{"const b = new Buffer(opts.auth).toString('base64');", "R126"},
		{"if (typeof body === 'number') body = new Buffer(body);", "R126"},
		{"exports.f = (x) => new Buffer( x );", "R126"},
		{"new Buffer('abc')", ""},
		{"new Buffer(10)", ""},
		{"new Buffer(size)", ""},
		{"new Buffer(data.length)", ""},
		{"new Buffer(MAX_BYTES)", ""},
		{"new Buffer(x, 'base64')", ""},
		{"new Buffer([1, 2])", ""},
		{"if (typeof x !== 'string') throw e;\nnew Buffer(x)", ""},
		{"if (Array.isArray(x)) return new Buffer(x)", ""},
		{"Buffer.from(x)", ""},
		{"// new Buffer(x)", ""},
		{"nugget(url, { resume: true, strictSSL: false })", "R101"},
		{"nugget(url, { 'strictSSL': true })", ""},
	} {
		got := ""
		for _, f := range New().Scan(finding.File{Path: "a.js", Lang: "js", Content: []byte(c.src)}) {
			got += f.RuleID
		}
		if got != c.want {
			t.Errorf("%s: got %q want %q", c.src, got, c.want)
		}
	}
}
