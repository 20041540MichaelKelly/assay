//go:build js && wasm

// The engine as the page sees it. It is the same code as the command line tool,
// built as WebAssembly. The page hands it text and gets JSON back; it cannot
// read or send anything.
package main

import (
	"encoding/json"
	"syscall/js"
	"time"

	"github.com/20041540MichaelKelly/assay/internal/finding"
	"github.com/20041540MichaelKelly/assay/internal/lex"
	"github.com/20041540MichaelKelly/assay/internal/redos"
)

func main() {
	js.Global().Set("assay", js.ValueOf(map[string]any{
		"grade": call(func(q push) any { return gradePush(q, time.Now()) }),
		"fix":   call(fix),
		"slow":  call(slow),
	}))
	js.Global().Call("assayReady")
	select {}
}

// call wraps a function so that JavaScript can use it: JSON in, JSON out.
func call[T any](f func(T) any) js.Func {
	return js.FuncOf(func(_ js.Value, args []js.Value) (out any) {
		defer func() {
			if recover() != nil {
				out = "null"
			}
		}()
		var q T
		if json.Unmarshal([]byte(args[0].String()), &q) != nil {
			return "null"
		}
		b, err := json.Marshal(f(q))
		if err != nil {
			return "null"
		}
		return string(b)
	})
}

func fix(q struct {
	Files map[string]string `json:"files"`
	ID    string            `json:"id"`
}) any {
	return findRepair(q.Files, q.ID)
}

// slow takes the pattern on one line apart: what to feed it to make it hang.
func slow(q struct {
	Path string `json:"path"`
	Text string `json:"text"`
	Line int    `json:"line"`
}) any {
	lang, src := finding.LangOf(q.Path), []byte(q.Text)
	if lang == "sfc" {
		src, _ = lex.Component(q.Path, src)
		lang = "js"
	}
	for _, l := range redos.Literals(lang, src) {
		if l.Token.Line != q.Line {
			continue
		}
		if v, ok := redos.Check(l.Pattern, l.Flags, lang == "python"); ok {
			return map[string]any{"pattern": l.Pattern, "flags": l.Flags, "python": lang == "python",
				"prefix": v.Prefix, "pump": v.Pump, "suffix": v.Suffix, "doubles": v.Exponential}
		}
	}
	return nil
}
