//go:build js && wasm

// Command playground is Assay for a web page: the same engine, built as
// WebAssembly. It reads nothing and sends nothing; the page hands it text.
package main

import (
	"encoding/json"
	"syscall/js"
	"time"

	"github.com/20041540MichaelKelly/assay/internal/engine"
	"github.com/20041540MichaelKelly/assay/internal/finding"
	"github.com/20041540MichaelKelly/assay/internal/redos"
)

func main() {
	js.Global().Set("assay", js.ValueOf(map[string]any{
		"version": engine.Version,
		"grade":   call(grade),
		"fix":     call(repair),
		"climb":   call(climb),
	}))
	if f := js.Global().Get("assayReady"); f.Type() == js.TypeFunction {
		f.Invoke()
	}
	select {}
}

// call wraps a function from JSON text to anything that can be written as JSON.
func call(f func([]byte) any) js.Func {
	return js.FuncOf(func(_ js.Value, args []js.Value) (out any) {
		defer func() {
			if recover() != nil {
				out = "null"
			}
		}()
		if len(args) == 0 {
			return "null"
		}
		b, err := json.Marshal(f([]byte(args[0].String())))
		if err != nil {
			return "null"
		}
		return string(b)
	})
}

func grade(in []byte) any {
	var q struct{ Before, After map[string]string }
	if json.Unmarshal(in, &q) != nil {
		return nil
	}
	return engine.GradeText(q.Before, q.After, time.Now())
}

func repair(in []byte) any {
	var q struct {
		Files map[string]string
		ID    string
	}
	if json.Unmarshal(in, &q) != nil {
		return nil
	}
	r, ok := engine.FixText(q.Files, q.ID)
	if !ok {
		return nil
	}
	return struct {
		Finding               finding.Finding
		Did, Then, Diff, Path string
		After                 string
	}{r.Finding, r.Did, r.Then, r.Diff, r.File, r.After}
}

func climb(in []byte) any {
	var q struct {
		Pattern, Flags string
		Python         bool
	}
	if json.Unmarshal(in, &q) != nil {
		return nil
	}
	v, ok := redos.Check(q.Pattern, q.Flags, q.Python)
	if !ok {
		return nil
	}
	return struct {
		redos.Verdict
		Text  string
		Tries []redos.Try
	}{v, v.Explain(), v.Climb(q.Pattern, q.Flags, q.Python, 5_000_000)}
}
