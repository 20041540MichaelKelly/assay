//go:build !js

// Command playground builds the page that runs Assay in a browser, and shows it.
//
//	go run ./cmd/playground             build it and open it at localhost:8080
//	go run ./cmd/playground -out DIR    write the files, for any static host
package main

import (
	"bytes"
	"compress/gzip"
	"embed"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/20041540MichaelKelly/assay/internal/engine"
	"github.com/20041540MichaelKelly/assay/internal/report"
)

//go:embed page
var page embed.FS

func main() {
	out := flag.String("out", "", "write the page to this folder and stop")
	addr := flag.String("addr", "localhost:8080", "where to show it")
	flag.Parse()
	dir := *out
	if dir == "" {
		tmp, err := os.MkdirTemp("", "assay-playground-")
		if err != nil {
			fail(err)
		}
		dir = tmp
	}
	if err := build(dir); err != nil {
		fail(err)
	}
	if *out != "" {
		fmt.Println("wrote", dir)
		return
	}
	fmt.Printf("http://%s\n", *addr)
	fail(http.ListenAndServe(*addr, http.FileServer(http.Dir(dir))))
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "playground:", err)
	os.Exit(1)
}

// build writes everything the page needs into dir.
func build(dir string) error {
	files, err := fs.Sub(page, "page")
	if err != nil {
		return err
	}
	err = fs.WalkDir(files, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := fs.ReadFile(files, p)
		if err != nil {
			return err
		}
		return write(dir, p, b)
	})
	if err != nil {
		return err
	}
	if err := write(dir, "stamp.js", report.Stamp); err != nil {
		return err
	}
	list, err := examples(time.Now())
	if err != nil {
		return err
	}
	b, err := json.Marshal(map[string]any{"rules": len(engine.Rules()), "pushes": list})
	if err != nil {
		return err
	}
	if err := write(dir, "examples.json", b); err != nil {
		return err
	}
	return engineFiles(dir)
}

// engineFiles builds the engine for the browser, with the small script from the
// Go distribution that starts it.
func engineFiles(dir string) error {
	wasm := filepath.Join(dir, "assay.wasm")
	c := exec.Command("go", "build", "-trimpath", "-ldflags", "-s -w", "-o", wasm, "github.com/20041540MichaelKelly/assay/cmd/playground")
	c.Env = append(os.Environ(), "GOOS=js", "GOARCH=wasm", "CGO_ENABLED=0")
	c.Stderr = os.Stderr
	if err := c.Run(); err != nil {
		return fmt.Errorf("the engine does not build: %w", err)
	}
	b, err := os.ReadFile(wasm)
	if err != nil {
		return err
	}
	var z bytes.Buffer
	w, _ := gzip.NewWriterLevel(&z, gzip.BestCompression)
	if _, err := w.Write(b); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	if err := write(dir, "assay.wasm.gz", z.Bytes()); err != nil {
		return err
	}
	root, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		return err
	}
	for _, p := range []string{"lib/wasm/wasm_exec.js", "misc/wasm/wasm_exec.js"} { // it moved in Go 1.24
		if b, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(root)), filepath.FromSlash(p))); err == nil {
			return write(dir, "wasm_exec.js", b)
		}
	}
	return fmt.Errorf("wasm_exec.js is not in the Go installation")
}

func write(dir, name string, b []byte) error {
	p := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	return os.WriteFile(p, b, 0o644)
}
