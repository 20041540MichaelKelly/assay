package taint

import (
	"regexp"
	"strings"

	"github.com/20041540MichaelKelly/assay/internal/finding"
	"github.com/20041540MichaelKelly/assay/internal/lex"
)

// Text that is read back from a page has lost its escaping: &lt; is < again.
// Written into the page as HTML, it can run.

var (
	fromPage = rule{"T213", "Text from the page used as HTML", "Text read from a page is no longer escaped: what was &lt;script&gt; is <script> again. Put back as HTML, it runs.",
		"Write it with textContent or .text(), or escape it first.", "CWE-79", "A05:2025", finding.Low}
	selector = rule{"L205", "Selector that can also be HTML", "$() and its relatives take a selector, but they also build elements from any text that looks like HTML. This text comes from an attribute or an option, so <img src=x onerror=…> in it runs.",
		"Look it up with find(), which only takes selectors: $(document).find(target).", "CWE-79", "A05:2025", finding.Medium}
)

var (
	reAttr    = regexp.MustCompile(`^(title|href|alt|value|placeholder|content|data-.*|aria-.*)$`)
	reElement = regexp.MustCompile(`(?i)^(getElementById|querySelector|closest|target|currentTarget|srcElement|\w*(input|textarea|select|field|element|elem|el))(\(\))?$`)
	reMarkup  = regexp.MustCompile(`(?i)html|markup|svg|templ|tpl|raw|unsafe|rich|code|content|children|body|markdown|^md$|^str|snippet|fragment|^el|node|dom|icon`)
	reNumber  = regexp.MustCompile(`(?i)^(start|end|width|height|index|idx|count|size|offset|pos|position|num|number|n|i|j|x|y|level|depth|top|left|right|bottom|duration|delay|timeout|percent|progress|total|line|column|col|row)$`)
)

// jq says whether a chain starts at a jQuery object.
func jq(parts []string) bool {
	for _, p := range parts[:len(parts)-1] {
		if p[0] == '$' && p != "$route" && p != "$router" && p != "$refs" && p != "$store" || p == "jQuery()" {
			return true
		}
	}
	return false
}

func pageText(name string, line int) val {
	return val{from: []origin{{fn: -1, k: kXSS | kSel, page: true, noObj: true, small: true, steps: []finding.Step{{Line: line, Note: clip(name, 60) + " reads text back from the page"}}}}}
}

// readBack says whether a call reads text from the page.
func (w *walker) readBack(parts []string, args [][2]int, line int) (val, bool) {
	if w.lang != "js" || len(parts) < 2 {
		return val{}, false
	}
	attr := func() bool {
		t, ok := w.alone(args[0])
		return ok && t.kind == lex.String && reAttr.MatchString(t.text)
	}
	switch m := parts[len(parts)-1]; {
	case (m == "text" || m == "val") && len(args) == 0 && jq(parts),
		m == "attr" && len(args) == 1 && jq(parts) && attr(),
		m == "data" && len(args) == 1 && jq(parts),
		m == "getAttribute" && len(args) == 1 && attr():
		return pageText(dotted(parts)+"()", line), true
	}
	return val{}, false
}

// property says whether a name such as el.textContent reads text from the page.
func (w *walker) property(parts []string, line int) (val, bool) {
	if w.lang != "js" || len(parts) < 2 {
		return val{}, false
	}
	switch l := parts[len(parts)-1]; {
	case l == "textContent" || l == "innerText" || parts[len(parts)-2] == "dataset":
	case l == "value" && reElement.MatchString(parts[len(parts)-2]):
	default:
		return val{}, false
	}
	return pageText(dotted(parts), line), true
}

// jquery looks at the calls of jQuery that take HTML.
func (w *walker) jquery(parts []string, open, end int, sc *scope) {
	if w.lang != "js" {
		return
	}
	meth := parts[len(parts)-1]
	args := w.args(open, end)
	if len(args) == 0 {
		return
	}
	at := w.ts[open-1]
	arg := func() val { return w.eval(args[0][0], args[0][1], sc, 0) }
	switch {
	case len(parts) == 1 && (meth == "$" || meth == "jQuery") && len(args) <= 2:
		if v := arg(); !v.html {
			w.hit(v, kSel, at, meth+"()", sc)
		}
	case len(parts) == 1 || !jq(parts):
	case meth == "appendTo" || meth == "prependTo" || meth == "insertAfter" || meth == "insertBefore" || meth == "replaceAll":
		w.hit(arg(), kSel, at, "."+meth+"()", sc)
	case meth == "html" && parts[0] != "$()": // $().html has its own entry
		w.hit(arg(), kXSS, at, "."+meth+"()", sc)
	case (meth == "append" || meth == "prepend" || meth == "after" || meth == "before" || meth == "replaceWith" || meth == "wrap") && parts[0] != "$()":
		if v := arg(); v.html {
			w.hit(v, kXSS, at, "."+meth+"()", sc)
		}
	}
}

// ---- React components of a published package ----

// component returns the function that stands for the props of the class around i.
func (w *walker) component(i int) *fn {
	c, ok := w.classAt(i)
	if !ok || !c.extends {
		return nil
	}
	if f := w.byPos[-c.a]; f != nil {
		return f
	}
	f := &fn{id: len(w.fns), name: c.name, params: []string{"props"}, at: c.a + 1, line: w.ts[c.a].line, owner: "class " + c.name + itoa(c.a), a: c.a, b: c.b}
	w.fns = append(w.fns, f)
	w.byPos[-c.a] = f
	return f
}

// props reads this.props.name.
func (w *walker) props(parts []string, at int) (val, bool) {
	if w.lang != "js" || len(parts) < 2 || parts[0] != "this" || parts[1] != "props" {
		return val{}, false
	}
	f := w.component(at)
	if f == nil {
		return val{}, false
	}
	return val{from: []origin{{fn: f.id, k: kAll, name: parts[len(parts)-1]}}}, true
}

// saysHTML says whether a name tells the caller that HTML goes in.
func saysHTML(name string) bool {
	return name == "" || reMarkup.MatchString(name) || strings.HasPrefix(name, "_")
}
