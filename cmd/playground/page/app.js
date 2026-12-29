// The page around the engine. It keeps the files before and after a push, asks
// the engine for a grade when they change, and draws what comes back. Text from
// the code is only ever set as text, never as markup.
const $ = (id) => document.getElementById(id);
const NS = "http://www.w3.org/2000/svg";

function el(tag, cls, ...kids) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  e.append(...kids.filter((k) => k !== null && k !== undefined));
  return e;
}
function button(cls, label, run) {
  const b = el("button", cls, label);
  b.type = "button";
  b.onclick = run;
  return b;
}
function svg(tag, at) {
  const e = document.createElementNS(NS, tag);
  for (const k in at) e.setAttribute(k, at[k]);
  return e;
}
const wait = (ms) => new Promise((ok) => setTimeout(ok, ms));
const calm = matchMedia("(prefers-reduced-motion: reduce)");

// ---- what there is to show ----

let list = []; // the pushes to try
let rules = 0;
const S = {
  at: 0, // which push; -1 for the visitor's own code
  before: {}, after: {}, order: [],
  view: "after",
  result: null, // the engine's answer
  repairs: {}, // by fingerprint: the repair, or null, and the code it is for
  pick: "", // the problem that is drawn on the code
  ms: 0,
  live: false, // the engine has arrived
  undo: null,
  open: new Set(), // unchanged files that were opened
};

// ---- the engine ----

const engine = {
  waiting: new Map(), next: 1,
  start() {
    this.worker = new Worker("worker.js");
    this.worker.onmessage = ({ data }) => {
      if (data.ready) { S.live = true; $("load").hidden = true; grade(); }
      else if (data.failed) { $("load").hidden = true; $("state").textContent = "The engine could not start here (" + data.failed + "). The examples still show what it finds."; }
      else if (data.got) loading(data.got, data.all);
      else { this.waiting.get(data.id)(data); this.waiting.delete(data.id); }
    };
  },
  ask(op, arg) {
    return new Promise((ok) => {
      const id = this.next++;
      this.waiting.set(id, ({ out, ms }) => ok([JSON.parse(out), ms]));
      this.worker.postMessage({ id, op, arg });
    });
  },
};

function loading(got, all) {
  const mb = (n) => (n / 1e6).toFixed(1);
  $("load").firstElementChild.style.width = (all ? Math.min(100, 100 * got / all) : 60) + "%";
  $("state").textContent = all && got <= all ? `Loading the engine, ${mb(got)} of ${mb(all)} MB` : `Loading the engine, ${mb(got)} MB`;
}

let busy = false, stale = false, turn = 0;
async function grade() {
  if (!S.live) return;
  stale = true;
  if (busy) return;
  busy = true;
  while (stale) {
    stale = false;
    const [r, ms] = await engine.ask("grade", { before: S.before, after: S.after });
    if (stale || !r) continue;
    S.result = r;
    S.ms = ms;
    show();
  }
  busy = false;
  look(++turn);
}

// look asks for repairs one by one, and stops as soon as the code changes.
async function look(mine) {
  const now = whole();
  for (const f of (S.result?.findings || []).slice(0, 12)) {
    if (S.repairs[f.fingerprint]?.on === now) continue;
    const [x] = await engine.ask("fix", { files: S.after, id: f.fingerprint });
    if (mine !== turn || busy) return;
    S.repairs[f.fingerprint] = { x, on: now };
    cards();
  }
}

// whole is all the code there is now, to tell whether a repair is still for it.
const whole = () => JSON.stringify(S.after);

// ---- the plate and the mark ----

const METAL = { A: ["gold", "#74521a", "#fae6a6"], B: ["silver", "#626b70", "#fbfcfc"], C: ["bronze", "#643b1c", "#f3cda8"], D: ["iron", "#454341", "#d6d4d1"], F: ["lead", "#434a4d", "#ccd3d6"], "-": ["blank", "#9aa1a4", "#e3e7e9"] };
const SHAPE = "M20 2H80L98 20V80L80 98H20L2 80V20Z";
const LETTER = {
  A: "M18.7 80V77.2Q22.2 76.6 24 75.8Q25.9 75 26.9 73.5Q28 71.9 29.2 68.8L43.5 32.1L40 24.3L51.4 20L73.1 72.6Q73.8 74.3 74.7 75.2Q75.5 76.2 77 76.6Q78.6 77 81.3 77.2V80H50V77.2Q53.3 77.1 55.1 76.7Q57 76.3 57.4 75.1Q57.7 73.9 56.7 71.3L45.5 40.8H45.2L34.4 68.9Q33.5 71.7 33.8 73.3Q34 74.9 36 75.7Q38 76.6 42.1 77.2V80ZM34.1 63.1V58.8H58.6V63.1Z",
  B: "M24 80V77.1L30.6 75.4V24.5L24 22.8V20H50.3Q56.2 20 60.1 20.8Q64 21.5 66.6 23.2Q69.7 25.1 71.4 28.1Q73 31.1 73 34.5Q73 39.3 69.2 42.6Q65.5 45.8 58.5 47.1V47.4Q63.8 47.9 67.7 50.1Q71.6 52.4 73.8 55.9Q76 59.5 76 64.1Q76 67.7 74.5 70.8Q72.9 73.9 70.2 75.9Q67.2 78.1 63 79.1Q58.7 80 51.7 80ZM50 75.9Q55.8 75.9 58.6 72.8Q61.4 69.8 61.4 63.4Q61.4 56.6 57.8 53.3Q54.3 50.1 46.9 50.1H44V71.2Q44 74 45.3 74.9Q46.6 75.9 50 75.9ZM44 45.9H44.9Q46.3 45.9 47.3 45.9Q48.3 45.8 49 45.7Q53.7 45.2 56.2 42.4Q58.8 39.7 58.8 34.9Q58.8 32.1 57.9 30.1Q57.1 28.1 55.5 26.8Q53.8 25.4 51.3 24.8Q48.8 24.2 45.4 24.2H44Z",
  C: "M52.9 81Q43.8 81 36.9 77.1Q30 73.3 26.1 66.4Q22.2 59.5 22.2 50.4Q22.2 43.5 24.5 37.7Q26.8 32 30.9 27.8Q35 23.6 40.7 21.3Q46.3 19 53.1 19Q58.1 19 62.9 20.2Q67.8 21.5 71.7 23.8H72L75.4 19.8H77.8V39H74Q73.2 36.9 72.4 35.1Q71.5 33.3 70.5 31.9Q67.8 27.6 64 25.6Q60.3 23.6 55.4 23.6Q46.3 23.6 41.7 30.2Q37.1 36.7 37.1 49.6Q37.1 62.6 41.7 69.4Q46.3 76.2 55.1 76.2Q59.9 76.2 63.8 74.1Q67.7 72 70.3 68.2Q71.7 66.3 72.7 63.8Q73.7 61.3 74.2 58.4H77.8V80.2H74.8L71.7 75Q67.1 78.1 62.6 79.6Q58.1 81 52.9 81Z",
  D: "M19.2 80V77L25.9 75.5V24.3L19.2 22.8V20H40.5Q47.2 20 52.3 20.5Q57.4 21.1 61.3 22.3Q65.2 23.5 68.4 25.7Q74.1 29.4 77.5 35.7Q80.8 41.9 80.8 49.9Q80.8 58.1 77.3 64.9Q73.7 71.6 67.8 75.4Q63.9 77.9 59.3 78.9Q54.7 80 48.1 80ZM47.2 75.8Q51.8 75.8 55.1 74.5Q58.5 73.2 60.8 70.5Q63.4 67.5 64.6 62.3Q65.9 57.2 65.9 49.9Q65.9 42.8 64.6 37.9Q63.4 33.1 60.8 29.9Q58.5 27.1 54.8 25.7Q51.2 24.3 46.3 24.3H39.3V71.1Q39.3 73.5 41.1 74.7Q42.9 75.8 47.2 75.8Z",
  F: "M25.5 80V77.1L32.1 75.6V24.3L25.5 22.8V20H73.2L74.5 37.1H71.5Q70.5 34.1 69.2 30.8Q67.9 27.4 65.9 24.4H45.4V75.6L54.3 77.1V80ZM58.8 59.2Q58.1 54.8 56 50.3H44.4V46.2H56Q57.1 43.9 57.8 41.7Q58.5 39.5 58.8 37.4H61.9V59.2Z",
};

// stamp draws the mark: a letter that stands up out of a field struck into the metal.
function stamp(into, grade, small) {
  const [, pit, face] = METAL[grade] || METAL["-"], d = LETTER[grade];
  into.replaceChildren();
  if (small) into.append(svg("path", { d: SHAPE, fill: pit }));
  else {
    const rest = (x, y, colour, how) => svg("path", { d: "M-30-30H130V130H-30Z" + SHAPE, "fill-rule": "evenodd", fill: colour, "fill-opacity": how, transform: `translate(${x} ${y})` });
    const clip = svg("clipPath", { id: "field" }), field = svg("g", { "clip-path": "url(#field)" });
    clip.append(svg("path", { d: SHAPE }));
    field.append(svg("path", { d: SHAPE, fill: pit }), rest(5, 6, "#000", .22), rest(2.6, 3.2, "#000", .34), rest(-1.2, -1.4, "#fff", .28));
    into.append(clip, svg("path", { d: SHAPE, fill: "none", stroke: "#fff", "stroke-opacity": .55, "stroke-width": 2, transform: "translate(1 1.3)" }), field);
  }
  if (!d) {
    into.append(svg("path", { d: "M32 50H68", stroke: face, "stroke-width": 7 }));
    return;
  }
  if (!small) into.append(svg("path", { d, fill: "#000", "fill-opacity": .5, transform: "translate(1.5 1.9)" }), svg("path", { d, fill: "#fff", "fill-opacity": .9, transform: "translate(-.7 -.8)" }));
  into.append(svg("path", { d, fill: face }));
}

let struck = "";
function plate() {
  const r = S.result, [metal] = METAL[r.grade] || METAL["-"], box = $("plate"), top = box.querySelector(".metal.on");
  if (!top.classList.contains(metal)) {
    const next = el("div", "metal " + metal);
    top.after(next);
    top.classList.remove("on");
    top.classList.add("old");
    void next.offsetWidth; // so that it fades in
    next.classList.add("on");
    setTimeout(() => top.remove(), 700);
  }
  if (struck !== r.grade) {
    const m = $("mark");
    stamp(m, r.grade);
    stamp($("mini"), r.grade, true);
    $("mini").setAttribute("aria-label", "Grade " + r.grade);
    if (struck && !calm.matches) { m.classList.remove("hit"); void m.getBoundingClientRect(); m.classList.add("hit"); }
    struck = r.grade;
  }
  $("score").replaceChildren(...(r.grade === "-" ? ["No grade"] : [String(r.score), el("small", "", "/100")]));
  $("why").textContent = r.grade === "-" ? r.why : (r.pass ? "Passes. " : "Stopped. ") + r.why;
}

// ---- the code ----

const WORDS = {
  js: "import export from as const let var function async await return if else for in of new typeof instanceof class extends try catch finally throw default type interface null true false undefined while switch case break continue",
  py: "import from as def class return if elif else for in not and or is with try except finally raise lambda yield async await None True False pass while break continue global",
  go: "package import func return if else for range var const type struct interface map chan go defer select switch case default nil true false break continue",
  yml: "true false null on",
};
for (const k in WORDS) WORDS[k] = new Set(WORDS[k].split(" "));

// paint splits code into lines of [colour, text]. It only has to look right.
function paint(path, src) {
  const lang = /\.py$/.test(path) ? "py" : /\.go$/.test(path) ? "go" : /\.ya?ml$/.test(path) ? "yml" : "js", words = WORDS[lang];
  const hash = lang === "py" || lang === "yml", out = [[]];
  const put = (cls, text) => text.split("\n").forEach((t, i) => { if (i) out.push([]); if (t) out[out.length - 1].push([cls, t]); });
  let i = 0, last = "";
  const at = (re) => { re.lastIndex = i; const m = re.exec(src); return m ? m[0] : ""; };
  while (i < src.length) {
    let t, cls = "";
    if ((t = hash ? at(/#[^\n]*/y) : at(/\/\/[^\n]*|\/\*[\s\S]*?(?:\*\/|$)/y))) cls = "c";
    else if ((t = at(/("""|\'\'\')[\s\S]*?(?:\1|$)|`(?:\\[\s\S]|[^`\\])*(?:`|$)|"(?:\\.|[^"\\\n])*"?|'(?:\\.|[^'\\\n])*'?/y))) cls = "s";
    else if (lang === "js" && /^$|[=(,:;!&|?{}[\n]/.test(last) && (t = at(/\/(?![*\/])(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^\/\\\n[])+\/[a-z]*/y))) cls = "s";
    else if ((t = at(/[A-Za-z_$][\w$]*/y))) cls = words.has(t) ? "k" : "";
    else if ((t = at(/\d[\w.]*/y))) cls = "n";
    else t = at(/[ \t]+/y) || src[i];
    put(cls, t);
    i += t.length;
    if (t.trim()) last = t[t.length - 1];
  }
  return out;
}

const file = (path) => [...$("stack").children].find((f) => f.dataset && f.dataset.path === path);

// draw writes the lines of one file under its text field, with their numbers.
function draw(f) {
  const path = f.dataset.path, src = S[S.view][path] ?? "", r = S.result, on = S.view === "after";
  const added = new Set(on ? r?.added?.[path] : []), cut = new Set((on && r?.cut?.[path] || []).filter((n) => !added.has(n)));
  const lines = paint(path, src), pre = f.querySelector("pre"), gut = f.querySelector(".gut");
  if (lines.length > 1 && !lines[lines.length - 1].length) lines.pop();
  pre.replaceChildren(...lines.map((l, i) => {
    const d = el("div", added.has(i + 1) ? "new" : "", ...l.map(([cls, t]) => cls ? el("span", cls, t) : t));
    if (!l.length) d.append("\u200b");
    return d;
  }));
  gut.replaceChildren(...lines.map((_, i) => el("div", (added.has(i + 1) ? "new" : "") + (cut.has(i + 1) ? " cut" : ""), String(i + 1))));
}

// files lays the files of this push out, one under the other, so that a value
// can be followed from one into the next.
function files() {
  const now = S[S.view], box = $("stack"), own = S.at < 0;
  box.replaceChildren(svg("svg", { class: "thread", "aria-hidden": "true" }));
  for (const path of S.order) {
    if (!(path in now)) continue;
    const same = !own && S.before[path] === S.after[path], f = el("div", "file"), head = el("header");
    f.dataset.path = path;
    if (own) {
      const name = el("input");
      name.value = path;
      name.setAttribute("aria-label", "File name");
      name.spellcheck = false;
      name.autocapitalize = "off";
      name.onchange = () => rename(path, name.value.trim());
      head.append(name);
      if (S.order.length > 1) head.append(button("quiet", "Remove", () => { delete S.after[path]; S.order = S.order.filter((p) => p !== path); files(); grade(); }));
    } else {
      head.append(path);
      if (same) head.append(el("span", "", "not changed"), button("quiet", S.open.has(path) ? "Hide" : "Show", () => { S.open.has(path) ? S.open.delete(path) : S.open.add(path); files(); }));
      else if (!(path in S.before)) head.append(el("span", "", "new file"));
    }
    f.append(head);
    if (!same || S.open.has(path)) {
      const area = el("textarea"), text = el("div", "text", el("pre"), area), gut = el("div", "gut");
      gut.setAttribute("aria-hidden", "true");
      text.firstChild.setAttribute("aria-hidden", "true");
      area.value = now[path];
      area.setAttribute("aria-label", path + (S.view === "after" ? ", after the push" : ", before the push"));
      for (const [k, v] of [["spellcheck", "false"], ["autocapitalize", "off"], ["autocomplete", "off"], ["autocorrect", "off"], ["wrap", "off"]]) area.setAttribute(k, v);
      if (own) area.placeholder = "Paste or write some code here";
      area.oninput = () => { S[S.view][path] = area.value; S.undo = null; draw(f); thread(false); grade(); };
      f.append(el("div", "lines", gut, text));
      draw(f);
    }
    box.append(f);
  }
  if (own) box.append(button("quiet more", "Add a file", () => { let n = 2; while (`file${n}.js` in S.after) n++; S.after[`file${n}.js`] = ""; S.order.push(`file${n}.js`); files(); grade(); }));
  thread(false);
}

function rename(from, to) {
  if (!to || to === from || to in S.after || to.length > 200) return files();
  S.after[to] = S.after[from];
  delete S.after[from];
  S.order = S.order.map((p) => p === from ? to : p);
  files();
  grade();
}

// ---- the way the input goes ----

// spots finds the piece of code that each step of a problem is about.
function spots(f) {
  const steps = f.trace?.length ? f.trace : [{ line: f.line, note: "" }], out = [];
  for (const s of steps) {
    const path = s.path || f.path, line = ((S.after[path] ?? "").split("\n")[s.line - 1]) ?? "", trim = line.search(/\S|$/);
    let a = trim, b = line.trimEnd().length, m;
    const find = (t, tail) => { for (let i = line.indexOf(t); i >= 0; i = line.indexOf(t, i + 1)) if (!/[\w$]/.test(line[i - 1] || " ") && (!tail || tail.test(line.slice(i + t.length)))) return i; return -1; };
    const name = (m = /: (.+)$/.exec(s.note)) ? m[1] : (m = /^(?:stored in|passed to|reaches|a caller passes in) ([\w$.]+)/.exec(s.note)) ? m[1] : "";
    const call = /^(?:passed to|reaches)/.test(s.note);
    for (const t of name ? [name, name.replace(/\.([\w$]+)$/, '["$1"]'), name.split(".").pop()] : []) {
      const i = find(t, call ? /^\s*\(/ : null);
      if (i >= 0) { a = i; b = i + t.length; break; }
    }
    if (call && a === trim && (m = /[\w$.]+(?=\()/.exec(line.slice(trim)))) { a = trim + m.index; b = a + m[0].length; }
    if ((m = /the pattern/.test(s.note) && /\/(?![*\/ ]).+\/[a-z]*/.exec(line))) { a = m.index; b = a + m[0].length; }
    if (!s.note && f.column > 1) { const w = /^[\w$.]+/.exec(line.slice(f.column - 1)); if (w) { a = f.column - 1; b = a + w[0].length; } }
    out.push({ path, line: s.line, note: s.note, a, b, text: line });
  }
  return out;
}

const picked = () => (S.result?.findings || []).find((f) => f.fingerprint === S.pick);

// thread draws the way over the code, like a streak on the stone.
function thread(moving) {
  const lines = document.querySelector(".thread"), box = $("stack"), f = S.view === "after" && picked();
  if (!lines) return;
  lines.replaceChildren();
  for (const g of box.querySelectorAll(".gut .at")) { g.classList.remove("at"); g.querySelector("i").remove(); }
  if (!f) return;
  lines.setAttribute("class", "thread" + (moving && !calm.matches ? " draw" : ""));
  lines.style.setProperty("--c", `var(--${f.severity})`);
  const home = box.getBoundingClientRect(), wide = el("span", "", "0".repeat(100));
  let ch = 0;
  const at = [];
  spots(f).forEach((s, i) => {
    const pre = file(s.path)?.querySelector("pre"), row = pre?.children[s.line - 1];
    if (!row) return;
    if (!ch) { row.append(wide); ch = wide.getBoundingClientRect().width / 100; wide.remove(); }
    const col = (n) => { let c = 0; for (const x of s.text.slice(0, n)) c += x === "\t" ? 4 - c % 4 : 1; return c; };
    const r = row.getBoundingClientRect(), x = r.left - home.left + col(s.a) * ch, w = Math.max(ch, (col(s.b) - col(s.a)) * ch);
    const no = file(s.path).querySelector(".gut").children[s.line - 1];
    if (f.trace?.length) {
      if (no.classList.contains("at")) no.querySelector("i").textContent = no.querySelector("i").textContent.split("–")[0] + "–" + (i + 1);
      else { no.classList.add("at"); no.append(el("i", "", String(i + 1))); no.style.setProperty("--c", `var(--${f.severity})`); }
    }
    const b = { x: x - 3, y: r.top - home.top + 1.5, w: w + 6, h: r.height - 3 }, last = at[at.length - 1];
    if (!last || last.x !== b.x || last.y !== b.y) at.push(b);
  });
  at.forEach((b) => lines.append(svg("rect", { x: b.x, y: b.y, width: b.w, height: b.h, rx: 4 })));
  const rows = [...box.querySelectorAll(".file header, .text pre > div")].map((e) => {
    const r = e.getBoundingClientRect(), top = r.top - home.top, left = r.left - home.left;
    if (e.tagName === "HEADER") return { top, end: top + r.height, a: left, b: left + r.width };
    const t = e.textContent.replace("\u200b", ""), cols = (x) => [...x].reduce((c, y) => c + (y === "\t" ? 4 - c % 4 : 1), 0);
    return { top, end: top + r.height, a: left + cols(t.slice(0, t.search(/\S|$/))) * ch, b: left + cols(t) * ch };
  });
  at.slice(1).forEach((b, i) => {
    const [d, tip] = way(at[i], b, rows), over = svg("path", { d, class: "over", pathLength: 1 }), end = svg("path", { d: tip, class: "tip" });
    over.style.animationDelay = i * .35 + "s";
    end.style.animationDelay = i * .35 + .5 + "s";
    lines.append(svg("path", { d, class: "under" }), over, end);
  });
}

// way finds a line from one place to another that runs between the lines of
// code and not over them, the way a track runs over a circuit board.
function way(a, b, rows) {
  const mid = (r) => r.x + Math.min(r.w / 2, 40);
  if (Math.abs(a.y - b.y) < 2) { // on one line: straight across what is between them
    const left = b.x < a.x, x = left ? a.x : a.x + a.w, to = left ? b.x + b.w : b.x, y = a.y + a.h / 2, k = left ? 1 : -1;
    if (Math.abs(x - to) < 9) return ["M0 0", "M0 0"];
    return [`M${x} ${y}H${to + 4 * k}`, `M${to} ${y}l${7 * k} -5v10z`];
  }
  const down = b.y > a.y, k = down ? 1 : -1, xa = mid(a), xb = mid(b);
  const from = down ? a.y + a.h + 1.5 : a.y - 1.5, to = down ? b.y - 1.5 : b.y + b.h + 1.5; // the gaps next to the two
  const between = rows.filter((r) => down ? r.top > from - 3 && r.end < to + 3 : r.top > to - 3 && r.end < from + 3);
  const free = (x) => between.every((r) => x < r.a - 4 || x > r.b + 4);
  const lanes = [xb, xa, ...between.flatMap((r) => [r.a - 6, r.b + 7]), Math.min(...rows.map((r) => r.a)) - 5].filter((x) => x > 30 && free(x));
  const lane = lanes.sort((p, q) => Math.abs(p - xa) + Math.abs(p - xb) - Math.abs(q - xa) - Math.abs(q - xb))[0] ?? xb;
  const p = [[xa, down ? a.y + a.h : a.y], [xa, from], [lane, from], [lane, to], [xb, to], [xb, down ? b.y : b.y + b.h]].filter((q, i, all) => !i || q[0] !== all[i - 1][0] || q[1] !== all[i - 1][1]);
  let d = `M${p[0]}`;
  for (let i = 1; i < p.length - 1; i++) { // round the corners
    const [x, y] = p[i], [x0, y0] = p[i - 1], [x1, y1] = p[i + 1], r = Math.min(6, Math.hypot(x - x0, y - y0) / 2, Math.hypot(x1 - x, y1 - y) / 2);
    const s = (u, v) => Math.sign(u - v) * r;
    d += `L${x + s(x0, x)} ${y + s(y0, y)}Q${x} ${y} ${x + s(x1, x)} ${y + s(y1, y)}`;
  }
  const end = p[p.length - 1];
  return [d + `L${end}`, `M${end[0]} ${end[1] + 2 * k}l-5 ${-7 * k}h10z`];
}

// ---- what it found ----

const NAMES = { critical: "Critical", high: "High", medium: "Medium", low: "Low" };
const SLOW = new Set(["T210", "L210", "R119"]);
const races = new Map(); // by pattern line, so that a result stays when the cards are drawn again

function code(text) { // `code` in a sentence
  return text.split(/(`[^`]+`)/).map((t) => t.length > 2 && t[0] === "`" ? el("code", "", t.slice(1, -1)) : t);
}

function cards() {
  const r = S.result, box = $("finds"), focus = document.activeElement?.dataset?.key;
  if (!r) return;
  box.replaceChildren();
  if (!r.findings.length) box.append(clean(r));
  for (const f of r.findings) {
    const on = f.fingerprint === S.pick, c = el("article", "find");
    c.style.setProperty("--c", `var(--${f.severity})`);
    const head = button("", null, () => pick(on ? "" : f.fingerprint));
    head.append(el("b", "", f.title), el("span", "sev", NAMES[f.severity] || f.severity), el("span", "place", f.path + ":" + f.line));
    head.setAttribute("aria-expanded", String(on));
    head.dataset.key = f.fingerprint;
    c.append(head);
    if (on) { c.dataset.on = ""; c.append(body(f)); }
    box.append(c);
  }
  for (const n of [...r.skipped.map((s) => s.path + ": " + s.reason + "."), ...r.notes]) box.append(el("p", "note", n));
  if (focus) box.querySelector(`[data-key="${CSS.escape(focus)}"]`)?.focus({ preventScroll: true });
}

function pick(id) {
  S.pick = id;
  if (S.view !== "after") { S.view = "after"; views(); files(); }
  cards();
  thread(true);
}

function body(f) {
  const b = el("div", "body", el("p", "", ...code(f.message)));
  if (f.trace?.length) {
    b.append(el("ol", "steps", ...f.trace.map((s, i) => {
      const m = /^(user input enters here: |stored in |passed to |reaches the pattern |reaches |a caller passes in )(.+)$/.exec(s.note);
      return el("li", "", el("i", "", String(i + 1)), el("span", "", ...(m ? [m[1], el("code", "", m[2])] : [s.note]), " ", el("small", "", (s.path ? s.path.split("/").pop() + ":" : "line ") + s.line)));
    })));
  }
  if (SLOW.has(f.ruleId)) b.append(race(f));
  const mended = S.repairs[f.fingerprint], x = mended?.on === whole() ? mended.x : undefined;
  if (x) {
    const d = el("div", "diff");
    for (const l of x.diff.split("\n").slice(2)) if (l.trim() && !l.startsWith("@@ ")) d.append(el("div", l[0] === "-" ? "minus" : l[0] === "+" ? "plus" : "", l));
    b.append(el("div", "repair", el("h3", "", "A repair, already graded again on a copy"), d,
      el("p", "", "It " + x.did + "."), x.then ? el("p", "", "For you to check: " + x.then) : null, button("go", "Repair it", () => repair(x))));
  } else if (x === null || f.ruleId === "G301" || f.ruleId === "G308") b.append(el("div", "repair", el("h3", "", "This one is for a person to decide"), el("p", "", ...code(f.fix))));
  return b;
}

function clean(r) {
  const c = el("div", "clean"), was = r.fixed || [];
  if (r.grade === "-") c.append(el("b", "", "Nothing here to grade"), el("p", "", S.at < 0 ? "Paste some code, and give the file a name that says what it is, such as app.py or route.ts." : "The two versions are the same, or hold nothing that Assay can read."));
  else {
    c.append(el("b", "", was.length || S.undo ? "Repaired" : "Nothing found in this push"), el("p", "", was.length ? was.map((f) => f.title + " in " + f.path).join(", ") + " is gone, and nothing new came in for it." : S.undo ? "The problem is gone, and nothing new came in for it." : "That means none of the problems it knows. It does not mean the code is safe."));
  }
  const row = el("div", "row");
  if (S.undo) row.append(button("plain", "Undo the repair", () => { S.after = S.undo; S.undo = null; files(); grade(); }));
  if (S.at >= 0 && r.grade !== "-") row.append(button("plain", "Try another push", () => choose((S.at + 1) % list.length, true)));
  if (row.children.length) c.append(row);
  return c;
}

async function repair(x) {
  const old = { ...S.after };
  S.after = { ...S.after, [x.file]: x.after };
  S.undo = old;
  files();
  const top = $("plate").getBoundingClientRect();
  if (top.bottom < 160) { scrollTo({ top: 0, behavior: calm.matches ? "auto" : "smooth" }); await wait(calm.matches ? 0 : 650); }
  grade();
}

// ---- a slow pattern, run for real ----

function race(f) {
  const step = (f.trace || []).find((s) => s.note === "the pattern is written here"), path = step?.path || f.path, line = step?.line || f.line;
  const text = S.after[path] ?? "", key = path + "\n" + (text.split("\n")[line - 1] || ""), box = el("div", "race");
  const old = races.get(key);
  if (old) return old;
  if (/\.py$/.test(path)) return box;
  const start = button("plain", "Run it in this browser", async () => {
    start.disabled = true;
    races.set(key, box);
    const [p] = await engine.ask("slow", { path, text, line });
    if (!p || p.python) { start.remove(); races.delete(key); return; }
    start.replaceWith(run(p, box));
  });
  start.disabled = !S.live;
  box.append(start);
  return box;
}

function run(p, box) {
  const LIMIT = 2500, rows = el("ol"), say = el("p"), w = new Worker("race.js");
  let from = 0, now = null, size = 0, frame = 0;
  const row = (ms) => {
    if (!now) { now = el("li", "", el("span", "", size.toLocaleString("en") + " characters"), el("i"), el("span")); rows.append(now); if (rows.children.length > 7) rows.firstChild.remove(); }
    now.children[1].style.width = Math.min(100, 100 * ms / LIMIT) + "%";
    now.children[2].textContent = ms < 1000 ? Math.round(ms) + " ms" : (ms / 1000).toFixed(1) + " s";
  };
  const end = (t) => { w.terminate(); cancelAnimationFrame(frame); say.textContent = t; };
  const tick = () => {
    const ms = performance.now() - from;
    if (from && ms > 60) row(ms);
    if (from && ms > LIMIT) {
      now.children[2].textContent = "stopped";
      return end(`${size.toLocaleString("en")} characters kept this device busy until the page stopped it. ${p.doubles ? "Every character more makes it take about twice as long." : "Twice the text takes at least four times as long."} A server has nobody to stop it.`);
    }
    frame = requestAnimationFrame(tick);
  };
  w.onmessage = ({ data }) => {
    if (data.over) return end("This browser gives up early on this pattern. Node.js and Python do not.");
    if (data.ms === undefined) { size = data.length; from = performance.now(); now = null; return; }
    from = 0;
    if (data.ms >= 1) row(data.ms);
  };
  w.onerror = () => end("This browser cannot read the pattern.");
  w.postMessage(p);
  frame = requestAnimationFrame(tick);
  setTimeout(() => box.append(say));
  return rows;
}

// ---- putting it together ----

function show() {
  const fs = S.result.findings;
  if (!fs.some((f) => f.fingerprint === S.pick)) S.pick = fs.length ? fs[0].fingerprint : "";
  plate();
  for (const f of $("stack").querySelectorAll(".file")) if (f.querySelector("pre")) draw(f);
  thread(false);
  cards();
  if (S.live) $("state").textContent = `${S.result.lines} new ${S.result.lines === 1 ? "line" : "lines"}, ${rules} checks, ${S.ms < 10 ? S.ms.toFixed(1) : Math.round(S.ms)} ms on this device`;
}

function views() {
  $("was").setAttribute("aria-pressed", String(S.view === "before"));
  $("is").setAttribute("aria-pressed", String(S.view === "after"));
  $("was").parentElement.hidden = S.at < 0;
}

function choose(i, top) {
  const e = list[i];
  S.at = i;
  S.undo = null;
  S.view = "after";
  S.open.clear();
  if (e) {
    S.before = { ...e.before };
    S.after = { ...e.after };
    S.result = e.result;
    S.repairs = Object.fromEntries(Object.entries(e.repairs).map(([k, x]) => [k, { x, on: whole() }]));
    const first = e.result.findings.flatMap((f) => [f.path, ...(f.trace || []).map((s) => s.path)]).filter(Boolean), all = Object.keys({ ...e.before, ...e.after });
    const changed = all.filter((p) => e.before[p] !== e.after[p]);
    S.order = [...new Set([...first, ...changed, ...all])];
    S.pick = e.result.findings[0]?.fingerprint || "";
  } else {
    S.before = {};
    S.after = { "app.js": "" };
    S.order = ["app.js"];
    S.repairs = {};
    S.pick = "";
    S.result = { grade: "-", score: 0, why: "There is nothing here yet.", findings: [], skipped: [], notes: [], lines: 0 };
  }
  for (const b of $("pushes").children) {
    const on = Number(b.dataset.at) === i;
    b.setAttribute("aria-pressed", String(on));
    if (on && top !== undefined) b.scrollIntoView({ block: "nearest", inline: "center", behavior: calm.matches ? "auto" : "smooth" });
  }
  $("stone").classList.remove("edit");
  $("pen").textContent = "Edit";
  views();
  files();
  show();
  thread(true);
  if (top) scrollTo({ top: 0, behavior: calm.matches ? "auto" : "smooth" });
  grade();
}

$("was").onclick = () => { S.view = "before"; views(); files(); };
$("is").onclick = () => { S.view = "after"; views(); files(); thread(true); };
$("again").onclick = () => choose(S.at);
$("pen").onclick = () => {
  const on = $("stone").classList.toggle("edit");
  $("pen").textContent = on ? "Done" : "Edit";
  if (on) $("stack").querySelector("textarea")?.focus();
  else document.activeElement?.blur();
};
let wide = 0;
new ResizeObserver(() => { const w = $("stack").offsetHeight + innerWidth * 1e4; if (w !== wide) { wide = w; thread(false); } }).observe($("stack"));
document.fonts?.ready.then(() => thread(false));

const all = await (await fetch("examples.json")).json();
list = all.pushes;
rules = all.rules;
list.forEach((e, i) => { const b = button("", e.name, () => choose(i, false)); b.dataset.at = i; $("pushes").append(b); });
const own = button("", "Your own code", () => choose(-1, false));
own.dataset.at = -1;
$("pushes").append(own);

choose(0);
engine.start();
