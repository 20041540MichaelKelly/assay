// How the ESLint alerts were made. Run it next to node_modules with eslint@8.57.1,
// eslint-plugin-security@1.7.1, eslint-plugin-security-node@1.1.4 and
// @typescript-eslint/parser, on a folder with pre/HOLE/path and post/HOLE/path:
//
//	node eslint.js FILES
//
// It writes one line for each alert: version, file, first line, last line, rule.
const { Linter } = require("eslint"), fs = require("fs"), path = require("path");
const linter = new Linter(), security = require("eslint-plugin-security"), node = require("eslint-plugin-security-node");
for (const [name, plugin] of [["security", security], ["security-node", node]]) for (const r in plugin.rules) linter.defineRule(name + "/" + r, plugin.rules[r]);
linter.defineParser("ts", require("@typescript-eslint/parser"));

const rules = { ...security.configs.recommended.rules, ...node.configs.recommended.rules };
const walk = (dir) => fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => e.isDirectory() ? walk(path.join(dir, e.name)) : [path.join(dir, e.name)]);

for (const version of ["pre", "post"]) {
  const root = path.join(process.argv[2], version);
  for (const file of walk(root)) {
    const src = fs.readFileSync(file, "utf8").replace(/^#!.*/, ""), on = { ...rules };
    let sourceType = "module", types = /\.tsx?$/.test(file), alerts = [];
    for (let tries = 0; tries < 20; tries++) {
      try {
        alerts = linter.verify(src, { parser: types ? "ts" : undefined, parserOptions: { ecmaVersion: 2022, sourceType, ecmaFeatures: { globalReturn: true, jsx: true } }, rules: on }, { filename: file, allowInlineConfig: false });
        const bad = alerts.some((a) => a.fatal);
        if (bad && sourceType === "module") sourceType = "script"; // old code that is not strict
        else if (bad && !types) [types, sourceType] = [true, "module"]; // code with types
        else break;
      } catch (e) { // one rule crashes on some files; it is switched off for those
        const rule = /Rule: "([^"]+)"/.exec(e.message);
        if (!rule) break;
        delete on[rule[1]];
      }
    }
    for (const a of alerts) if (a.ruleId) console.log([version, path.relative(root, file), a.line, a.endLine || a.line, a.ruleId].join("\t"));
  }
}
