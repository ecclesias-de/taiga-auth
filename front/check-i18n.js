#!/usr/bin/env node
/*
 * Every UI text of the front plugins has a German translation.
 * Loads the plugin scripts with a minimal window/angular stub, collects the "de" table of the
 * registry and compares it with the texts used in the sources:
 *   taT('…') in templates, R.t("…") / ctx.t("…") / ctx.fail("…") in JS.
 * Usage: node front/check-i18n.js   (CI; locally: docker run --rm -v $PWD:/w -w /w node:22-alpine node front/check-i18n.js)
 */
"use strict";
const fs = require("fs");
const path = require("path");
const vm = require("vm");

const FILES = ["taiga-auth/src/taiga-auth.js", "taiga-auth-mfa/src/mfa.js",
  "taiga-auth-oidc/src/oidc.js", "taiga-auth-tokens/src/tokens.js"].map((f) => path.join(__dirname, f));

const chain = new Proxy(function () {}, { get: () => chain, apply: () => chain });
const sandbox = { window: {}, angular: { module: () => chain }, console };
sandbox.window.window = sandbox.window;
vm.createContext(sandbox);
// the plugins register via window.taigaAuthPlugins; the core (first file) creates window.taigaAuth
for (const f of FILES) vm.runInContext(fs.readFileSync(f, "utf8").replace(/^\(function/m, "(function"), sandbox, { filename: f });

const R = sandbox.window.taigaAuth;
const de = (R && R._tr.de) || {};
const used = new Set();
const unescape = (s) => s.replace(/\\(['"\\])/g, "$1");
for (const f of FILES) {
  const src = fs.readFileSync(f, "utf8").replace(/\/\*[\s\S]*?\*\//g, "");  // without comments
  for (const re of [/taT\('((?:[^'\\]|\\.)*)'/g, /\b(?:R|ctx|P)\.t\("((?:[^"\\]|\\.)*)"/g, /ctx\.fail\("((?:[^"\\]|\\.)*)"/g]) {
    for (const m of src.matchAll(re)) used.add(unescape(m[1]));
  }
}
// constants passed through R.t / ctx.t / P.t (NO_METHOD, OIDC_ERRORS, STATES, MAILS, plugin names in the menu)
const missing = [...used].filter((t) => !de[t]);
for (const name of ["Security", "Access tokens", "Agents"]) if (!de[name]) missing.push(name);
const unused = Object.keys(de).filter((k) => !used.has(k));
console.log(`texts: ${used.size}, de: ${Object.keys(de).length}, not referenced literally: ${unused.length}`);
if (missing.length) {
  console.error("missing German translations:\n  " + missing.join("\n  "));
  process.exit(1);
}
console.log("ok");
