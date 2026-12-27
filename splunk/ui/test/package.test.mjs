// The build and the Splunk package: the bundles are free of dynamic code and remote loads, the
// .spl is byte-for-byte reproducible, and tools/check_package.mjs catches the problems AppInspect
// would (planted here on purpose).
import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

import { APP, checkVersions, collect, makeSpl, parseConf, readSpl } from "../package.mjs";
import { checkPackage, summarise } from "../tools/check_package.mjs";
import { nextVersion, setConf } from "../tools/bump_version.mjs";
import { badWorkers, forbiddenIn, ipInRanges, joinContinuations, strayIps, urlHosts } from "../tools/rules.mjs";

const UI = join(dirname(fileURLToPath(import.meta.url)), "..");
const APP_DIR = join(UI, "..", "app", APP);
const PAGES = join(APP_DIR, "appserver", "static", "pages");
const node = (args, env = {}) => execFileSync(process.execPath, args, { cwd: UI, encoding: "utf8", env: { ...process.env, ...env } });
const tmp = (t) => { const d = mkdtempSync(join(tmpdir(), "xp-pkg-")); t.after(() => rmSync(d, { recursive: true, force: true })); return d; };

test.before(() => node(["build.mjs"]));

test("forbidden-code rules catch planted samples and pass clean code", () => {
  const bad = {
    "eval()": "x = eval(src)",
    "new Function": "f = new Function('a', 'return a')",
    "string timer": "setTimeout(\"alert(1)\", 5)",
    "document.write": "document.write('<p>')",
    "blob: URL literal": "u = 'blob:https://x/1'",
    importScripts: "importScripts('a.js')",
    "remote import()": "import('https://cdn.example.com/x.js')",
    "external fetch": "fetch('https://cdn.example.com/a')",
    "service worker": "navigator.serviceWorker.register('/sw.js')",
  };
  for (const [name, code] of Object.entries(bad)) assert.ok(forbiddenIn(code).some((h) => h.startsWith(name)), name);
  // an esbuild line break (backslash-newline) inside a string must not hide a hit
  assert.equal(forbiddenIn("u = 'blo\\\nb:https://x/1'").length, 1);
  assert.equal(joinContinuations('"mod\\\nule"'), '"module"');
  for (const ok of ["obj.eval(x)", "retrieval(x)", "fetch('./data.json')", "setTimeout(fn, 5)", "fetch(`${base}x`)"]) assert.deepEqual(forbiddenIn(ok), [], ok);
});

test("only the app's own module worker may be started; IP and host rules", () => {
  assert.deepEqual(badWorkers('new Worker(`${base}engine.worker.mjs`, {type: "module", name: "engine"})'), []);
  assert.equal(badWorkers("new Worker(url)").length, 1);
  assert.equal(badWorkers('new Worker(`${base}engine.worker.mjs`)').length, 1, "classic workers are refused");
  assert.equal(ipInRanges("203.0.113.150"), true);
  assert.equal(ipInRanges("40.92.18.55"), true, "Exchange Online range");
  assert.equal(ipInRanges("172.32.0.1"), false);
  assert.deepEqual(strayIps("a 198.51.100.7 b 8.8.4.4 c 1.2.3"), ["8.8.4.4"]);
  assert.deepEqual([...urlHosts("x='https://cdn.example.com/a.js'")], ["cdn.example.com"]);
});

test("versions agree; a bump keeps them so", () => {
  const conf = readFileSync(join(APP_DIR, "default", "app.conf"), "utf8");
  const pkg = JSON.parse(readFileSync(join(UI, "package.json"), "utf8"));
  assert.deepEqual(checkVersions(conf, pkg.version).errors, []);
  assert.ok(checkVersions(conf, "9.9.9").errors.length);
  const { version, build } = nextVersion(pkg.version, "minor");
  assert.deepEqual(checkVersions(setConf(conf, version, build), version).errors, []);
  assert.throws(() => nextVersion("0.2.0", "0.1.9"), /not higher/);
});

test("the bundles are ASCII, free of forbidden code, and every bundled package has a notice", () => {
  for (const f of ["exchangeprint.js", "engine.host.mjs", "engine.worker.mjs"]) {
    const text = readFileSync(join(PAGES, f), "utf8");
    assert.deepEqual([forbiddenIn(text), badWorkers(text), strayIps(joinContinuations(text))], [[], [], []], f);
    assert.ok(/^[\x09\x0a\x0d\x20-\x7e]*$/.test(text), `${f} is ASCII`);
    assert.ok(!/WebAssembly\./.test(text), `${f} has no WebAssembly`);
  }
  const { packages } = JSON.parse(readFileSync(join(UI, "..", "dist", "bundle-packages.json"), "utf8"));
  const deps = Object.keys(JSON.parse(readFileSync(join(UI, "package.json"), "utf8")).dependencies);
  assert.deepEqual(deps.filter((d) => !packages.includes(d)), [], "every dependency is used");
  const notices = readFileSync(join(APP_DIR, "THIRD-PARTY-NOTICES.txt"), "utf8");
  for (const p of packages) assert.ok(notices.includes(`\n${p} `), p);
});

test("the .spl is reproducible and passes check_package", (t) => {
  const [a, b] = [tmp(t), tmp(t)];
  for (const d of [a, b]) node(["package.mjs", "--out", d], { SOURCE_DATE_EPOCH: "1765000000" });
  const name = `${APP}-${JSON.parse(readFileSync(join(UI, "package.json"), "utf8")).version}.spl`;
  const spl = readFileSync(join(a, name));
  assert.ok(spl.equals(readFileSync(join(b, name))));
  for (const e of readSpl(spl)) assert.deepEqual([e.uid, e.gid, e.mtime, e.mode], [0, 0, 1765000000, e.type === "5" ? 0o755 : 0o644], e.path);
  assert.deepEqual(checkPackage(join(a, name)).filter((r) => r.status === "FAIL"), []);
});

test("check_package catches planted problems", (t) => {
  const dir = tmp(t);
  const { entries } = collect(APP_DIR);
  const failures = (change) => {
    const files = new Map(entries.map((e) => [e.path, e]));
    change((path, text) => files.set(`${APP}/${path}`, { path: `${APP}/${path}`, dir: false, data: Buffer.from(text) }),
      (path) => files.get(`${APP}/${path}`).data.toString("utf8"), (path) => files.delete(`${APP}/${path}`));
    const file = join(dir, "x.spl");
    writeFileSync(file, makeSpl([...files.values()].sort((x, y) => (x.path < y.path ? -1 : 1))).spl);
    const results = checkPackage(file);
    assert.equal(summarise(results).fail > 0, results.some((r) => r.status === "FAIL"));
    return results.filter((r) => r.status === "FAIL").map((r) => r.check).join("\n");
  };
  assert.equal(failures(() => {}), "");
  const host = "appserver/static/pages/engine.host.mjs";
  assert.match(failures((put) => put("bin/run.py", "print(1)")), /no bin\/.*\n?/);
  assert.match(failures((put) => put("default/savedsearches.conf", "[x]\nsearch = y\n")), /only app\.conf, macros\.conf/);
  assert.match(failures((put, get) => put(host, get(host) + "\neval(x)")), /no eval/);
  assert.match(failures((put, get) => put(host, get(host) + "\nx='https://cdn.example.com/a'")), /no external host names/);
  assert.match(failures((put, get) => put(host, get(host) + "\nx='8.8.8.8'")), /IP literals/);
  assert.match(failures((put, get) => put(host, get(host) + "\nWebAssembly.compile(x)")), /no WebAssembly/);
  assert.match(failures((put, get) => put("default/macros.conf", get("default/macros.conf").replace("[exchangeprint_rows]", "[rows]"))), /namespaced[^]*macros the page calls/);
  assert.match(failures((put, get) => put("metadata/default.meta", get("metadata/default.meta").replace("export = none", "export = system"))), /exports nothing system-wide/);
  assert.match(failures((put, get, drop) => drop("LICENSE")), /LICENSE/);
});

test("the conf files: macros the page calls, readable by all, writable by admins, not exported", () => {
  const macros = parseConf(readFileSync(join(APP_DIR, "default", "macros.conf"), "utf8"));
  const meta = parseConf(readFileSync(join(APP_DIR, "metadata", "default.meta"), "utf8"));
  assert.deepEqual(Object.keys(meta).filter(Boolean).sort(), Object.keys(macros).map((m) => `macros/${m}`).sort());
  for (const kv of Object.values(meta)) assert.deepEqual(kv, { access: "read : [ * ], write : [ admin, sc_admin ]", export: "none" });
  const rows = macros.exchangeprint_rows.definition;
  assert.match(rows, /table received time org messageid traceid sender recipient subject status fromip toip size/);
  assert.match(rows, /append \[\| makeresults \| eval received="~end"/);
  for (const k of ["RecipientAddress", "recipientAddress", "receivedDateTime", "MessageTraceId", '"id"']) assert.ok(rows.includes(k), k);
  for (const k of ["StartDate", "EndDate", '"Index"']) assert.ok(!rows.includes(k), k);
});
