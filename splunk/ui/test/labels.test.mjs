// Every key the engine can emit has a label, and no wording claims what a message trace cannot show.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import * as L from "../src/ui/labels.js";
import { STAGE_TEXT, jobView, elapsedText } from "../src/ui/components/progress-text.js";

const root = new URL("..", import.meta.url).pathname;
const design = readFileSync(join(root, "../../DESIGN.md"), "utf8");
const report = JSON.parse(readFileSync(join(root, "test/fixtures/report.json"), "utf8"));

test("the signal kinds of DESIGN.md are all labelled, and no others", () => {
  const block = design.slice(design.indexOf("| kind | pillar |"), design.indexOf("Per-entity novelty"));
  const kinds = [...block.matchAll(/^\| ([a-z_, ]+) \| (?:structure|pace|novelty) \|/gm)].flatMap((m) => m[1].split(", "));
  assert.ok(kinds.length > 25, `parsed ${kinds.length} kinds`);
  assert.deepEqual(Object.keys(L.SIGNAL_LABEL).sort(), [...new Set(kinds)].sort());
});
test("stages, verdicts, outcomes and statuses of a report are labelled", () => {
  assert.equal(L.STAGES.length, 7);
  assert.deepEqual(Object.keys(L.STAGE_LABEL), L.STAGES);
  for (const a of report.anomalies) {
    assert.ok(L.VERDICT_LABEL[a.analysis.verdict]);
    assert.ok(L.OUTCOME_LABEL[a.outcome], a.outcome);
    assert.ok(L.TIMING_LABEL[a.timing], a.timing);
    assert.ok(L.SENDING_LABEL[a.sending.mode], a.sending.mode);
    for (const t of a.types) assert.ok(L.TYPE_LABEL[t]);
  }
  for (const s of Object.keys(report.status)) assert.ok(L.STATUS_LABEL[s], s);
});
test("every value that the engine's own tables and code can emit is labelled", () => {
  const json = (f) => JSON.parse(readFileSync(join(root, "src/engine/generated", f), "utf8"));
  assert.deepEqual(Object.keys(L.SIGNAL_LABEL).sort(), Object.keys(json("catalogue.json").signals).sort());
  assert.deepEqual(Object.keys(L.LURE_LABEL).sort(), Object.keys(json("tables.json").LURES).sort());
  const py = (f) => readFileSync(join(root, "../../exchangeprint", f), "utf8");
  const outcomes = [...py("sending.py").split("def outcome")[1].split("\ndef ")[0].matchAll(/return[^\n]*/g)].flatMap((m) => [...m[0].matchAll(/(?<!\()"([a-z_]+)"/g)].map((x) => x[1]));
  assert.deepEqual(outcomes.sort(), Object.keys(L.OUTCOME_LABEL).sort());
  const code = readdirSync(join(root, "../../exchangeprint")).filter((f) => f.endsWith(".py")).map(py).join("\n");
  const marks = new Set([...code.matchAll(/marks\["([a-z_]+)"\]/g)].map((m) => m[1]));
  assert.ok(marks.size >= 5);
  assert.deepEqual(Object.keys(L.MARK_LABEL).sort(), [...marks].sort());
});
test("a conflict is named by its signal, whichever severity 3 signal it is", () => {
  assert.equal(L.conflictLabel("full_chain"), "full kill chain");
  assert.equal(L.conflictLabel("delivered_after_block"), "delivered after a block");
  assert.equal(L.conflictLabel("vip_lookalike"), "VIP name at an external domain");
});
test("a campaign's size bucket is a range in KB", () => {
  assert.equal(L.signatureText("Z", "0"), "under 1 KB");
  assert.equal(L.signatureText("Z", "5"), "16 to under 32 KB");
  assert.equal(L.signatureText("R", "wrote_to_suspect"), "wrote to a suspect sender");
  assert.equal(L.signatureText("T", "5"), "5");
});
test("an unknown key is readable text, never empty and never a prototype member", () => {
  assert.equal(L.sigLabel("some_new_signal"), "Some new signal");
  assert.equal(L.sigLabel("constructor"), "Constructor");
  assert.equal(L.tokenText("sig:delivered_after_block:sender"), "signal: Delivered after a block (sender)");
  assert.equal(L.tokenText("tpl:your parcel # is: waiting"), "subject: your parcel # is: waiting");
  assert.equal(L.tokenText("odd"), "odd");
});
test("the progress stages of the engine have words", () => {
  const py = readFileSync(join(root, "../../exchangeprint/progress.py"), "utf8");
  const ids = [...py.slice(py.indexOf("STAGES")).matchAll(/^\s+\("([a-z]+)",/gm)].map((m) => m[1]);
  assert.ok(ids.length >= 10);
  for (const id of ids) assert.ok(STAGE_TEXT[id], id);
  assert.equal(elapsedText(125.9), "2:05");
  assert.deepEqual(jobView({ status: "running", ev: { stage: "fetch", done: 3, total: 12, rows: 45678 } }), { stage: "Fetching from Splunk", detail: "3 of 12 \u00b7 45,678 rows", pct: 25 });
  assert.equal(jobView({ status: "running", ev: { stage: "save", done: 0, total: null } }).pct, null);
});
test("the interface never claims what a message trace cannot show, and holds no web-log words", () => {
  const files = readdirSync(join(root, "src/ui"), { recursive: true }).filter((f) => /\.jsx?$/.test(f));
  assert.ok(files.length > 25);
  const claims = /\bwas opened\b|\bclicked\b|SPF failed|malicious attachment|credentials stolen|spoofing confirmed/i;
  const weblog = /webprint|\bwp-|user.agent|\bHTTP status\b|\bURI\b|web ?shell|\bc_ip\b|scanner tool/i;
  for (const f of files) {
    const text = readFileSync(join(root, "src/ui", f), "utf8");
    assert.doesNotMatch(text, claims, f);
    assert.doesNotMatch(text, weblog, f);
  }
});
test("changes, themes and links of section 17 are labelled, and none says that AI was used", () => {
  const src = readFileSync(join(root, "src/engine/wording.js"), "utf8");
  const themes = new Set([...src.split("const THEMES = {")[1].split("}")[0].matchAll(/: "([a-z]+)"/g)].map((m) => m[1]));
  assert.deepEqual(Object.keys(L.THEME_LABEL).filter(Boolean).sort(), [...themes].sort());
  assert.deepEqual(Object.keys(L.CHANGE_LABEL), JSON.parse(src.split("const CHANGES = ")[1].split(";")[0]));
  assert.deepEqual(Object.keys(L.LINK_LABEL).sort(), [...src.matchAll(/join\([^;]*"([a-z]+)"\)/g)].map((m) => m[1]).sort());
  assert.match(L.NOTE.wording, /AI involvement is unconfirmed/);
  const said = JSON.stringify([L.SIGNAL_LABEL, L.PARTIAL_LABEL, L.OVERSTATE_LABEL, L.WITHOUT_BASELINE_LABEL, L.THEME_LABEL, L.MARK_LABEL]);
  assert.doesNotMatch(said, /\bAI\b|generated by|written by a/);
});
