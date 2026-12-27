#!/usr/bin/env node
// The JavaScript side of the parity test (tests/test_js_parity.py): runs the browser engine over the
// cases the test describes and writes what every step gave.
//
//   node tools/parity_dump.mjs CASES.json OUT
//
// CASES.json is a list of cases. Each names its input by file (.gz too), read and cut into chunks as
// the app does it, or, with "raw": true, handed to the engine as one text per file whatever it holds:
//   {name, config: {}, baseline: [files], append: [files]?, live: [files], next: [files]?,
//    allow: [entries]?, state: file?, raw: bool?, targets: {name: {ips: [text], window?, prefiltered?, live?: [files]}}?}
// `state` is a state file that Python wrote after its `tune` step; it takes the place of baseline,
// append and tune. OUT/<name>.json receives {step: text}, in this order:
//   state, append       the state after the baseline, and after more rows
//   tune, tuned         tune --apply: its result, and the state (as written, not canonical)
//   report              detect
//   learned, after      detect --learn with the allow-list, and the state after it (as written)
//   target:N, cold:N    detect of the target N with the baseline, and without one (settings: those of the state, own
//                       domains as in `config`), before anything is learned. An error here is only that step's text
//   next                detect over `next` with that state, written and read again
// A step that fails is "ERR " and the message, and ends the case. OUT/times.json: {name: {step: ms}}.
import fs from "node:fs";
import path from "node:path";
import { filesToChunks, readText } from "../src/ingest/files.js";
import { State, Target, buildBaseline, configFromDict, configToDict, detect, detectTarget, tune } from "../src/engine/index.js";
import { canonical } from "../src/engine/jsonio.js";

const [casesFile, out] = process.argv.slice(2);
if (!out) { console.error("usage: node tools/parity_dump.mjs CASES.json OUT"); process.exit(64); }

async function chunks(files, raw) {
  const list = files.map((f) => ({ name: path.basename(f), data: fs.readFileSync(f) }));
  if (!raw) return (await filesToChunks(list)).chunks;
  return Promise.all(list.map((f) => readText(f.data)));
}

async function run(c) {
  const got = {}, times = {};
  const step = (name, f) => {
    const t = performance.now(), x = f();
    times[name] = Math.round(performance.now() - t);
    return x;
  };
  try {
    let state;
    if (c.state) {
      state = State.fromJSON(await readText(fs.readFileSync(c.state)));
    } else {
      const base = await chunks(c.baseline, c.raw);
      state = step("state", () => buildBaseline(base, configFromDict(c.config)));
      got.state = canonical(JSON.parse(state.toJSON()));
      if (c.append) {
        const more = await chunks(c.append, c.raw);
        step("append", () => buildBaseline(more, state.config, state));
        got.append = canonical(JSON.parse(state.toJSON()));
      }
      got.tune = canonical(step("tune", () => tune(state, true)));
      got.tuned = state.toJSON();
    }
    const live = await chunks(c.live, c.raw);
    got.report = canonical(step("report", () => detect(live, state)));
    for (const [name, t] of Object.entries(c.targets ?? {})) {
      const rows = t.live ? await chunks(t.live, c.raw) : live;
      const config = configFromDict({ ...configToDict(state.config), own_domains: c.config.own_domains ?? [] });
      for (const [kind, opts] of [["target", { state }], ["cold", { config }]]) {
        got[`${kind}:${name}`] = step(`${kind}:${name}`, () => {
          try {
            return canonical(detectTarget(rows, Target.parse(t.ips, t.window ?? null, !!t.prefiltered), { ...opts, allow: c.allow ?? null }));
          } catch (e) {
            if (!["NoTargetMail", "TargetError"].includes(e.name)) throw e;
            return `ERR ${e.message}`;
          }
        });
      }
    }
    got.learned = canonical(step("learned", () => detect(live, state, true, c.allow ?? null)));
    got.after = state.toJSON();
    if (c.next) {
      const next = await chunks(c.next, c.raw);
      state = State.fromJSON(got.after);
      got.next = canonical(step("next", () => detect(next, state)));
    }
  } catch (e) {
    got.error = `ERR ${e.message}`;
    if (e instanceof TypeError || e instanceof ReferenceError || e instanceof RangeError) got.error += `\n${e.stack}`;
  }
  return [got, times];
}

fs.mkdirSync(out, { recursive: true });
const times = {};
for (const c of JSON.parse(fs.readFileSync(casesFile, "utf8"))) {
  const [got, ms] = await run(c);
  times[c.name] = ms;
  fs.writeFileSync(path.join(out, `${c.name}.json`), JSON.stringify(got));
}
fs.writeFileSync(path.join(out, "times.json"), JSON.stringify(times, null, 1) + "\n");
