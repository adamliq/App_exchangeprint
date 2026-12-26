// The seam between the worker and the engine: the only module here that imports
// ../engine/index.js. It needs these exports (DESIGN.md section 10, text chunks in place of paths;
// each chunk is a self-contained text: CSV with its header row, NDJSON, or a JSON document):
//
//   configFromDict(dict) → config object (throws an Error naming a bad key); configToDict(config) → dict
//   buildBaseline(chunks, config, state = null, onProgress?) → State
//   tune(state, apply = false) → dict
//   detect(chunks, state, learn = false, allow = null, onProgress?) → report
//     onProgress({stage, done, total}) is optional to call; stage ids as in exchangeprint/progress.py
//   State.fromJSON(text), state.toJSON() → text; state.config
//
// Each may also be async. A state is treated as a value: it is copied before anything may change it.
import * as engine from "../engine/index.js";

const checked = (dict) => engine.configFromDict(dict);

export const defaultConfig = () => engine.configToDict(checked({}));
export const checkConfig = (dict) => engine.configToDict(checked(dict));

export const buildBaseline = (chunks, config, state, { onProgress } = {}) =>
  engine.buildBaseline(chunks, checked(config), state, onProgress);
export const tune = (state, apply) => engine.tune(state, apply);
export const detect = (chunks, state, { learn = false, allow = null, onProgress } = {}) =>
  engine.detect(chunks, state, learn, allow, onProgress);

export const stateToText = (state) => state.toJSON();
export const stateFromText = (text) => engine.State.fromJSON(text);
export const copyState = (state) => stateFromText(stateToText(state));
export const stateConfig = (state) => engine.configToDict(state.config);

/** The same baseline judged with another configuration. */
export function withConfig(state, dict) {
  state.config = checked(dict);
  return state;
}

/** What the Data tab shows about a baseline: {sessions, from, to, days, own_domains, thresholds}. */
export function stateSummary(state) {
  const s = JSON.parse(stateToText(state));
  const starts = (s.vectors || []).map((v) => v[2]);
  const win = Array.isArray(s.window) ? { start: s.window[0], end: s.window[1] } : s.window || {};
  const span = (f, init) => (starts.length ? starts.reduce((a, b) => f(a, b), init) : null);
  return {
    sessions: starts.length,
    from: win.start ?? span(Math.min, Infinity),
    to: win.end ?? span(Math.max, -Infinity),
    days: Array.isArray(s.days) ? s.days.length : Object.keys(s.days || {}).length,
    own_domains: s.own_domains ?? null,
    thresholds: { outlier: s.config?.outlier_threshold ?? null, cluster: s.config?.cluster_threshold ?? null },
  };
}
