// The seam between the worker and the engine: the only module here that imports
// ../engine/index.js. It needs these exports (DESIGN.md section 10, text chunks in place of paths;
// each chunk is a self-contained text: CSV with its header row, NDJSON, or a JSON document):
//
//   configFromDict(dict) → config object (throws an Error naming a bad key); configToDict(config) → dict
//   buildBaseline(chunks, config, state = null, onProgress?) → State
//   tune(state, apply = false) → dict
//   detect(chunks, state, learn = false, allow = null, onProgress?) → report
//     onProgress({stage, done, total}) is optional to call; stage ids as in exchangeprint/progress.py
//   Target.parse(textOrItems, window, prefiltered) → Target; detectTarget(chunks, target, {state, config, allow,
//     onProgress}) → report: the mail of one source address (section 16). It never changes the state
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

export const parseTarget = (ips, window, prefiltered) => engine.Target.parse(ips, window, prefiltered);
/** state: the baseline to compare with, or null for none: then config holds the settings */
export const detectTarget = (chunks, target, { state = null, config = null, allow = null, onProgress } = {}) =>
  engine.detectTarget(chunks, target, { state, config: state ? null : checked(config), allow, onProgress });

export const stateToText = (state) => state.toJSON();
export const stateFromText = (text) => engine.State.fromJSON(text);
export const copyState = (state) => stateFromText(stateToText(state));
export const stateConfig = (state) => engine.configToDict(state.config);

/** Settings that shape what a baseline learns: which mail is inbound, and what a subject looks like. */
export const BASELINE_KEYS = ["own_domains", "subject_mode"];
const sameSet = (a, b) => a.length > 0 && a.length === b.length && new Set([...a, ...b]).size === a.length;

/**
 * The same baseline judged with another configuration. BASELINE_KEYS stay as the baseline was built,
 * since a live window read in another way could not be compared with it; the page compares them with
 * the configuration (`built_with`) and asks for a new baseline. Own domains that are exactly those
 * the baseline uses confirm them, which needs no new one.
 */
export function withConfig(state, dict) {
  const { subject_mode, own_domains: built } = stateConfig(state), given = checkConfig(dict).own_domains;
  const confirmed = sameSet(given, state.own_domains.domains);
  if (confirmed) state.own_domains = { ...state.own_domains, source: "configured" };
  state.config = checked({ ...dict, subject_mode, own_domains: confirmed ? given : built });
  return state;
}

/** What the Data tab shows about a baseline: {sessions, from, to, days, own_domains, thresholds, built_with}. */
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
    built_with: Object.fromEntries(BASELINE_KEYS.map((k) => [k, s.config?.[k] ?? null])),
  };
}
