// The engine's public surface (DESIGN.md section 10): the functions of engine.py, with text chunks in
// place of paths. Each chunk is a self-contained text: CSV with its header row, NDJSON, or a JSON
// document. onProgress({stage, done, total}) is optional; stage ids as in exchangeprint/progress.py.
import * as engine from "./engine.js";
import { rowsFromText } from "./parser.js";

export { configFromDict, configToDict } from "./config.js";
export { State, tune } from "./engine.js";
export { NoTargetMail, Target, TargetError, parseTargets, splitItems } from "./target.js";

/** {rows, stats}. As on the command line, input that is cut off is refused, never read in part. */
function read(chunks, config, target = null) {
  const stats = {};
  const rows = rowsFromText(chunks, config, stats, target);
  if (stats.truncated) throw new Error(`${stats.truncated} JSON file(s) end in the middle: the export is incomplete. Export again`);
  if (!rows.length && !target) throw new Error("no message trace rows in the input");
  return { rows, stats };
}

/** The baseline of these rows as a State; an existing `state` is extended in place */
export function buildBaseline(chunks, config, state = null, onProgress = null) {
  return engine.buildBaseline(read(chunks, state ? state.config : config).rows, config, state, onProgress);
}

/** The report on a live window. The state changes only with `learn`. */
export function detect(chunks, state, learn = false, allow = null, onProgress = null) {
  const { rows, stats } = read(chunks, state.config);
  return engine.detect(rows, state, { learn, allow, stats, onProgress });
}

/**
 * The report on the mail of one source address or range (DESIGN.md section 16). `target`: a Target.
 * `state`: the baseline, never changed; or null for none: then `config` holds the settings. Throws
 * NoTargetMail (detail: the target block) when the input holds no usable mail of the target.
 */
export function detectTarget(chunks, target, { state = null, config = null, allow = null, onProgress = null } = {}) {
  const against = state ?? new engine.State(config);
  const { rows, stats } = read(chunks, against.config, target);
  return engine.detect(rows, against, { allow, stats, onProgress, target, baseline: state !== null });
}
