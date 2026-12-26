// The engine's public surface (DESIGN.md section 10): the functions of engine.py, with text chunks in
// place of paths. Each chunk is a self-contained text: CSV with its header row, NDJSON, or a JSON
// document. onProgress({stage, done, total}) is optional; stage ids as in exchangeprint/progress.py.
import * as engine from "./engine.js";
import { rowsFromText } from "./parser.js";

export { configFromDict, configToDict } from "./config.js";
export { State, tune } from "./engine.js";

/** {rows, stats}. As on the command line, input that is cut off is refused, never read in part. */
function read(chunks, config) {
  const stats = {};
  const rows = rowsFromText(chunks, config, stats);
  if (stats.truncated) throw new Error(`${stats.truncated} JSON file(s) end in the middle: the export is incomplete. Export again`);
  if (!rows.length) throw new Error("no message trace rows in the input");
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
