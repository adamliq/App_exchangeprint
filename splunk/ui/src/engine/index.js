// Placeholder for the engine's public surface (DESIGN.md section 10), so that the worker bundle
// builds before the engine lands; the engine's index.js replaces this file. The signatures are the
// ones src/worker/engine.js calls.
const missing = () => { throw new Error("the browser engine is not in this build"); };

export const configFromDict = (dict) => ({ ...dict });
export const configToDict = (config) => ({ ...config });
export const buildBaseline = (chunks, config, state = null, onProgress) => missing(chunks, config, state, onProgress);
export const tune = (state, apply = false) => missing(state, apply);
export const detect = (chunks, state, learn = false, allow = null, onProgress) => missing(chunks, state, learn, allow, onProgress);

export class State {
  static fromJSON() { return missing(); }
}
