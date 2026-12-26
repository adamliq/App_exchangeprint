// catalogue.py in the browser: the detection catalogue, as exported from Python
// (generated/catalogue.json), with the word tables of the analyst and the kill chain.
import TABLE from "./generated/catalogue.json" with { type: "json" };

export const { churn: CHURN, techniques: TECHNIQUES, actions: ACTIONS, default_action: DEFAULT_ACTION, stages: STAGES, caveat: CAVEAT } = TABLE;
export const RULES = new Map(TABLE.rules.map((r) => [r.id, r]));

/** The catalogue ids of one signal kind (sorted); [] for an unknown kind */
export const signalIds = (kind) => (Object.hasOwn(TABLE.signals, kind) ? TABLE.signals[kind] : []);
