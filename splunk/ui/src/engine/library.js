// library.py in the browser: the pattern library, as exported from Python (generated/library.json).
import TABLE from "./generated/library.json" with { type: "json" };

export const LIBRARY = TABLE.patterns;
/** patterns.library_version(LIBRARY) */
export const LIBRARY_VERSION = TABLE.version;
/** id -> the highest confidence that the pattern can have */
export const MAX_CONFIDENCE = new Map(LIBRARY.map((d) => [d.id, d.max_confidence]));

/** A technique of the library or the analyst, by its ATT&CK id ("T1566" -> "T1566 Phishing") */
const byId = new Map(LIBRARY.flatMap((d) => d.mitre).map((t) => [t.split(" ")[0], t]));
export const technique = (id) => {
  if (!byId.has(id)) throw new Error(`unknown technique ${id}`);
  return byId.get(id);
};
