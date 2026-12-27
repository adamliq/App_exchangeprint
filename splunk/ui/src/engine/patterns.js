// patterns.py in the browser (DESIGN.md section 8): the known-pattern matcher.
//
//   rule = max(0, S - A) / T
//   S = 1 + the weights of the supporting predicates that hold (+1 when the timing matches)
//   T = 1 + the weights of all supporting predicates (+1 when a timing is declared)
//   A = the weights of the counter-predicates that hold
//
// The definitions are the exported JSON (library.js); a predicate leaves out its defaults
// (op ">=", value 1, weight 1).
import { signalIds } from "./catalogue.js";
import TABLE from "./generated/library.json" with { type: "json" };
import { whole } from "./jsonio.js";
import { pyRound, round6 } from "./pyfmt.js";
import { sortedBy } from "./pystr.js";
import { PAST_SIGNALS } from "./target.js";

export const FAMILIES = TABLE.families;
export const CONFIDENCES = TABLE.confidences;
export const FEATURES = TABLE.features;
export const MIN_SCORE = TABLE.min_score;          // weaker matches are not listed
export const TOP_K = TABLE.top_k;
export const OBS_NET = "net", OBS_SUBJECT = "subject";
// the evidence that a feature or signal needs: "what arg" -> OBS_*
const NEEDS = new Map(TABLE.needs.map(([what, arg, need]) => [`${what} ${arg}`, need]));

const valueOf = (p) => p.value ?? 1;
const weightOf = (p) => p.weight ?? 1;

/** What the matcher sees of a session: {kind, feats, sigs {kind: severity}, tags Set("kind:tag"),
 * timing, obs Set(OBS_*)}. `tpl_variety`: known subject templates per earlier session. A feature is null when a run
 * without a baseline does not know it. */
export function buildView(agg, fp, profiles) {
  const p = profiles.get(agg.entity);
  const known = { ...fp.features, tpl_variety: fp.features.history === null ? null : p?.sessions ? round6(p.sets.tpls.size / p.sessions) : 0 };
  const obs = new Set();
  if (agg.n_nets) obs.add(OBS_NET);
  if (agg.tpls.size || agg.lures.size) obs.add(OBS_SUBJECT);
  return { kind: agg.kind, feats: Object.fromEntries(FEATURES.map((k) => [k, known[k]])),
    sigs: Object.fromEntries(fp.signals.map((s) => [s.kind, s.severity])),
    tags: new Set(fp.signals.flatMap((s) => s.tags.map((t) => `${s.kind}:${t}`))), timing: fp.timing, obs };
}

/** [holds, observed value] of one predicate */
function test(p, v) {
  const value = valueOf(p);
  if (p.what === "f") {
    const x = v.feats[p.arg], op = p.op ?? ">=";
    if (x === null) return [false, 0];
    return [op === ">=" ? x >= value : op === "<=" ? x <= value : x === value, x];
  }
  if (p.what === "sig") {
    for (const a of p.arg.split("|")) {
      const s = v.sigs[a.split(":", 1)[0]] ?? 0;
      if (s >= Math.max(1, value) && (!a.includes(":") || v.tags.has(a))) return [true, s];
    }
    return [false, 0];
  }
  if (p.what === "kind") return [p.arg.split("|").includes(v.kind), 0];
  return [v.timing === p.arg, 0];
}

const isCold = (v) => v.feats.history === null;

function textOf(p, x, v) {
  if (p.text) return ((isCold(v) && TABLE.cold_text[p.text]) || p.text).replaceAll("{v:.0f}", whole(x)).replaceAll("{v:.0%}", `${whole(x * 100)}%`);
  return p.what === "f" ? `${p.arg} ${p.op ?? ">="} ${valueOf(p)}` : p.arg.replaceAll("_", " ");
}

/** It asks about the past in a run without a baseline: the predicate is left out altogether */
const unknown = (p, v) => (p.what === "sig" ? isCold(v) && p.arg.split("|").every((a) => PAST_SIGNALS.includes(a.split(":", 1)[0])) : p.what === "f" && v.feats[p.arg] === null);

const observable = (p, v) => p.arg.split("|").some((a) => {
  const need = NEEDS.get(`${p.what} ${a.split(":", 1)[0]}`);
  return need === undefined || v.obs.has(need);
});

/** {score, coverage, because, against, missing}, or null when the pattern does not apply */
export function evaluate(d, v) {
  if (!d.kinds.includes(v.kind)) return null;
  const because = [];
  for (const p of d.require) {
    const [ok, x] = test(p, v);
    if (!ok) return null;
    because.push([100, textOf(p, x, v)]);
  }
  if (d.any_of.length) {
    const p = d.any_of.find((q) => test(q, v)[0]);
    if (!p) return null;
    because.push([99, textOf(p, test(p, v)[1], v)]);
  }
  let seen = 0, total = 0;
  for (const p of [...d.require, ...d.any_of, ...d.support]) {
    if (unknown(p, v)) continue;
    total += weightOf(p);
    if (observable(p, v)) seen += weightOf(p);
  }
  let s = 1, t = 1;
  const missing = [];
  for (const p of sortedBy(d.support, (q) => -weightOf(q))) {
    const [ok, x] = test(p, v);
    t += unknown(p, v) ? 0 : weightOf(p);
    if (ok) {
      s += weightOf(p);
      because.push([weightOf(p), textOf(p, x, v)]);
    } else if (!unknown(p, v) && observable(p, v) && missing.length < 3) missing.push((p.what === "f" ? "not " : "no ") + textOf(p, x, v));
  }
  if (d.timing !== "any") {
    t += 1;
    if (v.timing === d.timing) {
      s += 1;
      because.push([0.5, `${v.timing} timing`]);
    }
  }
  let a = 0;
  const against = [];
  for (const p of d.against) {
    const [ok, x] = test(p, v);
    if (ok) {
      a += weightOf(p);
      against.push(textOf(p, x, v));
    }
  }
  return { score: pyRound(Math.max(0, s - a) / t, 3), coverage: pyRound(seen / total, 3),
    because: sortedBy(because, (b) => -b[0]).slice(0, 6).map((b) => b[1]), against, missing };
}

/** The catalogue ids of a match. A pattern that asks for little more than one of several signals, and whose
 * ids are theirs, brings only those of the signals that are there: the others say what was not seen. */
function idsOf(d, v) {
  const either = d.any_of.filter((p) => p.what === "sig").flatMap((p) => p.arg.split("|").map((a) => a.split(":")[0]));
  const all = new Set(either.flatMap(signalIds));
  if (d.require.length > 1 || !d.catalogue.every((i) => all.has(i))) return d.catalogue;
  const there = new Set(either.filter((k) => Object.hasOwn(v.sigs, k)).flatMap(signalIds));
  return d.catalogue.filter((i) => there.has(i));
}

/** The best TOP_K matches with score >= MIN_SCORE by (-score, family, id); every applicable
 * pattern with keepAll */
export function match(defs, v, keepAll = false) {
  let res = [];
  for (const d of defs) {
    const r = evaluate(d, v);
    if (r !== null && (keepAll || r.score >= MIN_SCORE)) res.push([d, r]);
  }
  res = sortedBy(res, ([d, r]) => [-r.score, FAMILIES.indexOf(d.family), d.id]);
  const best = new Map();                  // family -> score
  for (const [d, r] of res) best.set(d.family, Math.max(best.get(d.family) ?? 0, r.score));
  return (keepAll ? res : res.slice(0, TOP_K)).map(([d, r]) => {
    const margin = pyRound(r.score - Math.max(0, ...[...best].filter(([f]) => f !== d.family).map(([, s]) => s)), 3);
    let confidence = "low";
    if (r.score >= 0.75 && r.coverage >= 0.8 && margin >= 0.1) confidence = "high";
    else if (r.score >= 0.6 && r.coverage >= 0.5) confidence = "medium";
    if (CONFIDENCES.indexOf(confidence) > CONFIDENCES.indexOf(d.max_confidence)) confidence = d.max_confidence;
    return { id: d.id, name: d.name, family: d.family, score: r.score, confidence, coverage: r.coverage, margin,
      because: r.because, against: r.against, missing: r.missing, mitre: d.mitre, catalogue: idsOf(d, v) };
  });
}
