// analyst.py in the browser (DESIGN.md section 8): heuristic triage of an anomaly. Risk 0-10,
// verdict, reasons, ATT&CK techniques and what to do next; pure functions of the anomaly's report
// form.
//
// The risk is a plain sum of named factors. A cap is itself a (negative) factor, so the factors
// always add up to the score.
import { ACTIONS, CHURN, DEFAULT_ACTION, TECHNIQUES, signalIds } from "./catalogue.js";
import { LATE_STAGES, isWide } from "./campaigns.js";
import { fixed2 } from "./jsonio.js";
import { technique } from "./library.js";
import { cmpStr, sorted, sortedBy } from "./pystr.js";

export const VERDICTS = ["benign", "suspicious", "likely_malicious"];
const TYPE_ORDER = ["CAMPAIGN", "CLUSTER", "OUTLIER", "PATTERN"];
const CAP_CHURN = 2, CAP_BENIGN = 4, CAP_ABUSE = 6, CAP_BLOCKED = 6, CAP_ROLLOUT = 6, CAP_SUPPRESSED = 2;
const ADAPTIVE = "adaptive_phish";          // never of high confidence
const PACE = ["recipient_fanout", "message_burst", "volume_spike"];         // one rush of mail, seen three ways
// What a service that the organisation has just introduced does not show.
const NOT_ROLLOUT = ["threat_list", "lookalike_domain", "brand_lookalike", "vip_lookalike", "blocked_mail",
  "delivered_after_block", "distributed_template", "recipient_harvest", "thread_claim", "adaptive_retry"];
const LURES = ["credential_lure", "payment_lure", "document_lure"];
const T1566 = technique("T1566"), T1657 = technique("T1657"), T1078 = technique("T1078.004"), T1586 = technique("T1586.002");
const MAX_ACTIONS = 5;

export const verdictOf = (risk) => VERDICTS[risk >= 7 ? 2 : risk >= 3 ? 1 : 0];

/** A signal of everyday change: on its own no reason to look at a session */
export const isChurn = (kind, severity) => Object.hasOwn(CHURN, kind) && (severity === 1 || !CHURN[kind]);

const isLate = (s) => s === "engagement" || LATE_STAGES.includes(s);
const total = (factors) => factors.reduce((n, [x]) => n + x, 0);
const share = (x) => fixed2(Math.max(0, x));

/** [[score_modifier, explanation]]. `campaign` is the stored form of the anomaly's campaign, `chain`
 * its kill chain. */
function factorsOf(a, campaign, chain) {
  const { signals, cluster, outcome } = a;
  const kinds = new Set(signals.map((s) => s.kind));
  const skip = new Set(["new_sender"]);
  if (kinds.has("own_domain_spoof")) skip.add("novel_source_net");         // the same new network: counted once
  signals.filter((s) => s.kind === "adaptive_retry" || s.kind === "delivered_after_block")
    .sort((x, y) => y.severity - x.severity || cmpStr(x.kind, y.kind)).slice(1).forEach((s) => skip.add(s.kind));     // the same blocks: the stronger one counts
  signals.filter((s) => PACE.includes(s.kind)).slice(1).forEach((s) => skip.add(s.kind));    // strongest first
  const f = signals.filter((s) => !skip.has(s.kind)).map((s) => [s.severity, s.text]);
  if (cluster) {
    f.push([2, `Near-identical behaviour from ${cluster.cluster_keys} senders (similarity ${share(cluster.min_similarity)} to ${share(cluster.max_similarity)})`]);
  }
  if (a.nn_score !== null && a.nn_score < 0.5) f.push([1, `Little resemblance to any baseline session (${share(a.nn_score)})`]);
  const top = a.matched_patterns[0] ?? null;
  const attack = top?.family === "attack", sure = top?.confidence === "high";
  const known = a.matched_patterns.find((m) => m.id !== ADAPTIVE);         // that one hides no better known one
  if (known?.family === "attack" && known.confidence === "high") f.push([1, `Matches the known pattern '${known.name}' (score ${fixed2(known.score)}, high confidence)`]);
  if (attack && ["delivered", "partly_delivered"].includes(outcome)) f.push([1, "At least part of the mail was delivered (it may be in Junk)"]);
  const stages = chain ? chain.stages.map((s) => s.stage) : [];
  const late = stages.filter(isLate);
  if (campaign) {
    if (isWide(campaign) && !(cluster && campaign.days.length < 2)) {      // not twice
      f.push([1, `Part of campaign ${campaign.id}: ${campaign.days.length} day(s), ${campaign.cluster_keys.length} distinct source(s)`]);
    }
    if (chain?.full_chain) f.push([3, "The campaign runs from delivery through a reply to misuse of a mailbox (inferred)"]);
    else if (late.length && campaign.sessions > 1) {                       // alone, it would only repeat its own signals
      f.push([2, `The campaign reached: ${late.join(", ").replaceAll("_", " ")} (inferred)`]);
    }
  }
  const caps = [];
  if (a.suppressed) caps.push([CAP_SUPPRESSED, `Suppressed: ${a.suppressed}`]);
  if (signals.length && signals.every((s) => isChurn(s.kind, s.severity))) {
    caps.push([CAP_CHURN, "Only new or irregular behaviour: everyday change"]);
  }
  if (top?.family === "benign" && sure && !signals.some((s) => s.severity >= 3)) {
    caps.push([CAP_BENIGN, `Matches the benign pattern '${top.name}' with high confidence and has no strong signal`]);
  }
  if (top?.family === "abuse" && sure) caps.push([CAP_ABUSE, `Matches '${top.name}' with high confidence: a nuisance rather than an attack`]);
  if (outcome === "blocked") caps.push([CAP_BLOCKED, "Nothing was delivered: every row was filtered, quarantined or failed"]);
  let raw = total(f);
  if (!a.own && !a.features.established && outcome === "delivered" && !NOT_ROLLOUT.some((k) => kinds.has(k)) && !chain?.full_chain && !late.length) {
    if (kinds.has("recipient_fanout") && !cluster) {
      caps.push([CAP_ROLLOUT, "One sender, delivered in full, nothing imitated: a newly introduced service looks the same"]);
    } else if (kinds.has("polymorphic_lure") && (!cluster || cluster.cluster_keys <= a.marks.varied.domains)) {
      // the signal and its pattern may lift nothing above the cap; what is above it without them stays
      const lift = signals.find((s) => s.kind === "polymorphic_lure").severity
        + (a.matched_patterns.filter((m) => m.family === "attack").map((m) => m.id).join() === ADAPTIVE);
      caps.push([Math.max(CAP_ROLLOUT, raw - lift), "Many wordings, delivered in full, nothing blocked or imitated: an honest new service, or its customers, look the same"]);
    }
  }
  if (caps.length) {
    const [cap, why] = sortedBy(caps, (c) => c)[0];
    if (raw > cap) {
      f.push([cap - raw, why]);
      raw = cap;
    }
  }
  if (raw > 10) f.push([10 - raw, "The scale ends at 10"]);
  return f;
}

/** ATT&CK techniques of the signals, the attack matches and the kill-chain stages, by id */
function techniquesOf(a, chain) {
  const out = new Set();
  for (const { kind, severity } of a.signals) {
    for (const t of TECHNIQUES[kind] ?? []) out.add(t);
    if (LURES.includes(kind) && severity >= 2 && !a.own) {
      out.add(T1566);
      if (kind === "payment_lure") out.add(T1657);
    }
    if (kind === "novel_source_net") out.add(a.own ? T1078 : T1586);
    if (kind === "threat_list" && a.own) out.add(T1078);
  }
  for (const m of a.matched_patterns) if (m.family === "attack" && m.score >= 0.6) m.mitre.forEach((t) => out.add(t));
  if (chain && a.own && chain.stages.some((s) => s.session_id === a.session_id && LATE_STAGES.includes(s.stage))) out.add(T1078);
  return sorted(out);
}

function actionsOf(a) {
  const have = new Set(a.signals.map((s) => s.kind));
  const side = have.has("own_domain_spoof") ? "forged" : a.own ? "own" : a.entity === "snd:<>" ? "null" : "ext";
  const out = ACTIONS.filter(([kinds]) => kinds.some((k) => {
    const [kind, of] = k.split(":");
    return have.has(kind) && (!of || of === side);
  })).map(([, text]) => text);
  if (a.suppressed) out.unshift("Confirm that this authorised sender was meant to be active at this time");
  return out.length ? out.slice(0, MAX_ACTIONS) : [DEFAULT_ACTION];
}

function summaryOf(a, campaign) {
  const kind = TYPE_ORDER.find((t) => a.types.includes(t)) ?? "SESSION";
  const reasons = a.signals.slice(0, 3).map((s) => s.text).join("; ") || "no signal";
  let out = `${kind[0]}${kind.slice(1).toLowerCase()}: ${a.display}: ${reasons}`;
  const m = a.matched_patterns[0];
  if (m) out += `. Resembles '${m.name}' (${m.confidence} confidence)`;
  if (campaign) out += `. Campaign ${campaign.id}, ${campaign.sessions} session${campaign.sessions !== 1 ? "s" : ""}`;
  return `${out}.`;
}

/** The `analysis` block of an anomaly. Its `cluster` is the cluster object here, not the id. */
export function analyse(a, campaign = null, chain = null) {
  const f = factorsOf(a, campaign, chain);
  const risk = Math.max(0, Math.min(10, total(f)));
  const ids = new Set(a.signals.flatMap((s) => signalIds(s.kind)));
  for (const m of a.matched_patterns) if (m.family !== "benign") m.catalogue.forEach((i) => ids.add(i));
  if (campaign) {
    ids.add("COR-006");
    if (chain) ids.add("COR-007");
  }
  return { summary: summaryOf(a, campaign), verdict: verdictOf(risk), risk_score: risk,
    risk_factors: f.map(([score_modifier, explanation]) => ({ score_modifier, explanation })),
    attack_techniques: techniquesOf(a, chain), catalogue: sorted(ids), recommended_actions: actionsOf(a) };
}
