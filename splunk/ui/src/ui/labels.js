// Plain-English labels for everything the views name: signal kinds, stages, statuses, directions,
// verdicts, entity kinds. Patterns are named by the report itself (report.patterns.library), so an
// old report keeps its own names. An unknown key is shown as readable text, never dropped.

/** "some_key" as "Some key": the fallback for a key without a label. */
export const readable = (k) => { const s = String(k ?? "").replace(/_/g, " ").trim(); return s ? s[0].toUpperCase() + s.slice(1) : ""; };
const labelOf = (table) => (k) => (Object.hasOwn(table, k) ? table[k] : readable(k));

export const SIGNAL_LABEL = {
  threat_list: "On the threat list", lookalike_domain: "Look-alike domain", brand_lookalike: "Brand look-alike domain",
  own_domain_spoof: "Own domain from an unknown network", vip_lookalike: "VIP name at an external domain",
  recipient_harvest: "Recipient harvest", adaptive_retry: "Changed after a block, then delivered", polymorphic_lure: "One lure in many wordings",
  varied_wording: "Many differently worded subjects", delivered_after_block: "Delivered after a block",
  distributed_template: "Same subject from many domains", inbound_flood: "Inbound flood", external_forwarding: "Forwarding to an external address",
  reply_to_suspect: "Reply to a suspect sender", internal_spread: "Internal spread", recipient_fanout: "Recipient fan-out",
  blocked_mail: "Blocked mail", delivery_failures: "Delivery failures", bounce_flood: "Bounce flood",
  large_external_send: "Large external send", credential_lure: "Password or account wording in the subject", payment_lure: "Payment or bank wording in the subject",
  document_lure: "Document, delivery or urgency wording in the subject",
  thread_claim: "Claims an existing thread", message_burst: "Message burst", volume_spike: "Volume spike",
  novel_source_net: "New source network", novel_recipients: "New recipient domains", novel_template: "New subject template",
  unusual_hour: "Unusual hour", new_domain: "New sender domain", new_sender: "New sender", periodic_send: "Periodic sending",
};
export const sigLabel = labelOf(SIGNAL_LABEL);

export const STAGES = ["recon", "attempt", "delivery", "engagement", "account_misuse", "internal_spread", "exfil_or_fraud"];
export const STAGE_LABEL = {
  recon: "Address probing", attempt: "Blocked attempt", delivery: "Delivery", engagement: "Engagement",
  account_misuse: "Mailbox misuse", internal_spread: "Internal spread", exfil_or_fraud: "Data or money at risk",
};
export const stageLabel = labelOf(STAGE_LABEL);
export const BASIS_NOTE = {
  attempt: "Attempt: Exchange blocked it or could not deliver it.",
  inferred: "Inferred from mail flow alone. Message trace cannot confirm it.",
};

export const STATUS_LABEL = {
  delivered: "Delivered", spam: "Filtered as spam", quarantined: "Quarantined", failed: "Failed", expanded: "Expanded (group)", resolved: "Resolved",
  pending: "Pending", getting_status: "Getting status", none: "None", recalled: "Recalled", other: "Other",
};
export const statusLabel = labelOf(STATUS_LABEL);
export const DIRECTION_LABEL = { inbound: "Inbound", outbound: "Outbound", internal: "Internal", relay: "Relayed" };
export const directionLabel = labelOf(DIRECTION_LABEL);

export const TYPE_LABEL = {
  OUTLIER: "Outlier: unlike any session in the baseline", CLUSTER: "Cluster: near-identical sessions from several senders",
  PATTERN: "Pattern: a strong match with a known attack pattern", CAMPAIGN: "Campaign: linked to a campaign with an attack pattern",
};
export const VERDICT_LABEL = { likely_malicious: "Likely malicious", suspicious: "Suspicious", benign: "Benign" };
export const KIND_LABEL = { snd: "Sender", dom: "Sender domain", net: "Source network", rcp: "Mailbox", address: "Address", domain: "Domain", network: "Network", ip: "IP address or range" };
export const kindLabel = labelOf(KIND_LABEL);
export const OUTCOME_LABEL = { none: "Nothing delivered (pending or failed)", blocked: "Blocked", partly_delivered: "Partly delivered", delivered: "Delivered (may be in Junk)", sent: "Sent by an own address" };
export const outcomeLabel = labelOf(OUTCOME_LABEL);
export const SENDING_LABEL = { person: "Person", automated: "Automated", bulk: "Bulk", mixed: "Mixed", unknown: "Unknown" };
export const sendingLabel = labelOf(SENDING_LABEL);
export const LURE_LABEL = { bank_details: "Bank details", credential: "Password or account", payment: "Payment", urgency: "Urgency", payroll: "Payroll", delivery: "Parcel delivery", document: "Document", giftcard: "Gift card" };
export const lureLabel = labelOf(LURE_LABEL);
export const TIMING_LABEL = { single: "Single message", periodic: "Periodic", burst: "Burst", machine: "Machine pace", interactive: "Personal pace", steady: "Steady" };
export const timingLabel = labelOf(TIMING_LABEL);
export const SIGNATURE_LABEL = { P: "Pattern", T: "Subject template", D: "Sender domain", N: "Network", Z: "Message size", R: "Reply link" };
/** One value of a campaign signature in words. Size z means 2^(z-1) to under 2^z KB. */
export const signatureText = (key, v) => (key === "Z" && /^[0-9]+$/.test(v) ? (Number(v) ? `${2 ** (v - 1)} to under ${2 ** v} KB` : "under 1 KB")
  : key === "R" ? { wrote_to_suspect: "wrote to a suspect sender" }[v] || readable(v).toLowerCase() : String(v));
/** Why an allow-listed finding is still shown: a full chain, or the signal that must not be hidden
 * (for an address or domain entry, every severity 3 signal of an external sender). */
export const conflictLabel = (k) => { const s = k === "full_chain" ? "Full kill chain" : sigLabel(k); return /^[A-Z][a-z]/.test(s) ? s[0].toLowerCase() + s.slice(1) : s; };
/** The links between sessions that the engine marks, and their fields */
export const MARK_LABEL = { distributed: "Same subject from many domains", after_block: "Delivered after a block", forwarding: "Forwarding", forged: "Own addresses from an unknown network (suspected)", reply_to_suspect: "Reply to a suspect sender" };
export const markLabel = labelOf(MARK_LABEL);
export const MARK_FIELD = { delay_s: "after", first_block: "first blocked", first_ok: "first delivered", basis: "linked by", to: "to", count: "messages", exact: "with the same message id", share: "share of its mail in that time",
  nets: "networks", net: "network", domains: "sender domains", senders: "senders", template: "subject", suspect_session: "suspect session", delivered: "messages delivered" };
export const markField = (k) => MARK_FIELD[k] || readable(k).toLowerCase();
/** Varied and changing wording (DESIGN.md 17) */
export const THEME_LABEL = { credential: "Password or account", money: "Money", document: "Document or message to open", delivery: "Parcel delivery", "": "No known lure theme" };
export const themeLabel = labelOf(THEME_LABEL);
export const CHANGE_LABEL = { wording: "wording", sender: "sender address", domain: "sender domain", network: "source network" };
export const changeLabel = labelOf(CHANGE_LABEL);
export const LINK_LABEL = { domain: "the same sender domain", network: "the same source network and theme", recipients: "the same mailboxes and theme, after a block" };
export const linkLabel = labelOf(LINK_LABEL);
export const DRIFT_LABEL = { stable: "Stable", drift_up: "More than usual", drift_down: "Less than usual", vanished: "Vanished" };
export const driftLabel = labelOf(DRIFT_LABEL);

/** A fingerprint token in words: "sig:blocked_mail" → "signal: Blocked mail". */
export function tokenText(token) {
  const [, kind, value] = /^([a-z]+):(.*)$/s.exec(token) || [null, "", token];
  switch (kind) {
    case "sig": { const [k, ...tag] = value.split(":"); return `signal: ${sigLabel(k)}${tag.length ? ` (${tag.join(" ").replace(/_/g, " ")})` : ""}`; }
    case "tpl": return `subject: ${value}`;
    case "dir": return `direction: ${directionLabel(value)}`;
    case "lure": return `wording: ${lureLabel(value)}`;
    case "tz": return `pace: ${timingLabel(value)}`;
    case "kind": return `kind: ${kindLabel(value)}`;
    case "status": return `status: ${statusLabel(value)}`;
    default: return token;
  }
}
export const FIELD_LABEL = { mid: "Message id", sender: "Sender address", subject: "Subject", ip: "Source IP address", to_ip: "Destination IP address", size: "Size" };
export const fieldLabel = labelOf(FIELD_LABEL);

/** Threat IPs: why an address counts as shared, and what of it is on the threat list */
export const SHARED_LABEL = { microsoft: "Microsoft 365", domains: "Many senders" };
export const sharedLabel = labelOf(SHARED_LABEL);
export const LISTED_LABEL = { address: "This address", sender: "Its sender" };
export const listedLabel = labelOf(LISTED_LABEL);

export const NOTE = {
  ip: "The source address (FromIP) is the last host that handed the mail to Exchange. It can be a relay or a mail service instead of the origin, and it is blank or private for part of the mail.",
  ipRisk: "Risk and worst finding are those of a sender that used the address. They do not judge the address itself.",
  delivered: "Delivered means Exchange delivered the message, possibly to Junk. It does not show that anyone read it.",
  sender: "The sender address is as claimed. Message trace has no sender authentication result, so spoofing is suspected, never confirmed.",
  blocked: "Blocked means filtered as spam or quarantined: Microsoft's decision, not proof of malice.",
  subject: "Subjects are written by the sender and are shown redacted.",
  wording: "Behaviour seen in subjects and delivery only. AI involvement is unconfirmed: templates, a paid service or a person can leave the same trace, and message trace has no message text to compare.",
  verdict: "The verdict is a heuristic first triage from the session's signals and patterns, not proof.",
  chain: "Inferred from mail flow alone. Sign-in and mailbox audit logs would confirm or refute it.",
};

/** Targeted runs (DESIGN.md 16): what the report was not made to show, in words that end a sentence */
export const NOT_EVALUATED_LABEL = {
  clusters: "clusters of near-identical sessions", population: "emerging, vanished and drifting archetypes", networks: "findings on the whole network (/24 or /64)",
  mailbox_floods: "floods of mail to one mailbox", mailbox_activity: "what the mailboxes sent, and whether they behave unusually", replies: "replies to suspect mail",
  forwarding: "forwarding to external addresses", thread_hijack: "answers to a thread that never existed", learn: "learning",
};
export const notEvaluatedLabel = labelOf(NOT_EVALUATED_LABEL);
export const PARTIAL_LABEL = {
  sender_sessions: "senders: one that uses several addresses appears only with its mail from here", campaigns: "campaigns: members at other addresses are missing",
  kill_chain: "kill chains: stages that show only in other mail are missing", distributed: "one subject from many domains: only the domains that wrote from here count",
  after_block: "delivered after a block: a blocked copy from another address is not known", wording_groups: "varied or changing wording: linked senders and blocked mail at other addresses are not known, so an adaptation can be missed", allowlist: "allow-list: an IP entry covers a sender here, although it may have other addresses",
  own_domains: "own domains: guessed from this little mail",
};
export const partialLabel = labelOf(PARTIAL_LABEL);
export const OVERSTATE_LABEL = {
  sender_sessions: "a sender that also uses other addresses (its ordinary mail from there is not counted, so shares and patterns can look stronger)",
  first_contact: "first contact (your side may have written first)", own_domain_spoof: "own domain from an unknown network (the sender may have written outside from there)",
  varied_wording: "many wordings (repeated subjects sent from other addresses, or mail your side wrote first, are not counted)",
  unknown_history: "every sender (one known for years is judged like a stranger)",
};
export const overstateLabel = labelOf(OVERSTATE_LABEL);
export const WITHOUT_BASELINE_LABEL = {
  outlier: "outliers", new_sender: "new senders and domains", source_network: "new source networks", subjects: "new subjects", recipients: "new recipient domains", usual_hours: "usual hours", usual_volume: "usual volume",
  own_domain_spoof: "own domains from an unknown network", thread_claim: "claimed threads", varied_wording: "whether a sender with many wordings is a known one", internal_spread: "internal spread", correspondent_lookalike: "look-alikes of your correspondents", archetypes: "archetypes", campaign_history: "campaigns of earlier runs",
};
export const withoutBaselineLabel = labelOf(WITHOUT_BASELINE_LABEL);
/** Why an item of the "Analyse one IP" field is refused; the codes are those of engine/target.js */
export const TARGET_ERROR = {
  empty: "Enter an IP address or a range.", too_long: "too long for an address", chars: "only an address or a range works here, such as 203.0.113.7, 203.0.113.0/24 or 2001:db8::/64",
  address: "not an IPv4 or IPv6 address", prefix: "the number after the slash must be 0 to 32 (IPv4) or 0 to 128 (IPv6)", too_broad: "too broad: /16 or narrower for IPv4, /48 or narrower for IPv6",
  too_many: "more than 16 different addresses or ranges", mapped: "write the IPv4 range itself instead of the ::ffff: form",
};
