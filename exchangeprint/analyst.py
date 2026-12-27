"""Heuristic triage of an anomaly (DESIGN.md section 8): risk 0-10, verdict, reasons, ATT&CK
techniques and what to do next. Pure functions of the anomaly's report form.

The risk is a plain sum of named factors, so a reader can check it. A cap is itself a (negative)
factor, so the factors always add up to the score.
"""
from __future__ import annotations

from typing import Mapping

from . import catalogue
from .campaigns import LATE_STAGES, is_wide
from .jsonio import fixed2
from .library import (IMPERSONATION, SPOOFING, T1048, T1078, T1114, T1534, T1566, T1583, T1586, T1589,
                      T1657, T1667)

VERDICTS = ("benign", "suspicious", "likely_malicious")
TYPE_ORDER = ("CAMPAIGN", "CLUSTER", "OUTLIER", "PATTERN")

# signals of everyday change (True: only at severity 1)
CHURN = {"new_sender": False, "new_domain": False, "novel_template": False, "unusual_hour": False,
         "periodic_send": False, "novel_recipients": True, "blocked_mail": True, "delivered_after_block": True,
         "credential_lure": True, "payment_lure": True, "document_lure": True, "lookalike_domain": True,
         "varied_wording": False}
CAP_CHURN, CAP_BENIGN, CAP_ABUSE, CAP_BLOCKED, CAP_ROLLOUT, CAP_SUPPRESSED = 2, 4, 6, 6, 6, 2
ADAPTIVE = "adaptive_phish"          # never of high confidence
PACE = ("recipient_fanout", "message_burst", "volume_spike")        # one rush of mail, seen three ways
# What a service that the organisation has just introduced does not show.
NOT_ROLLOUT = {"threat_list", "lookalike_domain", "brand_lookalike", "vip_lookalike", "blocked_mail",
               "delivered_after_block", "distributed_template", "recipient_harvest", "thread_claim", "adaptive_retry"}

TECHNIQUES = {
    "threat_list": (T1566,), "lookalike_domain": (T1583, IMPERSONATION),
    "brand_lookalike": (IMPERSONATION,), "own_domain_spoof": (SPOOFING,),
    "vip_lookalike": (IMPERSONATION,), "recipient_harvest": (T1589,),
    "adaptive_retry": (T1566,), "polymorphic_lure": (T1566,), "distributed_template": (T1583, T1566), "inbound_flood": (T1667,),
    "external_forwarding": (T1114,), "internal_spread": (T1534,), "large_external_send": (T1048,),
}

# (signal kinds, advice); the first MAX_ACTIONS that apply are shown
MAX_ACTIONS = 5
ACTIONS = (
    ({"reply_to_suspect"}, "Ask the owner of the mailbox what they sent, and check their recent sign-ins and "
     "mailbox rules; reset the password and revoke sessions if anything is unexpected"),
    ({"internal_spread"}, "Search for and purge the message from the recipients' mailboxes (Threat Explorer or "
     "a compliance search), and block sign-in for the sending account while you check it"),
    ({"external_forwarding"}, "Review the mailbox's inbox rules and forwarding settings, and the outbound spam "
     "policy setting for automatic external forwarding"),
    ({"novel_source_net:own", "recipient_fanout:own", "volume_spike:own"}, "Check the account's sign-in logs for the "
     "new network, and confirm with the owner that they sent this mail"),
    ({"large_external_send"}, "Confirm with the sender that the data was meant to leave, and check the data loss "
     "prevention alerts for the same time"),
    ({"adaptive_retry", "polymorphic_lure"}, "Search by recipients, time and theme, not by one subject or sender: the wording "
     "or the source changes. Purge unwanted copies, and compare the message bodies before you judge who or what wrote them"),
    ({"vip_lookalike"}, "Block the sender address, tell the person whose name it uses, and add that name to the "
     "impersonation protection of the anti-phishing policy"),
    ({"lookalike_domain", "brand_lookalike"}, "Block the sender domain in the Tenant Allow/Block List, "
     "and add the imitated names to the impersonation protection of the anti-phishing policy"),
    ({"own_domain_spoof"}, "Check the message headers for SPF, DKIM and DMARC (the trace does not have them); if "
     "this is a legitimate service, add its addresses to your sender records"),
    ({"credential_lure:ext", "credential_lure:forged", "document_lure:ext", "document_lure:forged"}, "Search for the message by subject and sender, purge delivered copies, and ask "
     "recipients whether they answered or entered a password"),
    ({"payment_lure:ext", "payment_lure:forged"}, "Confirm any request for payment or changed bank details by phone, using a number you "
     "already have"),
    ({"novel_source_net:ext"}, "Contact the correspondent through a known channel: their mailbox may be in "
     "someone else's hands"),
    ({"distributed_template"}, "Search for the subject rather than the sender: the source changes, so blocking "
     "single senders will not help"),
    ({"delivered_after_block"}, "Compare a blocked copy with a delivered one to see why the filter let it pass, and "
     "purge the delivered copies if they are unwanted"),
    ({"recipient_harvest"}, "Check that directory-based edge blocking is on for the domain, and block the source "
     "network if nobody else sends from it (see Threat IPs)"),
    ({"inbound_flood"}, "Warn the user, look for one important message hidden in the flood, and be careful with "
     "help-desk calls that follow it"),
    ({"bounce_flood"}, "Someone probably used one of your addresses as the sender: check your DMARC policy; no "
     "mailbox action is needed"),
    ({"delivery_failures:own"}, "Fix the recipient list of the sending system"),
    ({"threat_list:own"}, "Check the account's sign-in logs for the listed address, and confirm with the owner that they "
     "sent this mail"),
    ({"threat_list:null"}, "Read the headers of the messages without a sender that came from the listed address: they may "
     "not be real bounces"),
    ({"threat_list:ext", "threat_list:forged"}, "Block the sender in the Tenant Allow/Block List and purge delivered copies"),
    ({"blocked_mail:ext", "recipient_fanout:ext"}, "If the mail is unwanted, block the sender; if it is wanted (a "
     "newly introduced service looks like this), add it to the known senders or the allow-list with a reason"),
)
DEFAULT_ACTION = "Look at the messages in message trace, and add the sender to the allow-list with a reason if it is expected"


def verdict_of(risk: int) -> str:
    return VERDICTS[2] if risk >= 7 else VERDICTS[1] if risk >= 3 else VERDICTS[0]


def is_churn(kind: str, severity: int) -> bool:
    """A signal of everyday change: on its own no reason to look at a session."""
    return kind in CHURN and (severity == 1 or not CHURN[kind])


def _factors(a: Mapping, campaign: Mapping | None, chain: Mapping | None) -> list[list]:
    """[[score_modifier, explanation]]. `campaign` is the stored form of the anomaly's campaign,
    `chain` its kill chain."""
    signals = a["signals"]
    skip = {"new_sender"}
    if any(s["kind"] == "own_domain_spoof" for s in signals):
        skip.add("novel_source_net")         # the same new network: counted once
    blocks = sorted((-s["severity"], s["kind"]) for s in signals if s["kind"] in ("adaptive_retry", "delivered_after_block"))
    skip.update(kind for _, kind in blocks[1:])      # the same blocks: the stronger one counts
    skip.update([s["kind"] for s in signals if s["kind"] in PACE][1:])      # strongest first
    f = [[s["severity"], s["text"]] for s in signals if s["kind"] not in skip]
    if a["cluster"]:
        c = a["cluster"]
        f.append([2, f"Near-identical behaviour from {c['cluster_keys']} senders (similarity "
                     f"{fixed2(max(0.0, c['min_similarity']))} to {fixed2(max(0.0, c['max_similarity']))})"])
    if a["nn_score"] is not None and a["nn_score"] < 0.5:
        f.append([1, f"Little resemblance to any baseline session ({fixed2(max(0.0, a['nn_score']))})"])
    top = a["matched_patterns"][0] if a["matched_patterns"] else None
    attack = top is not None and top["family"] == "attack"
    known = next((m for m in a["matched_patterns"] if m["id"] != ADAPTIVE), None)     # that one hides no better known one
    if known and known["family"] == "attack" and known["confidence"] == "high":
        f.append([1, f"Matches the known pattern '{known['name']}' (score {fixed2(known['score'])}, high confidence)"])
    if attack and a["outcome"] in ("delivered", "partly_delivered"):
        f.append([1, "At least part of the mail was delivered (it may be in Junk)"])
    if campaign:
        if is_wide(campaign) and not (a["cluster"] and len(campaign["days"]) < 2):   # not twice
            f.append([1, f"Part of campaign {campaign['id']}: {len(campaign['days'])} day(s), "
                         f"{len(campaign['cluster_keys'])} distinct source(s)"])
        stages = [s["stage"] for s in chain["stages"]] if chain else []
        late = [s for s in stages if s == "engagement" or s in LATE_STAGES]
        if chain and chain["full_chain"]:
            f.append([3, "The campaign runs from delivery through a reply to misuse of a mailbox (inferred)"])
        elif late and campaign["sessions"] > 1:      # alone, it would only repeat its own signals
            f.append([2, f"The campaign reached: {', '.join(late).replace('_', ' ')} (inferred)"])
    caps = []
    if a["suppressed"]:
        caps.append((CAP_SUPPRESSED, f"Suppressed: {a['suppressed']}"))
    if signals and all(is_churn(s["kind"], s["severity"]) for s in signals):
        caps.append((CAP_CHURN, "Only new or irregular behaviour: everyday change"))
    if (top and top["family"] == "benign" and top["confidence"] == "high"
            and not any(s["severity"] >= 3 for s in signals)):
        caps.append((CAP_BENIGN, f"Matches the benign pattern '{top['name']}' with high confidence and has no "
                                 "strong signal"))
    if top and top["family"] == "abuse" and top["confidence"] == "high":
        caps.append((CAP_ABUSE, f"Matches '{top['name']}' with high confidence: a nuisance rather than an attack"))
    if a["outcome"] == "blocked":
        caps.append((CAP_BLOCKED, "Nothing was delivered: every row was filtered, quarantined or failed"))
    raw = sum(x[0] for x in f)
    kinds = {s["kind"]: s["severity"] for s in signals}
    if (not a["own"] and not a["features"]["established"] and a["outcome"] == "delivered" and not kinds.keys() & NOT_ROLLOUT
            and not (chain and (chain["full_chain"] or any(s["stage"] in LATE_STAGES or s["stage"] == "engagement"
                                                           for s in chain["stages"])))):
        if "recipient_fanout" in kinds and not a["cluster"]:
            caps.append((CAP_ROLLOUT, "One sender, delivered in full, nothing imitated: a newly introduced service "
                                      "looks the same"))
        elif "polymorphic_lure" in kinds and (
                not a["cluster"] or a["cluster"]["cluster_keys"] <= a["marks"]["varied"]["domains"]):
            # the signal and its pattern may lift nothing above the cap; what is above it without them stays
            lift = kinds["polymorphic_lure"] + ([m["id"] for m in a["matched_patterns"] if m["family"] == "attack"] == [ADAPTIVE])
            caps.append((max(CAP_ROLLOUT, raw - lift), "Many wordings, delivered in full, nothing blocked or imitated: an "
                                                       "honest new service, or its customers, look the same"))
    if caps:
        cap, why = min(caps)
        if raw > cap:
            f.append([cap - raw, why])
            raw = cap
    if raw > 10:
        f.append([10 - raw, "The scale ends at 10"])
    return f


def _techniques(a: Mapping, chain: Mapping | None) -> list[str]:
    """ATT&CK techniques of the signals, the attack matches and the kill-chain stages, by id."""
    out = set()
    for s in a["signals"]:
        out.update(TECHNIQUES.get(s["kind"], ()))
        if s["kind"] in ("credential_lure", "payment_lure", "document_lure") and s["severity"] >= 2 and not a["own"]:
            out.add(T1566)
            if s["kind"] == "payment_lure":
                out.add(T1657)
        if s["kind"] == "novel_source_net":
            out.add(T1078 if a["own"] else T1586)
        if s["kind"] == "threat_list" and a["own"]:
            out.add(T1078)
    for m in a["matched_patterns"]:
        if m["family"] == "attack" and m["score"] >= 0.6:
            out.update(m["mitre"])
    if chain and a["own"] and any(s["session_id"] == a["session_id"] and s["stage"] in LATE_STAGES
                                  for s in chain["stages"]):
        out.add(T1078)
    return sorted(out)


def _actions(a: Mapping) -> list[str]:
    have = {s["kind"] for s in a["signals"]}
    side = ("forged" if "own_domain_spoof" in have else "own" if a["own"]
            else "null" if a["entity"] == "snd:<>" else "ext")
    have |= {f"{k}:{side}" for k in have}
    out = [text for kinds, text in ACTIONS if kinds & have]
    if a["suppressed"]:
        out.insert(0, "Confirm that this authorised sender was meant to be active at this time")
    return out[:MAX_ACTIONS] or [DEFAULT_ACTION]


def _summary(a: Mapping, campaign: Mapping | None) -> str:
    kind = next((t for t in TYPE_ORDER if t in a["types"]), "SESSION")
    reasons = "; ".join(s["text"] for s in a["signals"][:3]) or "no signal"
    out = f"{kind.capitalize()}: {a['display']}: {reasons}"
    if a["matched_patterns"]:
        m = a["matched_patterns"][0]
        out += f". Resembles '{m['name']}' ({m['confidence']} confidence)"
    if campaign:
        n = campaign["sessions"]
        out += f". Campaign {campaign['id']}, {n} session{'s' if n != 1 else ''}"
    return out + "."


def analyse(a: Mapping, campaign: Mapping | None = None, chain: Mapping | None = None) -> dict:
    """The `analysis` block of an anomaly."""
    f = _factors(a, campaign, chain)
    risk = max(0, min(10, sum(x[0] for x in f)))
    ids = {i for s in a["signals"] for i in catalogue.signal_ids(s["kind"])}
    for m in a["matched_patterns"]:
        if m["family"] != "benign":
            ids.update(m["catalogue"])
    if campaign:
        ids.add("COR-006")
        if chain:
            ids.add("COR-007")
    return {"summary": _summary(a, campaign), "verdict": verdict_of(risk), "risk_score": risk,
            "risk_factors": [{"score_modifier": m, "explanation": t} for m, t in f],
            "attack_techniques": _techniques(a, chain), "catalogue": sorted(ids),
            "recommended_actions": _actions(a)}
