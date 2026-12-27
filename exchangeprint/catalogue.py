"""The exchangeprint detection catalogue: rule ids, which signals implement them, and how well.

Every signal in a report carries catalogue ids (`catalogue` on each signal, on each matched
pattern and in the analysis), so a finding can be matched with a detection written elsewhere
and coverage can be stated honestly.

Prefixes: `MSG-` how an entity sends, `SND-` who the sender claims to be, `RCP-` whom the mail is
aimed at, `COR-` correlation across sessions.

* RULES: every id with its title, coverage ("covered", "partial", "gap") and the signal kinds
  that implement it. Gaps are listed on purpose: what a message trace cannot show is said out
  loud.
* SIGNAL_IDS: signal kind -> rule ids.
* STAGE_IDS: mail kill-chain stage -> rule ids.

This module imports nothing from the package at import time, so anything may import it.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

PREFIXES = ("MSG", "SND", "RCP", "COR")
COVERAGE_STATES = ("covered", "partial", "gap")


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    coverage: str                 # "covered" | "partial" | "gap"
    signals: tuple[str, ...]      # signal kinds that implement it (() for gaps and chain rules)
    note: str = ""                # why partial / gap, or what implements it when not a signal


def _r(id_: str, title: str, signals: tuple[str, ...] = (), coverage: str = "covered",
       note: str = "") -> Rule:
    return Rule(id_, title, coverage, signals, note)


_RULE_LIST: tuple[Rule, ...] = (
    # --- how an entity sends ----------------------------------------------------------------
    _r("MSG-001", "Message burst: many messages in ten minutes, not usual for the entity", ("message_burst",)),
    _r("MSG-002", "Volume spike against the entity's own history", ("volume_spike",)),
    _r("MSG-003", "Messages at a fixed interval", ("periodic_send",)),
    _r("MSG-004", "Mail at an hour the entity never used", ("unusual_hour",)),
    _r("MSG-005", "Mail filtered as spam or quarantined", ("blocked_mail",), "partial",
       "the trace says that Exchange stopped the message, not why"),
    _r("MSG-006", "Many failed deliveries", ("delivery_failures",), "partial",
       "Failed mixes bounces, malware, transport rules and DLP"),
    _r("MSG-007", "Non-delivery report flood (backscatter)", ("bounce_flood",)),
    _r("MSG-008", "Credential wording in the subject", ("credential_lure",), "partial",
       "English word lists over the subject only"),
    _r("MSG-009", "Payment, payroll or gift-card wording in the subject", ("payment_lure",), "partial",
       "English word lists over the subject only"),
    _r("MSG-015", "Document, voicemail, parcel or urgency wording in the subject", ("document_lure",), "partial",
       "English word lists over the subject only"),
    _r("MSG-010", "Subject template never used by this sender", ("novel_template",)),
    _r("MSG-011", "Large volume of data sent outside", ("large_external_send",), "partial",
       "message sizes only: attachments are not in the trace"),
    _r("MSG-016", "One lure in many different wordings from a new sender or linked senders", ("polymorphic_lure",), "partial",
       "subjects only; themes from English word lists; mail with a common subject frame counts as mail merge"),
    _r("MSG-017", "Most subjects of a new sender worded differently, no known theme", ("varied_wording",), "partial",
       "a weak hint in any language; honest senders do this too"),
    _r("MSG-018", "Mail written with an AI tool", (), "gap",
       "message text is not in the trace, and behaviour cannot show who or what wrote it"),
    _r("MSG-012", "Malicious attachment", (), "gap", "attachments are not in the trace"),
    _r("MSG-013", "Malicious or look-alike link", (), "gap", "message bodies and links are not in the trace"),
    _r("MSG-014", "Message opened, link followed or credentials entered", (), "gap",
       "no user activity in the trace; a reply is the only visible reaction"),
    # --- who the sender claims to be --------------------------------------------------------
    _r("SND-001", "Sender with too little history to judge novelty", ("new_sender",)),
    _r("SND-002", "Sender domain never seen before", ("new_domain",)),
    _r("SND-003", "Sender domain that imitates an own, partner or protected domain", ("lookalike_domain",)),
    _r("SND-004", "Sender domain that carries another company's brand", ("brand_lookalike",), "partial",
       "a built-in list of often imitated brands"),
    _r("SND-005", "Own domain used by an outside network", ("own_domain_spoof",), "partial",
       "suspected only: a legitimate external service looks the same without authentication results"),
    _r("SND-006", "VIP name at an outside domain", ("vip_lookalike",), "partial",
       "the local part of the address only: display names are not in the trace; needs `vips`"),
    _r("SND-007", "Known sender from a network never used before", ("novel_source_net",), "partial",
       "needs a usable public source address"),
    _r("SND-008", "Reply or forward from an address never written to", ("thread_claim",)),
    _r("SND-009", "Sender on the operator's threat list", ("threat_list",)),
    _r("SND-010", "SPF, DKIM or DMARC result", (), "gap", "authentication results are not in the trace"),
    _r("SND-011", "Display-name or header-From spoofing", (), "gap",
       "the trace has the envelope sender only"),
    # --- whom the mail is aimed at ----------------------------------------------------------
    _r("RCP-001", "Recipient harvest: many unknown recipients", ("recipient_harvest",), "partial",
       "edge blocking rejects unknown recipients before the trace, so a harvest can be invisible"),
    _r("RCP-002", "Fan-out to many distinct recipients", ("recipient_fanout",)),
    _r("RCP-003", "Mailbox flooded with mail (mail bomb)", ("inbound_flood",)),
    _r("RCP-004", "Mailbox writes to domains it never used", ("novel_recipients",)),
    _r("RCP-005", "Mail filtered or quarantined by policy per recipient", (), "partial",
       "shown per mailbox in the Mailboxes table; the policy is not in the trace"),
    # --- correlation ------------------------------------------------------------------------
    _r("COR-001", "One subject template from many sender domains", ("distributed_template",)),
    _r("COR-002", "Delivered after an earlier copy was blocked", ("delivered_after_block",)),
    _r("COR-010", "Wording, sender, domain or network changed after a block, then delivered", ("adaptive_retry",), "partial",
       "linked by domain, network or recipients; a new source without any of these is not linked"),
    _r("COR-003", "Mailbox forwards its incoming mail outside", ("external_forwarding",), "partial",
       "inferred from paired messages; the mailbox rule itself is not in the trace"),
    _r("COR-004", "Mailbox writes back to a suspect sender", ("reply_to_suspect",)),
    _r("COR-005", "Own mailbox spreads one message inside the organisation", ("internal_spread",)),
    _r("COR-006", "Campaign over several days or senders", (), "covered", "campaigns"),
    _r("COR-007", "Mail kill chain: delivery, engagement, account misuse", (), "partial",
       "campaigns; inferred from mail flow alone"),
    _r("COR-008", "Sign-in after a phishing message", (), "gap", "sign-in logs are not read"),
    _r("COR-009", "Mailbox rule created or mail deleted", (), "gap", "mailbox audit logs are not read"),
)
RULES: dict[str, Rule] = {r.id: r for r in _RULE_LIST}

# signal kind -> catalogue ids, in rule order
SIGNAL_IDS: dict[str, tuple[str, ...]] = {}
for _rule in _RULE_LIST:
    for _k in _rule.signals:
        SIGNAL_IDS[_k] = SIGNAL_IDS.get(_k, ()) + (_rule.id,)

STAGE_IDS: dict[str, tuple[str, ...]] = {
    "recon": ("RCP-001",),
    "attempt": ("MSG-005",),
    "delivery": ("COR-007",),
    "engagement": ("COR-004", "COR-007"),
    "account_misuse": ("COR-007", "SND-007"),
    "internal_spread": ("COR-005", "COR-007"),
    "exfil_or_fraud": ("COR-003", "COR-007", "MSG-011"),
}


def signal_ids(kind: str) -> tuple[str, ...]:
    """The catalogue ids of one signal kind (sorted); () for an unknown kind."""
    return tuple(sorted(SIGNAL_IDS.get(kind, ())))


def coverage_counts() -> dict[str, int]:
    out = {s: 0 for s in COVERAGE_STATES}
    for r in _RULE_LIST:
        out[r.coverage] += 1
    return out


_HEAD = {"MSG": "How an entity sends", "SND": "Who the sender claims to be",
         "RCP": "Whom the mail is aimed at", "COR": "Correlation across sessions"}
_MARK = {"covered": "yes", "partial": "partly", "gap": "no"}


def _cell(text: str) -> str:
    """Markdown table cells cannot hold a raw pipe or a line break."""
    return text.replace("|", "\\|").replace("\n", " ")


def coverage_markdown(library: Sequence | None = None) -> str:
    """The text of docs/CATALOGUE.md: the coverage table, the signal and stage maps, then the
    pattern library. `library` defaults to library.LIBRARY."""
    if library is None:
        from .library import LIBRARY as library  # noqa: PLC0415  (lazy: see the module docstring)
    c = coverage_counts()
    out = ["# Detection catalogue", "",
           "How exchangeprint covers mail attacks that can be seen in Exchange Online message trace "
           "events. Generated by `exchangeprint catalogue`; the mapping is in "
           "`exchangeprint/catalogue.py`.", "",
           f"**{c['covered']} covered, {c['partial']} partly covered, {c['gap']} not covered.**", "",
           "Every finding in a report lists the catalogue ids of its signals, so it can be matched "
           "with a detection written elsewhere. The gaps are listed on purpose: a message trace has "
           "no body, no attachments, no authentication results and no user activity. All thresholds "
           "are exchangeprint's own tunable defaults, not values published by Microsoft."]
    for prefix in PREFIXES:
        out += ["", f"## {_HEAD[prefix]}", "", "| ID | Detection | Covered | How |", "|---|---|---|---|"]
        for r in _RULE_LIST:
            if r.id.split("-")[0] != prefix:
                continue
            how = ", ".join(f"`{s}`" for s in r.signals)
            if r.note:
                how = f"{how}; {r.note}" if how else r.note
            out.append(f"| {r.id} | {_cell(r.title)} | {_MARK[r.coverage]} | {_cell(how) or '-'} |")
    out += ["", "## Signals", "", "| Signal | Catalogue ids |", "|---|---|"]
    out += [f"| `{k}` | {', '.join(v)} |" for k, v in SIGNAL_IDS.items()]
    out += ["", "## Kill-chain stages", "",
            "Stages are inferred from mail flow alone; none is ever confirmed.", "",
            "| Stage | Catalogue ids |", "|---|---|"]
    out += [f"| `{k}` | {', '.join(v)} |" for k, v in STAGE_IDS.items()]
    out += ["", "## Pattern library", "",
            "Known patterns every session is matched against, with their MITRE ATT&CK techniques "
            "and catalogue ids.", "",
            "| Pattern | Name | Family | MITRE ATT&CK | Catalogue ids |", "|---|---|---|---|---|"]
    for p in library:
        out.append(f"| `{p.id}` | {_cell(p.name)} | {p.family} | {_cell('; '.join(p.mitre)) or '-'} "
                   f"| {', '.join(p.catalogue) or '-'} |")
    return "\n".join(out) + "\n"
