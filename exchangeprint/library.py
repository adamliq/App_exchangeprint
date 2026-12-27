"""The built-in pattern library (DESIGN.md section 8), as data for patterns.py.

The numbers are exchangeprint's own judgement, checked against the synthetic organisation; they
are not published by Microsoft or MITRE. Names say "suspected" where a message trace cannot prove
the pattern.
"""
from __future__ import annotations

from .patterns import PatternDef, Pred

T1566 = "T1566 Phishing"
T1589 = "T1589.002 Gather Victim Identity Information: Email Addresses"
T1583 = "T1583.001 Acquire Infrastructure: Domains"
IMPERSONATION = "T1684.001 Impersonation"
SPOOFING = "T1684.002 Email Spoofing"
T1586 = "T1586.002 Compromise Accounts: Email Accounts"
T1078 = "T1078.004 Valid Accounts: Cloud Accounts"
T1534 = "T1534 Internal Spearphishing"
T1114 = "T1114.003 Email Collection: Email Forwarding Rule"
T1048 = "T1048 Exfiltration Over Alternative Protocol"
T1667 = "T1667 Email Bombing"
T1657 = "T1657 Financial Theft"
T1199 = "T1199 Trusted Relationship"

SENDERS = ("snd", "dom", "net")


def _sig(kind: str, w: float = 1.0, sev: float = 1, text: str = "") -> Pred:
    return Pred("sig", kind, value=float(sev), weight=w, text=text)


def _f(name: str, op: str, value: float, w: float = 1.0, text: str = "") -> Pred:
    return Pred("f", name, op, float(value), w, text)


_EXTERNAL = _f("own", "==", 0, text="external sender")
_OWN = _f("own", "==", 1, text="own mailbox")
_FIRST = _f("first_contact", "==", 1, text="no earlier mail from this sender")
_DELIVERED = _f("ok_share", ">=", 0.01, 0.5, "{v:.0%} of the rows delivered")
_ALL_BLOCKED = _f("blocked_share", ">=", 1, 1.0, "Exchange stopped every row")
_ESTABLISHED = _f("established", "==", 1, 1.5, "a sender with history")
_VARIED = _f("tpl_variety", ">=", 0.6, 1.5, "varied subjects in its history")
_UNVARIED = _f("tpl_variety", "<=", 0.5, 1.0, "few different subjects in its history")
_LURE = "credential_lure|payment_lure|document_lure"
_IMITATION = "lookalike_domain|own_domain_spoof|vip_lookalike|brand_lookalike"
# What ordinary mail does not do: counts against every benign pattern.
_NOT_BENIGN = Pred("sig", "threat_list|novel_source_net|recipient_fanout|internal_spread|"
                   "external_forwarding|large_external_send|reply_to_suspect|" + _IMITATION,
                   weight=2.0, text="unusual behaviour")

LIBRARY: tuple[PatternDef, ...] = (
    # =============================================================================== attack
    PatternDef(
        "phishing_blast", "Suspected phishing blast", "attack", SENDERS,
        require=(_EXTERNAL, _f("n_own_rcpts", ">=", 20, text="{v:.0f} own recipients")),
        any_of=(_sig(_LURE, sev=2, text="a lure in the subject"),
                _sig(_IMITATION, sev=2, text="an imitated domain or name"),
                _sig("blocked_mail", sev=2, text="partly blocked")),
        support=(_sig("recipient_fanout", text="fan-out to many recipients"), _FIRST,
                 _f("lures", ">=", 1, 1.5, "a lure in the subject"),
                 _f("tpl_top_share", ">=", 0.6, 0.5, "{v:.0%} of the messages share one subject"),
                 _sig("blocked_mail", 0.5, text="partly blocked")),
        against=(_ESTABLISHED, _ALL_BLOCKED),
        mitre=(T1566,), catalogue=("MSG-008", "RCP-002"),
        note="One external source writes to many own mailboxes with a lure."),
    PatternDef(
        "credential_phish", "Suspected phishing for a sign-in", "attack", SENDERS,
        require=(_EXTERNAL, _sig("credential_lure|document_lure", sev=2,
                                 text="account or document wording in the subject")),
        any_of=(_sig(_IMITATION, sev=2, text="an imitated domain or name"),
                _sig("blocked_mail", text="partly or wholly blocked"),
                _sig("distributed_template|delivered_after_block", text="repeated sending"),
                _f("n_own_rcpts", ">=", 5, text="{v:.0f} own recipients")),
        support=(_f("first_contact", "==", 1, 1.5, "no earlier mail from this sender"),
                 _f("n_own_rcpts", ">=", 5, 1.0, "{v:.0f} own recipients"),
                 _sig(_IMITATION + "|blocked_mail", 0.5, text="an imitated name or blocked mail"),
                 _DELIVERED),
        against=(_ALL_BLOCKED, _sig("distributed_template", 0.5, text="part of a wider campaign")),
        mitre=(T1566,), catalogue=("MSG-008",),
        note="An account, password or shared-document lure from a sender without history."),
    PatternDef(
        "bec_payment_lure", "Suspected payment fraud (business e-mail compromise)", "attack", ("snd",),
        require=(_EXTERNAL, _sig("payment_lure", sev=2, text="payment wording in the subject"),
                 _f("n_rcpts", "<=", 5, text="{v:.0f} recipients")),
        any_of=(_sig("vip_lookalike|lookalike_domain", text="an imitated name or domain"),
                _sig("thread_claim", text="claims an earlier conversation"),
                _f("freemail", "==", 1, text="a free-mail address")),
        support=(_sig("vip_lookalike|lookalike_domain", 1.5, text="an imitated name or domain"), _FIRST,
                 _f("lures", ">=", 2, 0.5, "{v:.0f} kinds of lure"), _DELIVERED),
        against=(_ALL_BLOCKED,),
        mitre=(T1566, IMPERSONATION, T1657), catalogue=("MSG-009", "SND-006"),
        note="A few targeted messages about money from a new sender that imitates someone known."),
    PatternDef(
        "payroll_diversion", "Suspected payroll diversion", "attack", ("snd",),
        require=(_EXTERNAL, _sig("payment_lure:payroll", sev=2, text="payroll wording in the subject"),
                 _f("n_rcpts", "<=", 5, text="{v:.0f} recipients")),
        any_of=(_f("freemail", "==", 1, text="a free-mail address"),
                _sig("vip_lookalike|lookalike_domain", text="an imitated name or domain")),
        support=(_FIRST, _DELIVERED, _f("messages", "<=", 5, 0.5, "{v:.0f} messages"),
                 _sig("vip_lookalike|lookalike_domain", 0.5, text="an imitated name or domain")),
        against=(_ALL_BLOCKED,),
        mitre=(T1566, IMPERSONATION, T1657), catalogue=("MSG-009",),
        note="A private-looking address asks for a change of salary details."),
    PatternDef(
        "lookalike_domain_sender", "Look-alike domain sender", "attack", SENDERS,
        require=(_EXTERNAL, _sig("lookalike_domain", sev=2, text="a domain that imitates a known one")),
        support=(_FIRST, _sig("lookalike_domain", 1.0, 3, "a close imitation"),
                 _sig(_LURE + "|thread_claim", 0.5, text="a lure or a claimed conversation"), _DELIVERED),
        against=(_ALL_BLOCKED,),
        mitre=(T1583, IMPERSONATION, T1566), catalogue=("SND-003",),
        note="Mail from a domain registered to look like an own, partner or protected one."),
    PatternDef(
        "brand_impersonation", "Suspected brand impersonation", "attack", SENDERS,
        require=(_EXTERNAL, _sig("brand_lookalike", sev=2, text="another company's brand in the domain")),
        support=(_FIRST, _sig(_LURE, 1.0, 2, "a lure in the subject"), _DELIVERED),
        against=(_ALL_BLOCKED,),
        mitre=(IMPERSONATION, T1566), catalogue=("SND-004",)),
    PatternDef(
        "own_domain_spoof", "Suspected spoofing of an own domain", "attack", ("snd",),
        require=(_sig("own_domain_spoof", sev=2, text="own domain from an outside network"),),
        support=(_sig("own_domain_spoof", 2.0, 3, "with a lure, a blocked row or several own addresses"),
                 _sig(_LURE, 0.5, text="a lure in the subject"),
                 _f("history", "==", 0, 0.25, "an address without history"),
                 _f("ok_share", ">=", 0.01, 0.25, "{v:.0%} of the rows delivered")),
        against=(_ALL_BLOCKED,),
        mitre=(SPOOFING, T1566), catalogue=("SND-005",),
        note="Suspected only: a new external service that sends for the organisation looks the same."),
    PatternDef(
        "thread_hijack_lure", "Suspected fake or hijacked conversation", "attack", ("snd",),
        require=(_EXTERNAL, _sig("thread_claim", sev=2, text="a reply that answers nothing, with a lure")),
        support=(_FIRST, _sig(_LURE, 1.0, 2, "a lure in the subject"), _DELIVERED),
        against=(_ALL_BLOCKED, _f("ok_share", ">=", 1, 0.25, "everything delivered")),
        mitre=(T1566, IMPERSONATION), catalogue=("SND-008",), max_confidence="medium",
        note="Never high confidence: some genuine replies come from an address nobody wrote to."),
    PatternDef(
        "vendor_account_compromise", "Suspected compromise of a known correspondent", "attack", ("snd",),
        require=(_EXTERNAL, _f("established", "==", 1, text="a sender with history"),
                 _sig(_LURE, text="a lure in the subject")),
        any_of=(_sig("novel_source_net", text="a network this sender never used"),
                _sig("recipient_fanout", text="far more recipients than ever"),
                _sig("payment_lure:bank_details", text="new bank details")),
        support=(_sig(_LURE, 1.5, 2, "new bank details, or a lure in a sudden blast"),
                 _sig("novel_template", 0.5, text="a subject this sender never used"), _DELIVERED),
        mitre=(T1586, T1199, T1566, T1657), catalogue=("SND-007", "MSG-009"),
        note="A real correspondent's address that suddenly behaves differently. A genuine change of bank "
             "details looks the same: confirm it by phone."),
    PatternDef(
        "snowshoe_campaign", "Distributed campaign (one subject, many domains)", "attack", SENDERS,
        require=(_EXTERNAL, _sig("distributed_template", sev=2, text="the same subject from many domains")),
        support=(_sig(_LURE, 1.0, 2, "a lure in the subject"),
                 _sig("new_sender|new_domain", 1.0, text="a sender without history"),
                 _sig("blocked_mail", 0.5, text="partly blocked"), _DELIVERED),
        against=(_ALL_BLOCKED,),
        mitre=(T1583, T1566), catalogue=("COR-001",),
        note="Each domain sends little, so that no single one stands out."),
    PatternDef(
        "filter_evasion_retry", "Delivered after an earlier copy was blocked", "attack", SENDERS,
        require=(_EXTERNAL, _sig("delivered_after_block", sev=2, text="delivered after a block")),
        support=(_FIRST, _sig("delivered_after_block", 1.0, 3, "with a lure or an imitation"),
                 _sig(_LURE + "|" + _IMITATION, 1.5, 2, "a lure or an imitated name"),
                 _f("n_tpls", ">=", 2, 0.5, "{v:.0f} subjects tried")),
        against=(_ESTABLISHED, _ALL_BLOCKED,
                 _sig("distributed_template", 1.0, text="part of a wider campaign")),
        mitre=(T1566,), catalogue=("COR-002",),
        note="The sender changes something until a message gets through. Without a lure it is often "
             "ordinary bulk mail that is blocked now and then."),
    PatternDef(
        "adaptive_phish", "Suspected adaptive phishing (varied or changing wording; AI involvement unconfirmed)",
        "attack", SENDERS,
        require=(_EXTERNAL,),
        any_of=(_sig("adaptive_retry", sev=2, text="changed after a block, then delivered"),
                _sig("polymorphic_lure", sev=2, text="one lure in many different wordings")),
        # either signal is enough to list a session: the rest only ranks
        support=(_sig("new_sender|new_domain", 0.5, text="a sender without history"), _DELIVERED,
                 _sig("blocked_mail", 0.05, text="blocked mail of this sender"), _sig(_IMITATION, 0.05, text="an imitated name or domain"),
                 _sig("polymorphic_lure:fast", 0.05, text="a fast pace"),
                 _sig("polymorphic_lure:personalised", 0.05, text="names of recipients in the subjects")),
        against=(_ESTABLISHED, _ALL_BLOCKED),
        mitre=(T1566,), catalogue=("MSG-016", "COR-010"), max_confidence="medium",
        note="Behaviour only: a program that rewrites its text for every message can leave this trace, and so can "
             "templates, a paid service or a person. A trace has no message text, and AI use by itself is no sign "
             "of malice. Not evaluated when subjects are left out. T1588.007 (Obtain Capabilities: Artificial Intelligence) would fit only if AI use were "
             "confirmed, so it is not listed as a technique."),
    PatternDef(
        "recipient_harvest", "Recipient harvest", "attack", SENDERS,
        require=(_sig("recipient_harvest", text="many recipients that do not exist"),),
        support=(_f("failed_share", ">=", 0.7, 1.0, "{v:.0%} of the rows failed"),
                 _f("tpl_top_share", ">=", 0.5, 0.5, "one subject"),
                 _f("rcpts_per_msg", "<=", 5, 0.5, "{v:.0f} recipients per message")),
        mitre=(T1589,), catalogue=("RCP-001",),
        note="Guessing addresses. Edge blocking can hide most of it from the trace."),
    PatternDef(
        "mail_bomb", "Mailbox flooded with mail", "attack", ("rcp",),
        require=(_sig("inbound_flood", text="a flood of mail to one mailbox"),),
        support=(_f("n_sdoms", ">=", 30, 1.0, "{v:.0f} sender domains"),
                 _f("max_1h", ">=", 100, 0.5, "{v:.0f} messages in an hour")),
        mitre=(T1667,), catalogue=("RCP-003",),
        note="Often hides one message that matters, or precedes a call by a fake help desk."),
    PatternDef(
        "compromised_mailbox_outbound", "Suspected compromised mailbox sending outside", "attack", ("snd",),
        require=(_OWN, _f("n_ext_rcpts", ">=", 10, text="{v:.0f} external recipients"),
                 _sig("recipient_fanout|volume_spike|message_burst", text="far more mail than usual")),
        any_of=(_sig("novel_source_net", text="a network this mailbox never used"),
                _sig("reply_to_suspect", text="wrote to a suspect sender"),
                _sig("credential_lure", text="an account lure in the subject"),
                _sig("novel_recipients", sev=2, text="many recipients nobody here ever wrote to"),
                _sig("blocked_mail|delivery_failures", sev=2, text="blocked or failed mail")),
        support=(_sig("novel_source_net|novel_recipients", 2.0, 2, "a new network or unknown recipients"),
                 _sig("credential_lure|document_lure|blocked_mail|delivery_failures", 0.5,
                      text="a lure, or blocked or failed mail"),
                 _f("tpl_top_share", ">=", 0.6, 0.5, "{v:.0%} of the messages share one subject")),
        mitre=(T1078, T1586, T1566), catalogue=("RCP-002", "SND-007")),
    PatternDef(
        "internal_phish_spread", "Suspected internal phishing spread", "attack", ("snd",),
        require=(_OWN, _sig("internal_spread", sev=2, text="one new subject to many colleagues")),
        support=(_sig("internal_spread", 1.5, 3, "with a lure"),
                 _sig("novel_source_net", 0.25, text="a network this mailbox never used"),
                 _sig("recipient_fanout|reply_to_suspect|message_burst|volume_spike", 0.25,
                      text="other signs of misuse")),
        mitre=(T1534, T1078), catalogue=("COR-005",)),
    PatternDef(
        "auto_forward_exfil", "Suspected automatic forwarding outside", "attack", ("snd",),
        require=(_OWN, _sig("external_forwarding", sev=2, text="incoming mail sent on outside")),
        support=(_sig("external_forwarding", 1.0, 3, "to a free-mail or new address"),
                 _f("n_ext_rcpts", "<=", 3, 0.5, "{v:.0f} external recipients")),
        mitre=(T1114,), catalogue=("COR-003",),
        note="Inferred from paired messages; the mailbox rule itself is not in the trace."),
    PatternDef(
        "bulk_external_exfil", "Suspected bulk data sent outside", "attack", ("snd",),
        require=(_OWN, _sig("large_external_send", sev=2, text="much more data sent outside than usual")),
        support=(_f("n_ext_rcpts", "<=", 3, 1.0, "{v:.0f} external recipients"),
                 _sig("large_external_send:freemail|large_external_send:new", 1.0,
                      text="a free-mail or new recipient"),
                 _sig("unusual_hour|novel_source_net|novel_recipients", 0.5, text="other unusual behaviour")),
        mitre=(T1048,), catalogue=("MSG-011",)),
    PatternDef(
        "engaged_with_lure", "Mailbox wrote to a suspect sender", "attack", ("snd",),
        require=(_OWN, _sig("reply_to_suspect", text="wrote to a suspect sender")),
        support=(_f("reply_share", ">=", 0.01, 0.5, "{v:.0%} replies"),),
        mitre=(T1566,), catalogue=("COR-004",), max_confidence="medium",
        note="Someone answered. That is the only reaction of a recipient that a trace shows."),
    PatternDef(
        "threat_list_hit", "Sender on the threat list", "attack", SENDERS,
        require=(_sig("threat_list", text="on the operator's threat list"),),
        mitre=(T1566,), catalogue=("SND-009",)),
    # ================================================================================ abuse
    PatternDef(
        "unsolicited_bulk", "Unsolicited bulk mail", "abuse", SENDERS,
        require=(_EXTERNAL, _f("n_own_rcpts", ">=", 5, text="{v:.0f} own recipients"),
                 _f("established", "==", 0, text="a sender with little history")),
        any_of=(_sig("blocked_mail", text="partly or wholly blocked"),
                _sig("recipient_fanout", text="fan-out to many recipients")),
        support=(_f("tpl_top_share", ">=", 0.5, 1.0, "{v:.0%} of the messages share one subject"),
                 _sig("blocked_mail", 0.5, text="partly or wholly blocked"),
                 _f("lures", "==", 0, 1.0, "no lure in the subject")),
        against=(_sig(_IMITATION + "|distributed_template|threat_list", 1.5, text="an imitation or campaign"),
                 _ALL_BLOCKED),
        catalogue=("MSG-005", "RCP-002")),
    PatternDef(
        "backscatter", "Backscatter (bounces for mail never sent)", "abuse", SENDERS + ("rcp",),
        require=(_sig("bounce_flood", text="a flood of non-delivery reports"),),
        support=(_f("bounce_share", ">=", 0.8, 1.0, "{v:.0%} non-delivery reports"),),
        mitre=(SPOOFING,), catalogue=("MSG-007",),
        note="Usually someone else used an own address as the sender."),
    PatternDef(
        "misconfigured_sender", "Own system with failing mail", "abuse", ("snd",),
        require=(_OWN, _sig("delivery_failures", text="many failed deliveries")),
        support=(_f("tpl_top_share", ">=", 0.5, 1.0, "one repeated subject"),
                 _f("failed_share", ">=", 0.5, 0.5, "{v:.0%} of the rows failed")),
        against=(_sig("novel_source_net|recipient_fanout", 1.0, text="other signs of misuse"),),
        catalogue=("MSG-006",)),
    # =============================================================================== benign
    PatternDef(
        "newsletter", "Newsletter", "benign", SENDERS,
        require=(_EXTERNAL, _f("established", "==", 1, text="a sender with history"),
                 _f("n_own_rcpts", ">=", 10, text="{v:.0f} own recipients"),
                 _f("reply_share", "<=", 0.1, text="no replies")),
        support=(_f("tpl_top_share", ">=", 0.5, 1.0, "{v:.0%} of the messages share one subject"),
                 _f("ok_share", ">=", 0.8, 1.0, "{v:.0%} delivered"),
                 _f("max_10m", ">=", 10, 1.0, "{v:.0f} messages in ten minutes")),
        against=(_NOT_BENIGN,)),
    PatternDef(
        "automated_notifier", "Automated notifier", "benign", ("snd",),
        require=(_UNVARIED, _f("established", "==", 1, text="a sender with history"),
                 _f("n_tpls", "<=", 3, text="{v:.0f} subjects"),
                 _f("reply_share", "<=", 0, text="no replies"),
                 _f("rcpts_per_msg", "<=", 2, text="{v:.0f} recipients per message"),
                 _f("messages", ">=", 5, text="{v:.0f} messages")),
        support=(_f("ok_share", ">=", 0.9, 1.0, "{v:.0%} delivered"),
                 _f("tpl_top_share", ">=", 0.5, 1.0, "{v:.0%} of the messages share one subject"),
                 _f("n_rcpts", "<=", 9, 1.0, "{v:.0f} recipients")),
        against=(_NOT_BENIGN,)),
    PatternDef(
        "scheduled_report", "Scheduled report", "benign", ("snd",),
        require=(_UNVARIED, _f("established", "==", 1, text="a sender with history"),
                 _f("n_tpls", "<=", 2, text="{v:.0f} subjects"),
                 _f("messages", "<=", 4, text="{v:.0f} messages"),
                 _f("reply_share", "<=", 0, text="no replies")),
        any_of=(_f("rcpts_per_msg", ">=", 2, text="{v:.0f} recipients per message"),
                _sig("periodic_send", text="a fixed interval")),
        support=(_f("ok_share", ">=", 0.9, 1.0, "{v:.0%} delivered"),),
        against=(_NOT_BENIGN,)),
    PatternDef(
        "person_to_person", "Person-to-person mail", "benign", ("snd",),
        require=(_f("established", "==", 1, text="a sender with history"),
                 _f("rcpts_per_msg", "<=", 4, text="{v:.0f} recipients per message"),
                 _f("max_10m", "<=", 10, text="{v:.0f} messages in ten minutes")),
        any_of=(_VARIED, _f("n_tpls", ">=", 3, text="{v:.0f} subjects")),
        support=(_VARIED, _f("reply_share", ">=", 0.2, 0.5, "{v:.0%} replies"),
                 _f("tpl_top_share", "<=", 0.7, 0.5, "varied subjects"),
                 _f("ok_share", ">=", 0.8, 0.5, "{v:.0%} delivered")),
        against=(_NOT_BENIGN,)),
    PatternDef(
        "internal_broadcast", "Internal announcement", "benign", ("snd",),
        require=(_OWN, _f("n_own_rcpts", ">=", 30, text="{v:.0f} own recipients"),
                 _f("n_ext_rcpts", "<=", 0, text="no external recipients"),
                 _f("messages", "<=", 10, text="{v:.0f} messages")),
        support=(_f("ok_share", ">=", 0.9, 1.0, "{v:.0%} delivered"),
                 _f("established", "==", 1, 1.0, "a sender with history")),
        against=(_NOT_BENIGN,)),
    PatternDef(
        "group_expansion", "Mail to a distribution group", "benign", ("snd",),
        require=(_f("group_share", ">=", 0.5, text="{v:.0%} of the messages went to a group"),
                 _f("max_10m", "<=", 10, text="at most {v:.0f} messages in ten minutes")),
        support=(_f("ok_share", ">=", 0.9, 1.0, "{v:.0%} delivered"),
                 _f("established", "==", 1, 1.0, "a sender with history")),
        against=(_NOT_BENIGN,)),
    PatternDef(
        "transactional_mail", "Transactional mail", "benign", SENDERS,
        require=(_f("established", "==", 1, text="a sender with history"),
                 _f("n_rcpts", ">=", 5, text="{v:.0f} recipients"),
                 _f("rcpts_per_msg", "<=", 1.2, text="one recipient per message"),
                 _f("reply_share", "<=", 0.05, text="no replies")),
        support=(_f("ok_share", ">=", 0.9, 1.0, "{v:.0%} delivered"),
                 _f("n_tpls", "<=", 10, 1.0, "{v:.0f} subjects")),
        against=(_NOT_BENIGN,)),
)

for _p in LIBRARY:
    _p.validate()
