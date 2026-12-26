"""How a session was sent (person, automated, bulk) and what Exchange did with it.

Both are descriptions for the reader. The sending mode never changes a score: automation is not
a sign of malice, and most good mail is automated.
"""
from __future__ import annotations

from typing import Mapping

MIN_MESSAGES = 5


def outcome(kind: str, own: bool, status: Mapping[str, int]) -> str:
    """`sent` for an own sender (not a forged one); else what happened to the rows: none, blocked,
    partly_delivered or delivered (which may mean Junk)."""
    if kind == "snd" and own:
        return "sent"
    ok = status.get("delivered", 0)
    blocked = status.get("spam", 0) + status.get("quarantined", 0)
    if ok:
        return "partly_delivered" if blocked or status.get("failed", 0) else "delivered"
    return "blocked" if blocked else "none"


def sending(agg, timing: str, f: Mapping) -> dict:
    """{mode: person | automated | bulk | mixed | unknown, reasons[]} of a session. `f` holds the
    features of its fingerprint."""
    n = agg.messages
    if agg.kind in ("net", "rcp"):
        return {"mode": "unknown", "reasons": ["not one sender"]}
    if n < MIN_MESSAGES:
        return {"mode": "unknown", "reasons": [f"fewer than {MIN_MESSAGES} messages"]}
    person, auto, bulk = [], [], []
    if f["reply_share"] >= 0.2:
        person.append(f"{f['reply_share'] * 100:.0f}% replies or forwards")
    if f["n_tpls"] >= 3 and f["n_tpls"] >= 0.4 * n:
        person.append(f"{f['n_tpls']} different subjects in {n} messages")
    if timing == "interactive" and agg.gap_cv is not None and agg.gap_cv >= 0.7:
        person.append("irregular gaps of minutes")
    if timing in ("periodic", "machine"):
        auto.append("a fixed interval" if timing == "periodic" else "gaps of seconds")
    if f["tpl_top_share"] >= 0.8:
        auto.append("one repeated subject")
    if f["reply_share"] == 0:
        auto.append("no replies")
    if f["n_rcpts"] >= 20 and f["tpl_top_share"] >= 0.6:
        bulk.append(f"mostly one subject, {f['n_rcpts']} recipients")
    if f["rcpts_per_msg"] >= 20:
        bulk.append(f"{f['rcpts_per_msg']:.0f} recipients per message")
    if bulk and len(person) < 2:
        return {"mode": "bulk", "reasons": bulk}
    if len(person) >= 2 and len(auto) >= 2:
        return {"mode": "mixed", "reasons": person + auto}
    if len(person) >= 2:
        return {"mode": "person", "reasons": person}
    if len(auto) >= 2:
        return {"mode": "automated", "reasons": auto}
    return {"mode": "unknown", "reasons": ["no clear signs"]}
