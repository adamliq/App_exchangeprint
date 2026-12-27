"""Wording lint: product text says only what a message trace can show, and nothing is left of the
web-log vocabulary of the template."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCOPE = ("exchangeprint", "splunk/ui/src", "splunk/app")
TEXT = {".py", ".js", ".mjs", ".jsx", ".json", ".conf", ".xml", ".html", ".txt", ".css", ".spec", ".meta"}

# claims that need data a trace does not have
CLAIMS = re.compile(
    r"\b(?:was|were|has been|have been|recipients?|users?) (?:opened|clicked|read)\b"
    r"|\b(?:SPF|DKIM|DMARC) (?:failed|fails|passed|failure)\b|\bmalicious (?:attachment|link)s? (?:found|detected|was|were)\b"
    r"|\b(?:credentials|passwords?) (?:were |was )?(?:stolen|harvested|entered by)\b"
    r"|\bspoofing confirmed\b|\bconfirmed (?:phishing|compromise|spoofing)\b|\bdelivered to (?:the )?inbox\b", re.I)
LEFTOVERS = re.compile(r"webprint|\bipstats\b|\bcs[-_]uri|\buser[- ]agents?\b|\bURI\b|\bweb ?shell|\bSQL injection\b"
                       r"|\bHTTP requests?\b.*\bbaseline\b|\bCDN\b|\bcrawler", re.I)


def _files():
    for s in SCOPE:
        for f in sorted((ROOT / s).rglob("*")):
            if f.suffix in TEXT and not {"__pycache__", "node_modules", "generated"} & set(f.parts):
                yield f


def _hits(rx) -> list[str]:
    out = []
    for f in _files():
        for n, line in enumerate(f.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            if len(line) < 2000 and (m := rx.search(line)):        # longer lines are built bundles
                out.append(f"{f.relative_to(ROOT)}:{n}: {m.group(0)}")
    return out


def test_no_claim_beyond_the_trace():
    assert not _hits(CLAIMS)


def test_no_web_log_vocabulary_left():
    assert not _hits(LEFTOVERS)


@pytest.mark.parametrize("text", ["the user clicked the link", "42 users opened it", "SPF failed for the sender",
                                  "the message was opened", "credentials stolen", "spoofing confirmed"])
def test_the_lint_sees_claims(text):
    assert CLAIMS.search(text)


def test_the_lint_lets_the_limits_be_stated():
    for text in ("a message trace shows no sign-in, no click and no mailbox rule", "spoofing suspected",
                 "delivered (may be in Junk)", "attachments are not in the trace"):
        assert not CLAIMS.search(text)


def test_every_chain_says_that_it_is_inferred():
    from exchangeprint.campaigns import BASIS, CAVEAT, STAGES
    assert "Inferred" in CAVEAT and "no sign-in" in CAVEAT
    assert set(BASIS.values()) == {"attempt"} and set(BASIS) < set(STAGES)


def test_analyst_advice_never_presumes_what_the_recipient_did():
    from exchangeprint.analyst import ACTIONS
    assert not [t for _, t in ACTIONS if CLAIMS.search(t)]
