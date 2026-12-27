"""Progress lines for long commands: `EXCHANGEPRINT_PROGRESS {json}` on stderr, never in a report.

The stage ids and labels are shared with the page's job panel (jsexport writes them to tables.json,
splunk/ui/src/ui/components/progress-text.js reads them). `eta_secs` gives a time left only when it can be known.
"""
from __future__ import annotations

import json
import math
import sys
import time

TAG = "EXCHANGEPRINT_PROGRESS"

STAGES = (
    ("plan", "Estimating the window"),
    ("fetch", "Fetching from Splunk"),
    ("read", "Reading files"),
    ("sessions", "Building sessions"),
    ("fingerprint", "Fingerprinting sessions"),
    ("neighbours", "Scoring against the baseline"),
    ("patterns", "Matching patterns"),
    ("clusters", "Clustering sessions"),
    ("archetypes", "Finding archetypes"),
    ("campaigns", "Linking campaigns"),
    ("analyst", "Heuristic triage"),
    ("tables", "Building the sender and mailbox tables"),
    ("tune", "Tuning the outlier threshold"),
    ("save", "Saving the baseline"),
    ("verify", "Checking against the Python reference"),
)
LABELS = dict(STAGES)


def label(stage: str) -> str:
    """The label of a stage id (the id itself outside the list)."""
    return LABELS.get(stage, stage)


def eta_secs(done, total, secs, rate=None):
    """Seconds left in a stage, or None (never invented): a known total, at least 5 % done and
    3 s in; rounded up to 5 s below a minute and to whole minutes above."""
    if not total or total <= 0 or done is None or secs < 3:
        return None
    if done >= total or done < 0.05 * total:
        return None
    r = rate if rate is not None else done / secs
    if not r > 0 or not math.isfinite(r):
        return None
    raw = (total - done) / r
    return max(5, math.ceil(raw / 5) * 5) if raw < 60 else math.ceil(raw / 60) * 60


class Progress:
    """step(name, total) starts a stage, tick(done) reports within it (at most every `every`
    seconds), finish() closes the last one. Without a stream nothing is written."""

    def __init__(self, op: str = "none", stream=None, every: float = 0.5) -> None:
        self.op, self.stream, self.every = op, stream, every
        self.t0 = time.time()
        self.cur: list | None = None         # [name, started, total, done]
        self.last = 0.0

    def step(self, name: str, total: int | None = None) -> None:
        self.cur = [name, time.time(), total, 0]
        self._emit(True)

    def tick(self, done: int) -> None:
        if self.cur is not None:
            self.cur[3] = done
            self._emit()

    def finish(self) -> None:
        if self.cur is not None:
            self.cur = ["done", time.time(), None, 0]
            self._emit(True)
            self.cur = None

    def _emit(self, force: bool = False) -> None:
        if self.stream is None or self.cur is None:
            return
        now = time.time()
        if not force and now - self.last < self.every:
            return
        self.last = now
        name, started, total, done = self.cur
        msg = {"op": self.op, "step": name, "label": label(name), "done": done, "total": total,
               "elapsed": round(now - self.t0, 2)}
        eta = eta_secs(done, total, now - started)
        if eta is not None:
            msg["eta"] = eta
        try:
            self.stream.write(f"{TAG} {json.dumps(msg, separators=(',', ':'))}\n")
            self.stream.flush()
        except (OSError, ValueError):        # a closed stderr must never stop the analysis
            self.stream = None


def stderr(op: str) -> Progress:
    return Progress(op, sys.stderr)
