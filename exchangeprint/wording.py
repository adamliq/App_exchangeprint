"""Many wordings of one lure, and changes made after a block (DESIGN.md section 17).

What a program that rewrites its text for every message leaves in a message trace: one new sender, or
a linked group of new senders, writes to many mailboxes about one theme and words most of the
subjects differently; or, once Exchange blocks its mail, wording, address, domain or network change
and mail on the same theme is delivered. Both are behaviour. A trace has no message text and cannot
show who or what wrote a subject, so nothing here says that AI was used, and words such as "ChatGPT"
in a subject count for nothing: the sender chose them.

Mail merge and ticket systems also send subjects that all differ. Two things tell them apart:
subjects are compared after digits, dates, addresses, links, reply prefixes and the recipient's name
are gone, and subjects with a common frame ("Ticket ... was updated") are one wording, however many
different words fill it. The comparison knows no language; the theme comes from the lure lexicon.
"""
from __future__ import annotations

import re
from collections import Counter
from typing import TYPE_CHECKING, Sequence

from .config import Context, domain_of, is_freemail, local_of
from .messages import Message
from .parser import BLOCKED

if TYPE_CHECKING:  # pragma: no cover
    from .baseline import Profiles

# lure -> theme. Urgency alone is no theme: it says how, not about what.
THEMES = {"credential": "credential", "bank_details": "money", "giftcard": "money", "payment": "money",
          "payroll": "money", "document": "document", "delivery": "delivery"}
RUN_GAP = 86400             # seconds of silence that end a run of mail
COMPARED = 300              # messages of a run in which varied wording is looked for, the first ones
COMPARISONS = 45_000        # of two subjects per run; after them a subject not seen before has no wording
SAME_WORDS = 0.5            # share of common words (Dice) that makes two subjects one wording
FRAME_SHARE = 0.5           # share of the subjects with one common pair of neighbouring words: mail merge
THEME_SHARE = 0.5           # share of the messages that name the theme
NET_SHARE = 0.75            # of a network's inbound mail that is about the theme: not a shared mail host
LINK_RCPTS = 3              # common mailboxes, and different recipient lists on both sides, that link a sender to a blocked one
LOOK_BACK = 50              # latest blocked senders per mailbox looked at for that
BLOCKED_SHARE = 0.6         # of the rows before a change
PAUSE = 600                 # seconds after which an old source with a new wording starts a new round
PACE_WINDOW = 600
NAMES_MAX = 5               # recipients of a message whose names are looked for in its subject
NAMED_MIN = 3               # different names that make a run personalised
ROUNDS, SAMPLES = 8, 6

_NOT_NAME = re.compile(r"[^a-z]+")
# scripts written without blanks: Thai to Myanmar, Khmer, kana, Han
_UNSPACED = re.compile(r"[\u0e00-\u109f\u1780-\u17ff\u3040-\u30ff\u3400-\u9fff]")
_BLANKS = frozenset("#@~")


def words_of(tpl: str, rcpts: Sequence[tuple] = ()) -> tuple[list[str], list[str]]:
    """(words of a subject template that can carry a wording, the recipient names left out). Digits,
    addresses and links are placeholders in a template already. A word of a script without blanks is
    read as its pairs of neighbouring characters."""
    names = {w for r in rcpts for w in _NOT_NAME.split(local_of(r[0])) if len(w) > 2} if len(rcpts) <= NAMES_MAX else ()
    out, named = [], []
    for w in tpl.split(" "):
        if w in names:
            named.append(w)
        elif w and w not in _BLANKS:
            if _UNSPACED.search(w) and len(w) > 2:
                out.extend(w[i:i + 2] for i in range(len(w) - 1))
            else:
                out.append(w)
    return out, named


def same_wording(a: Sequence[str], b: Sequence[str]) -> bool:
    """Half of the words in common, or a common beginning and end that make up half of the longer one:
    a slot that something else fills."""
    x, y = set(a), set(b)
    if 2 * len(x & y) >= SAME_WORDS * (len(x) + len(y)):
        return True
    n, m = min(len(a), len(b)), max(len(a), len(b))
    head = 0
    while head < n and a[head] == b[head]:
        head += 1
    tail = 0
    while tail < n - head and a[-1 - tail] == b[-1 - tail]:
        tail += 1
    return 2 * (head + tail) >= m


def framed(texts: Sequence[Sequence[str]]) -> bool:
    """One pair of neighbouring words, or one first word, stands in half of the texts."""
    seen: Counter = Counter()
    for t in texts:
        seen.update({*zip(["^", *t], t)})
    return max(seen.values(), default=0) >= FRAME_SHARE * len(texts)


def _themes_of(m: Message) -> set[str]:
    return {THEMES[k] for k in m.lures if k in THEMES}


class _Unit:
    """The inbound mail of one sender without history."""
    __slots__ = ("key", "sreg", "free", "msgs", "themes", "rcpts", "stopped", "first_block", "last_block")

    def __init__(self, m: Message) -> None:
        self.key, self.sreg, self.free = m.sender_key, m.sreg, is_freemail(m.sreg)
        self.msgs: list[Message] = []
        self.themes: Counter = Counter()
        self.rcpts: set[str] = set()
        self.stopped: set[str] = set()              # mailboxes for which a copy was blocked
        self.first_block = self.last_block = None

    def add(self, m: Message) -> None:
        self.msgs.append(m)
        for t in _themes_of(m):
            self.themes[t] += 1
        for addr, st, _ in m.rcpts:
            self.rcpts.add(addr)
            if st in BLOCKED:
                self.stopped.add(addr)
                self.last_block = m.ts
                if self.first_block is None:
                    self.first_block = m.ts

    def lists(self) -> int:
        """Different recipient lists: any number of messages to one distribution list is one."""
        return len({frozenset(r[0] for r in m.rcpts) for m in self.msgs})

    def about(self) -> list[str]:
        return sorted(t for t, n in self.themes.items() if n >= THEME_SHARE * len(self.msgs))


def _units(messages: Sequence[Message], profiles: "Profiles", ctx: Context, wrote_to) -> tuple[list[_Unit], Counter]:
    """(senders without history, the inbound messages per public network). As for the other marks,
    an address or domain that somebody here wrote to first is no stranger."""
    units: dict[str, _Unit | None] = {}
    per_net: Counter = Counter()
    least = ctx.cfg.min_history
    for m in messages:
        if m.direction != "inbound" or not m.sender or m.bounce:
            continue
        if m.ipc == "public":
            per_net[m.net] += 1
        if ctx.target and m.reply:                  # perhaps an answer to mail that is not here
            continue
        if m.sender_key not in units:
            stranger = (profiles.history("snd:" + m.sender_key) < least
                        and (is_freemail(m.sreg) or profiles.history("dom:" + m.sreg) < least)
                        and not wrote_to(m.sender, m.ts) and not profiles.was_contacted(m.sender))
            units[m.sender_key] = _Unit(m) if stranger else None
        u = units[m.sender_key]
        if u:
            u.add(m)
    return [u for u in units.values() if u], per_net


def _groups(units: list[_Unit], per_net: Counter, profiles: "Profiles", ctx: Context) -> list[tuple[list[_Unit], list[str]]]:
    """[(linked units, what links them)]. Links: one domain; one network that is new here and sends
    little else; or the mailboxes that got a blocked copy, for senders on the same theme. Everybody who writes to one
    distribution list has its mailboxes in common, so both sides must have chosen theirs."""
    parent = list(range(len(units)))
    why: list[tuple[int, str]] = []

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    def join(i: int, j: int, basis: str) -> None:
        a, b = find(i), find(j)
        if a != b:
            parent[max(a, b)] = min(a, b)
            why.append((i, basis))

    first: dict[str, int] = {}
    for i, u in enumerate(units):
        if not u.free:
            join(first.setdefault(u.sreg, i), i, "domain")
    on: dict[tuple[str, str], list[int]] = {}       # (theme, network) -> units
    share: Counter = Counter()
    for i, u in enumerate(units):
        if u.free:
            continue
        nets = Counter(m.net for m in u.msgs if m.ipc == "public")
        for t in u.about():
            for net, n in nets.items():
                on.setdefault((t, net), []).append(i)
                share[t, net] += n
    for (t, net), who in on.items():
        if len(who) > 1 and share[t, net] >= NET_SHARE * per_net[net] and not profiles.popularity("nets", net):
            for i in who[1:]:
                join(who[0], i, "network")
    stopped: dict[tuple[str, str], list[int]] = {}  # (theme, mailbox) -> units with a blocked copy
    for i, u in enumerate(units):                   # units come in the order of their first message
        for t in u.about():
            common: Counter = Counter(j for r in u.rcpts for j in stopped.get((t, r), ())[-LOOK_BACK:])
            for j in sorted(common):
                x = units[j]
                if (common[j] >= LINK_RCPTS and 2 * common[j] >= max(len(x.stopped), len(u.rcpts))
                        and x.first_block < u.msgs[0].ts <= x.last_block + ctx.cfg.after_block_window
                        and min(u.lists(), x.lists()) >= LINK_RCPTS):
                    join(j, i, "recipients")
            for r in u.stopped:
                stopped.setdefault((t, r), []).append(i)
    out: dict[int, tuple[list[_Unit], set[str]]] = {}
    for i, u in enumerate(units):
        out.setdefault(find(i), ([], set()))[0].append(u)
    for i, basis in why:
        out[find(i)][1].add(basis)
    return [(us, sorted(b)) for us, b in out.values()]


def _runs(units: list[_Unit]) -> list[list[Message]]:
    """The messages of a group in time order, cut where it is silent for a day."""
    ms = units[0].msgs if len(units) == 1 else sorted((m for u in units for m in u.msgs), key=lambda m: (m.ts, m.key))
    runs = [[ms[0]]]
    for m in ms[1:]:
        if m.ts - runs[-1][-1].ts > RUN_GAP:
            runs.append([])
        runs[-1].append(m)
    return runs


class _Wordings:
    """The subjects of a run, sorted into wordings. `of`: message key -> wording, by the first subject
    that is like it. `skipped`: messages without one because the comparisons were used up."""

    def __init__(self, ms: Sequence[Message]) -> None:
        left, self.skipped = COMPARISONS, 0
        self.of: dict[str, int] = {}
        self.texts: dict[tuple, int] = {}
        self.leaders: list[list[str]] = []
        self.names: set[str] = set()
        for m in ms:
            words, named = words_of(m.tpl, m.rcpts)
            self.names.update(named)
            if not words:
                continue
            text = tuple(words)
            if text not in self.texts:
                if left <= 0:
                    self.skipped += 1
                    continue
                i = next((i for i, x in enumerate(self.leaders) if same_wording(x, words)), len(self.leaders))
                if i == len(self.leaders):
                    self.leaders.append(words)
                left -= i + 1
                self.texts[text] = i
            self.of[m.key] = self.texts[text]


def _theme(ms: Sequence[Message]) -> tuple[str, int]:
    """(the theme that at least half of the messages name, how many name it), or ('', 0)."""
    seen = Counter(t for m in ms for t in _themes_of(m))
    best = min(seen, key=lambda t: (-seen[t], t), default="")
    return (best, seen[best]) if best and seen[best] >= THEME_SHARE * len(ms) else ("", 0)


def _samples(ms: Sequence[Message], w: _Wordings) -> list[str]:
    """The first redacted subject of each wording."""
    out: dict[int, str] = {}
    for m in ms:
        if m.key in w.of and m.subject:
            out.setdefault(w.of[m.key], m.subject)
    return list(out.values())[:SAMPLES]


def _facts(run: Sequence[Message], compared: int, theme: tuple[str, int], basis: list[str]) -> dict:
    """What both marks say about a run."""
    return {"theme": theme[0], "themed": theme[1], "linked_by": basis, "first_sender": run[0].sender, "messages": len(run), "compared": compared,
            "recipients": len({r[0] for m in run for r in m.rcpts}), "senders": len({m.sender_key for m in run}),
            "domains": len({m.sreg for m in run}), "networks": len({m.net for m in run if m.ipc == "public"}),
            "delivered": sum(m.n_ok for m in run), "blocked": sum(m.n_blocked for m in run)}


def _varied(run: Sequence[Message], basis: list[str], cfg, max_distinct) -> dict | None:
    """Most subjects of the run are worded differently, and without a common frame."""
    ms = run[:COMPARED]
    if len(run) < cfg.varied_wordings or len({m.tpl for m in ms}) < cfg.varied_wordings:
        return None
    w, theme = _Wordings(ms), _theme(ms)
    n, facts = len(w.leaders), _facts(run, len(ms), theme, basis)
    if (n < cfg.varied_wordings or n < cfg.varied_share * len(ms) or facts["recipients"] < cfg.varied_recipients
            or framed(list(w.texts)) or not theme[0] and facts["senders"] > 1):
        return None
    if basis == ["domain"] and 2 * facts["senders"] > len(run) and facts["blocked"] < cfg.adapt_blocked:
        return None                                 # the people of one firm, each with a letter or two
    pace = max_distinct([(m.ts, w.of[m.key]) for m in ms if m.key in w.of], PACE_WINDOW)
    return {**facts, "wordings": n, "max_wordings_10m": pace, "names": len(w.names), "samples": _samples(ms, w)}


class _Round:
    """Mail of one source between two changes."""

    def __init__(self, at: int, changed: list[str]) -> None:
        self.at, self.changed = at, changed         # `at`: where in the run it begins
        self.msgs: list[Message] = []


CHANGES = ("wording", "sender", "domain", "network")


def _rounds(ms: Sequence[Message], w: _Wordings) -> list[_Round]:
    """A round begins with a source (address and network) that is new to the run, and when a known one
    comes back after a pause with a wording that is new."""
    seen: dict[str, set] = {k: set() for k in CHANGES}
    rounds: list[_Round] = []
    last: dict[tuple[str, str], _Round] = {}
    before = None
    for at, m in enumerate(ms):
        has = {"wording": w.of.get(m.key), "sender": m.sender_key, "domain": m.sreg, "network": m.net if m.ipc == "public" else None}
        new = [k for k in CHANGES if has[k] is not None and has[k] not in seen[k]]
        r = last.get((m.sender_key, m.net))
        if r is None or "wording" in new and before is not None and m.ts - before > PAUSE:
            r = last[m.sender_key, m.net] = _Round(at, new)
            rounds.append(r)
        r.msgs.append(m)
        for k in CHANGES:
            if has[k] is not None:
                seen[k].add(has[k])
        before = m.ts
    return rounds


def _adapted(run: Sequence[Message], basis: list[str], cfg) -> dict | None:
    """Most of the mail was blocked; then a source or the wording changed, the old ones fell silent, and
    most of the mail was delivered."""
    theme = _theme(run)
    if not theme[0] or len({m.tpl for m in run}) < 2:       # one subject from many sources is `distributed`
        return None
    w = _Wordings(run)
    rounds = _rounds(run, w)
    hits: list[tuple[int, int]] = []        # the rounds from the last block to the one that decides
    boxes: Counter = Counter()              # mailboxes with a blocked copy, among run[lo:hi]
    lo = hi = stopped = through = 0
    silent, last_stop = float("-inf"), -1   # end of the earlier rounds; the last of them with a block

    def count(m: Message, sign: int) -> None:
        nonlocal stopped, through
        stopped, through = stopped + sign * m.n_blocked, through + sign * m.n_ok
        for a, st, _ in m.rcpts:
            if st in BLOCKED:
                boxes[a] += sign
                if not boxes[a]:
                    del boxes[a]

    for i, r in enumerate(rounds):
        start = r.msgs[0].ts
        while hi < r.at:                    # the mail before the round
            count(run[hi], 1)
            hi += 1
        while lo < hi and start - run[lo].ts > cfg.after_block_window:
            count(run[lo], -1)
            lo += 1
        got, held = sum(m.n_ok for m in r.msgs), sum(m.n_blocked for m in r.msgs)
        if (r.changed and silent <= start and last_stop > (hits[-1][1] if hits else -1)       # else still the same way through
                and len(boxes) >= cfg.adapt_blocked and stopped >= BLOCKED_SHARE * (stopped + through)
                and got >= cfg.adapt_blocked and got >= BLOCKED_SHARE * (got + held)):
            hits.append((last_stop + 1, i))
        silent = max(silent, r.msgs[-1].ts)
        if held:
            last_stop = i
    if not hits:
        return None
    new = [i for a, b in hits for i in range(a, b + 1)]
    seen = {i for i in new if any(m.n_ok for m in rounds[i].msgs)}
    before = [m for r in rounds[:hits[0][0]] for m in r.msgs]
    after = [m for r in rounds[hits[0][0]:] for m in r.msgs]
    # the first try, what got through, what was blocked just before, then the others as they come
    listed = list(dict.fromkeys([0, *sorted(seen), *(a - 1 for a, _ in hits), *range(min(ROUNDS, len(rounds)))]))[:ROUNDS]
    return {**_facts(run, len(run) - w.skipped, theme, basis), "changed": [k for k in CHANGES if any(k in rounds[i].changed for i in new)],
            "times": len(hits), "n_rounds": len(rounds),
            "blocked_before": sum(m.n_blocked for m in before), "delivered_after": sum(m.n_ok for m in after),
            "first_block": min(m.ts for m in before if m.n_blocked), "first_ok": min(m.ts for m in after if m.n_ok),
            "rounds": [_round_dict(i, rounds[i], w, i in seen) for i in sorted(listed)]}


def _round_dict(i: int, r: _Round, w: _Wordings, hit: bool) -> dict:
    ms = r.msgs
    return {"n": i + 1, "start": ms[0].ts, "end": ms[-1].ts, "sender": ms[0].sender, "network": ms[0].net if ms[0].ipc == "public" else "",
            "messages": len(ms), "delivered": sum(m.n_ok for m in ms), "blocked": sum(m.n_blocked for m in ms),
            "wordings": len({w.of[m.key] for m in ms if m.key in w.of}),
            "subject": next((m.subject for m in ms if m.subject), ""), "changed": r.changed, "adapted": hit}


def mark(aggs, messages: Sequence[Message], profiles: "Profiles", ctx: Context, wrote_to, max_distinct) -> None:
    """Put `varied` and `adapted` on the sessions whose mail they are about; on copies (dom:, net:) only
    when they are about half of their mail. Nothing without subjects, and nothing while the first
    baseline is built: everybody is new there."""
    cfg = ctx.cfg
    if cfg.subject_mode == "none" or not profiles.n_sessions and not ctx.cold:
        return
    units, per_net = _units(messages, profiles, ctx, wrote_to)
    hit: dict[str, dict[str, dict]] = {"varied": {}, "adapted": {}}
    for group, basis in _groups(units, per_net, profiles, ctx):
        for run in _runs(group):
            varied = _varied(run, basis, cfg, max_distinct)
            if varied:
                hit["varied"].update((m.key, varied) for m in run)
            if any(m.n_blocked for m in run) and any(m.n_ok for m in run):
                adapted = _adapted(run, basis, cfg)
                if adapted:
                    hit["adapted"].update((m.key, adapted) for m in run)
        for part in (p for u in group if len(group) > 1 for p in _runs([u])):
            if not any(m.key in hit["varied"] for m in part):       # repeats of linked senders hide nobody
                varied = _varied(part, [], cfg, max_distinct)
                if varied:
                    hit["varied"].update((m.key, varied) for m in part)
    for name, by_key in hit.items():
        if not by_key:
            continue
        for a in aggs:
            if a.kind == "rcp":
                continue
            got = [by_key[v.message.key] for v in a.msgs if v.message.key in by_key]
            if got and (a.kind == "snd" or 2 * len(got) >= a.messages):
                a.marks[name] = dict(got[0])


def group_key(a) -> str:
    """What the sessions of one linked group share (campaigns), or ''."""
    m = a.marks.get("adapted") or a.marks.get("varied")
    return f"{m['theme']}|{m['first_sender']}" if m and m["theme"] else ""
