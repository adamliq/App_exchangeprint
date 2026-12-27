"""Message trace records -> Row, one per recipient of a message.

Reads both shapes the Splunk add-on writes (`o365:reporting:messagetrace` with PascalCase keys,
`o365:graph:messagetrace` with camelCase keys and lower-case statuses), Splunk exports of them
and CSV. Bad data never raises: it is counted by reason in `stats`.

Subjects are attacker-written and may hold personal data. A Row keeps the redacted subject, the
template and the lures, never the raw text. All regular expressions are ASCII-explicit so that
the JavaScript engine matches the same characters.
"""
from __future__ import annotations

import csv
import gzip
import io
import re
import sys
import unicodedata
import zlib
from collections import Counter
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import BinaryIO, Iterable, Iterator

from . import jsonio, lexicons
from .config import CACHE, SRS, Config, norm_addr, norm_ip, sender_key
from .embed import token_hash
from .target import Sieve

STATUSES = ("delivered", "failed", "spam", "quarantined", "expanded", "resolved", "pending",
            "getting_status", "none", "recalled", "other")
OK = frozenset({"delivered"})
BLOCKED = frozenset({"spam", "quarantined"})
FAILED = frozenset({"failed"})
TRANSIENT = frozenset({"pending", "getting_status"})
STRUCTURAL = frozenset({"expanded", "resolved", "none"})

_STATUS = {"delivered": "delivered", "failed": "failed", "filteredasspam": "spam",
           "quarantined": "quarantined", "expanded": "expanded", "resolved": "resolved",
           "pending": "pending", "gettingstatus": "getting_status", "recalled": "recalled",
           "none": "none"}
_FINALITY = {"getting_status": 0, "pending": 1}      # every other status is final: 2

STAT_KEYS = ("records", "rows", "bad_json", "bad_record", "truncated", "no_time", "bad_time",
             "no_recipient", "duplicates", "status_upgraded", "unknown_status")


@dataclass(slots=True, frozen=True)
class Row:
    key: str                # trace id, or MessageId|sender|time when there is none
    recipient: str
    ts: float               # epoch seconds
    status: str             # one of STATUSES
    sender: str             # "" for the null sender; 'srs=<claimed domain>=<user>@<forwarder>'
    sender_key: str
    bounce: bool            # null sender, or postmaster@, mailer-daemon@ and the like anywhere
    srs: bool
    via_addr: str           # the forwarding mailbox, when an SRS sender names it
    tpl: str
    subject: str            # redacted
    lures: tuple[str, ...]
    reply: bool
    forward: bool
    size: int
    ip: str
    to_ip: str
    mid: str
    org: str

    def order(self) -> tuple:
        """Total order of the rows of one (message, recipient): decides ties."""
        return (self.ts, self.status, self.sender, self.via_addr, self.tpl, self.subject,
                self.reply, self.forward, self.size, self.ip, self.to_ip, self.mid, self.org)


# ------------------------------------------------------------------------------- subjects

_CONTROL = re.compile(r"[\u0000-\u001f\u007f-\u009f\u2028\u2029]")
_INVISIBLE = re.compile(f"[{lexicons.INVISIBLE}]")
_DIGITS = {z + i: str(i) for z in lexicons.DIGIT_ZEROS for i in range(10)}
_PREFIX = re.compile(r" *(?:(re|aw|sv|automatic reply|automatische antwort|auto(?:-| )?reply|out of office"
                     r"|accepted|declined|tentative)|(fwd?|wg|tr))(?:\[[0-9]{1,3}\])? *: *| *\[external\] *")
_ADDRESS = re.compile(r"[^@]@[^@]")
_LINK = re.compile(r"://|[a-z0-9-]\.[a-z]{2,}")
_DIGIT = re.compile(r"[0-9]")
# ASCII punctuation and blanks, then the Latin-1, general and CJK punctuation that subjects use
_PUNCT = re.compile(r"[\u0000-\u002f\u003a-\u0040\u005b-\u0060\u007b-\u00a9\u00ab-\u00b1\u00b4"
                    r"\u00b6-\u00b8\u00bb\u00bf\u00d7\u00f7\u2010-\u2027\u2030-\u205e\u3000-\u3003"
                    r"\u3008-\u3011]+")
MAX_SUBJECT = 512           # characters looked at
MAX_TEMPLATE = 80
MAX_REDACTED = 120


@dataclass(slots=True, frozen=True)
class Subject:
    tpl: str
    redacted: str
    lures: tuple[str, ...]
    reply: bool
    forward: bool


def _clean(s: str) -> str:
    """Control characters become blanks; NFKC; invisible characters and direction marks vanish (after
    NFKC, which makes some); digits of every script become 0-9."""
    s = _CONTROL.sub(" ", s[:MAX_SUBJECT])
    if s.isascii():
        return s
    s = _INVISIBLE.sub("", unicodedata.normalize("NFKC", s))
    return unicodedata.normalize("NFKC", s).translate(_DIGITS)


def _strip_prefixes(s: str) -> tuple[str, bool, bool]:
    """(rest, reply, forward) of a cleaned, lower-case subject."""
    reply = forward = False
    while m := _PREFIX.match(s):
        reply = reply or m.group(1) is not None
        forward = forward or m.group(2) is not None
        s = s[m.end():]
    return s, reply, forward


def _template(s: str) -> str:
    """The template of a cleaned, lower-case subject without its reply prefixes."""
    out: list[str] = []
    for tok in s.split(" "):
        if _ADDRESS.search(tok):
            words = ["@"]
        elif _LINK.search(tok):
            words = ["~"]
        elif _DIGIT.search(tok):
            words = ["#"]
        else:
            words = _PUNCT.sub(" ", tok).split(" ")
        for w in words:
            if w and not (w == "#" and out and out[-1] == "#"):
                out.append(w)
    return " ".join(out)[:MAX_TEMPLATE].rstrip(" ")


def subject_words(s: str) -> str:
    """Lower-case words of a cleaned subject, one blank between and around them."""
    return " " + " ".join(w for w in _PUNCT.sub(" ", s).split(" ") if w) + " "


_LURES = tuple((k, tuple(f" {p} " for p in lexicons.LURES[k])) for k in sorted(lexicons.LURES))


_LATIN = re.compile(r"[a-z]")
_LETTERS = {**{c: a for c, a in lexicons.CONFUSABLES.items() if ord(c) > 127},
            **dict.fromkeys(lexicons.LOOKS_LIKE_I, "i")}


def _unmask(word: str) -> str:
    """A word that mixes Latin letters with look-alikes of other scripts, in Latin letters."""
    if word.isascii() or not _LATIN.search(word):
        return word
    return "".join(_LETTERS.get(c, c) for c in word)


def _lures(words: str) -> tuple[str, ...]:
    if not words.isascii():
        words += " ".join(map(_unmask, words.split(" ")))
    return tuple(k for k, phrases in _LURES if any(p in words for p in phrases))


_LONG_DIGITS = re.compile(r"[0-9]{4,}")


def _redact(s: str) -> str:
    """The displayable form of a cleaned subject (case kept)."""
    out = []
    for tok in s.split(" "):
        if not tok:
            continue
        if _ADDRESS.search(tok):
            out.append("@")
        elif len(tok) >= 20:
            out.append("\u2026")
        else:
            out.append(_LONG_DIGITS.sub("#", tok))
    return " ".join(out)[:MAX_REDACTED].rstrip(" ")


def _hashed(tpl: str) -> str:
    """Stand-in for a template that must not be shown: '~h<16 hex>w<words>'."""
    return f"~h{token_hash(tpl):08x}{token_hash('+' + tpl):08x}w{tpl.count(' ') + 1}" if tpl else ""


def tpl_words(tpl: str) -> int:
    """Number of words of a template, hashed or not."""
    if tpl[:2] == "~h" and "w" in tpl:
        return int(tpl[tpl.rfind("w") + 1:])
    return tpl.count(" ") + 1 if tpl else 0


@lru_cache(maxsize=CACHE)
def read_subject(raw: str, mode: str = "redacted") -> Subject:
    """Everything the engine keeps of a subject. mode 'none' blanks the text and hashes the
    template."""
    s = _clean(raw)
    low, reply, forward = _strip_prefixes(s.lower())
    tpl, red = _template(low), _redact(s)
    if mode == "none":
        tpl, red = _hashed(tpl), ""
    return Subject(tpl, red, _lures(subject_words(low)), reply, forward)


def subject_template(s: str) -> str:
    return read_subject(s).tpl


def lures(s: str) -> list[str]:
    return list(read_subject(s).lures)


def redact_subject(s: str) -> str:
    return read_subject(s).redacted


# -------------------------------------------------------------------------------- senders

_BOUNCE = re.compile(r"(?:postmaster|mailer-daemon|microsoftexchange[0-9a-f]{8,})(@.*)?")
_BATV = re.compile(r"(?:prvs=[0-9a-z]+=|btv1==[^=@]+==)([^@]+@.+)")
_SRS = re.compile(r"([^@]*)\+srs=[^=@]+=[^=@]+=([^=@]+)=([^@]+)@(.+)")
_SRS0 = re.compile(r"srs0[=+-][^=@]+=[^=@]+=([^=@]+)=([^@]+)@(.+)")
_SRS1 = re.compile(r"srs1[=+-][^=@]+=[^=@]+=[=+-][^=@]+=[^=@]+=([^=@]+)=([^@]+)@(.+)")
_SRS_BOUNCE = re.compile(r"[^@]*\+srs=[^=@]+=[^=@]+@(.+)")


@lru_cache(maxsize=CACHE)
def read_sender(raw: str) -> tuple[str, bool, bool, str]:
    """(sender, bounce, srs, forwarding mailbox) of a claimed envelope sender. The original sender
    in an SRS address is only a claim of the domain that forwards, so that domain stays the
    sender's: 'srs=<original domain>=<user>@<forwarder>'."""
    s = norm_addr(raw)
    if m := _BATV.fullmatch(s):
        s = m.group(1)
    if m := _SRS.fullmatch(s):
        who, dom, user, via = m.groups()
        via_addr = f"{who}@{via}" if who and who != "bouncesetr" else ""
        return f"{SRS}{dom}={user}@{via}", False, True, via_addr
    if m := _SRS0.fullmatch(s) or _SRS1.fullmatch(s):
        dom, user, via = m.groups()
        return f"{SRS}{dom}={user}@{via}", False, True, ""
    if m := _SRS_BOUNCE.fullmatch(s):
        return f"bounces@{m.group(1)}", True, True, ""
    if m := _BOUNCE.fullmatch(s):
        return (s if m.group(1) else ""), True, False, ""
    return s, not s, False, ""


# ---------------------------------------------------------------------------------- values

_MISSING = frozenset({"", "-", "null", "none"})
_SURROGATE = re.compile(r"[\ud800-\udfff]")
_BLANKS = " \t\r\n"


def _str(v) -> str:
    """Text of a field, '' when missing. A Splunk multi-value (a list, or lines in CSV) is one
    value extracted twice: the first is taken."""
    if type(v) is list:
        v = v[0] if v else ""
    if type(v) is not str:
        return str(v) if type(v) is int else ""
    v = v.strip(_BLANKS)
    if "\n" in v:
        v = v[:v.index("\n")].rstrip(_BLANKS)
    if len(v) <= 4 and v.lower() in _MISSING:
        return ""
    return _SURROGATE.sub("\ufffd", v) if not v.isascii() else v


_INT = re.compile(r"[0-9]{1,15}(?:\.[0-9]*)?")


def _int(v) -> int:
    """A size in bytes; 0 when missing or unreadable."""
    if type(v) is float:
        return int(v) if 0 <= v < 1e15 else 0
    if type(v) is int:
        return v if 0 <= v < 10 ** 15 else 0
    s = _str(v)
    return int(s.split(".")[0]) if _INT.fullmatch(s) else 0


_ISO = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})[T ]([0-9]{2}):([0-9]{2}):([0-9]{2})"
                  r"(?:\.([0-9]*))? ?(?:(Z|z|UTC|GMT)|([+-])([0-9]{2}):?([0-9]{2}))?")
_EPOCH = re.compile(r"([0-9]{9,10})(?:\.([0-9]*))?")
_DIM = (0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)


def _days_from_civil(y: int, m: int, d: int) -> int:
    """Days since 1970-01-01 (Howard Hinnant's algorithm)."""
    y -= m <= 2
    era = y // 400
    yoe = y - era * 400
    doy = (153 * (m + (-3 if m > 2 else 9)) + 2) // 5 + d - 1
    return era * 146097 + yoe * 365 + yoe // 4 - yoe // 100 + doy - 719468


def parse_time(s: str) -> float | None:
    """ISO 8601 with any number of fractional digits (six are used), 'Z', an offset or nothing
    (UTC), or epoch seconds -> epoch seconds from integer microseconds. None when it is not a
    time after 1970."""
    m = _ISO.fullmatch(s)
    if m:
        y, mo, d, hh, mi, ss = (int(x) for x in m.groups()[:6])
        if not 1 <= mo <= 12 or hh > 23 or mi > 59 or ss > 59:
            return None
        leap = mo == 2 and (y % 4 == 0 and (y % 100 != 0 or y % 400 == 0))
        if not 1 <= d <= _DIM[mo] + leap:
            return None
        secs = _days_from_civil(y, mo, d) * 86400 + hh * 3600 + mi * 60 + ss
        if m.group(9):
            off = int(m.group(10)) * 3600 + int(m.group(11)) * 60
            secs += off if m.group(9) == "-" else -off
        frac = m.group(7) or ""
    else:
        m = _EPOCH.fullmatch(s)
        if not m:
            return None
        secs, frac = int(m.group(1)), m.group(2) or ""
    if secs <= 0:
        return None
    return (secs * 1_000_000 + int((frac + "000000")[:6])) / 1_000_000


# --------------------------------------------------------------------------------- records

# field -> accepted keys, lower case, in order of preference
ALIASES = {
    "org": ("organization", "org"),
    "mid": ("messageid", "message_id"),
    "tid": ("messagetraceid", "traceid", "internal_message_id", "id"),
    "time": ("received", "receiveddatetime"),
    "time2": ("_time", "time"),
    "sender": ("senderaddress", "sender", "src_user"),
    "recipient": ("recipientaddress", "recipient"),
    "subject": ("subject",),
    "status": ("status",),
    "fromip": ("fromip", "src"),
    "toip": ("toip", "dest"),
    "size": ("size",),
}
_FIELDS = tuple(ALIASES)
_TIME, _RECIPIENT = _FIELDS.index("time"), _FIELDS.index("recipient")
SENTINEL = "~end"           # last row of the Splunk app's own CSV exports


@lru_cache(maxsize=4096)
def _plan(keys: tuple) -> tuple[tuple[str, ...], ...]:
    """For each field, the keys of this record shape that may hold it, best first."""
    low: dict[str, str] = {}
    for k in keys:
        if isinstance(k, str):
            low.setdefault(k.lower(), k)
    return tuple(tuple(low[a] for a in ALIASES[f] if a in low) for f in _FIELDS)


def _unwrap(rec):
    """The trace record inside a Splunk export: {"result": {...}} and a JSON `_raw`."""
    if isinstance(rec, dict) and isinstance(rec.get("result"), dict):
        rec = rec["result"]
    if not isinstance(rec, dict):
        return None
    raw = rec.get("_raw")
    if isinstance(raw, str) and raw.lstrip()[:1] == "{":
        plan = _plan(tuple(rec))
        if not (plan[_TIME] and plan[_RECIPIENT]):
            try:
                inner = jsonio.loads(raw)
            except ValueError:
                return rec
            if isinstance(inner, dict):
                return {**{k: v for k, v in rec.items() if k == "_time"}, **inner}
    return rec


def _key(tid, mid: str, who: str, ts: float) -> str:
    """The message of a record: its trace id, or what stands in for one."""
    return _str(tid).lower()[:64] or f"{mid}|{who}|{int(ts * 1e6 + 0.5)}"


def parse_record(rec, cfg: Config, stats: Counter, sieve=None) -> Row | None:
    """One record -> Row, or None with the reason counted in `stats`. Never raises. `sieve`
    (target.Sieve): the records it does not take are counted there alone."""
    rec = _unwrap(rec)
    if rec is None:
        stats["records"] += 1
        stats["bad_record"] += 1
        return None
    plan = _plan(tuple(rec))
    val = []
    for names in plan:
        v = ""
        for name in names:
            v = rec[name]
            if type(v) is float or _str(v):
                break
        val.append(v)
    org, mid, tid, time, time2, sender, recipient, subject, status, fromip, toip, size = val
    time = _str(time)
    if time == SENTINEL:
        return None
    if not (plan[_TIME] or plan[_RECIPIENT]):
        stats["records"] += 1
        stats["bad_record"] += 1
        return None
    ts = parse_time(time)
    if ts is None:
        ts = parse_time(repr(time2) if type(time2) is float else _str(time2))
    if sieve and not sieve.takes(ts, norm_ip(_str(fromip)), lambda: _key(tid, _str(mid)[:320], read_sender(_str(sender))[0], ts)):
        return None
    stats["records"] += 1
    if ts is None:
        stats["no_time"] += 1
        return None
    rcpt = norm_addr(_str(recipient))
    if not rcpt:
        stats["no_recipient"] += 1
        return None
    raw_status = _str(status).lower().replace("_", "").replace(" ", "") or "none"
    st = _STATUS.get(raw_status)
    if st is None:
        stats["unknown_status"] += 1
        st = "other"
    who, bounce, srs, via_addr = read_sender(_str(sender))
    sub = read_subject(_str(subject), cfg.subject_mode)
    mid = _str(mid)[:320]
    intern = sys.intern
    return Row(_key(tid, mid, who, ts), intern(rcpt), ts, st, who, sender_key(who), bounce, srs, via_addr, sub.tpl,
               sub.redacted, sub.lures, sub.reply, sub.forward, _int(size),
               intern(norm_ip(_str(fromip))), intern(norm_ip(_str(toip))), mid,
               intern(_str(org).lower()[:255]))


# ----------------------------------------------------------------------------------- input

_CONTAINERS = ("value", "records", "results")
MAX_NESTING = 8


def _unpack(obj, stats: Counter, depth: int = 0) -> Iterator:
    """Records of a parsed JSON value: a list, {"value": [...]}, {"records": [...]},
    {"results": [...]} or one record. Lists nested deeper than MAX_NESTING are no export."""
    items = obj if isinstance(obj, list) else None
    if isinstance(obj, dict):
        items = next((obj[k] for k in _CONTAINERS if isinstance(obj.get(k), list)), None)
    if items is None:
        yield obj
    elif depth >= MAX_NESTING:
        stats["bad_json"] += 1
    else:
        for x in items:
            yield from _unpack(x, stats, depth + 1)


def _json_or_bad(b: bytes, stats: Counter) -> Iterator:
    try:
        obj = jsonio.loads(b)
    except ValueError:
        stats["bad_json"] += 1
        return
    yield from _unpack(obj, stats)


def iter_records(fp: BinaryIO, stats: Counter) -> Iterator:
    """Records of one JSON array, NDJSON, whole-file JSON or CSV stream, told apart by the first
    character that is not blank."""
    head = fp.peek(65536)[:65536]
    if head[:3] == jsonio.BOM:
        fp.read(3)
        head = head[3:]
    first = head.lstrip()[:1]
    if first == b"[":
        try:
            for el in jsonio.iter_array(fp):
                yield from _json_or_bad(el, stats)
        except jsonio.Truncated:
            stats["truncated"] += 1
    elif first == b"{":
        yield from _iter_lines(fp, stats)
    elif first:
        text = io.TextIOWrapper(fp, encoding="utf-8", errors="replace", newline="")
        csv.field_size_limit(1 << 27)
        rows = csv.DictReader(line.replace("\0", "") for line in text)
        while True:
            try:
                rec = next(rows)
            except StopIteration:
                return
            except csv.Error:
                stats["bad_record"] += 1
                continue
            rec.pop(None, None)                # more cells than headings
            yield rec


def _iter_lines(fp: BinaryIO, stats: Counter) -> Iterator:
    """NDJSON; when its first line is not a complete value, the stream is one JSON document."""
    line = fp.readline()
    while not line.strip():
        line = fp.readline()
    try:
        obj = jsonio.loads(line)
    except ValueError:
        rest = fp.readline()
        while rest and not rest.strip():
            rest = fp.readline()
        if rest.lstrip()[:1] != b"{" or line.rstrip()[-1:] in (b"[", b"{", b",", b":"):  # it goes on
            yield from _json_or_bad(line + rest + fp.read(), stats)
            return
        stats["bad_json"] += 1
        line = rest
    else:
        yield from _unpack(obj, stats)
        line = fp.readline()
    while line:
        if line.strip():
            yield from _json_or_bad(line, stats)
        line = fp.readline()


def dedupe(rows: Iterable[Row], stats: Counter, sparse: bool = False) -> list[Row]:
    """One row per (message, recipient): the most final status wins, then the smaller row. The
    result is sorted by (time, key, recipient), whatever the input order. `sparse`: the mail of one
    address, where a few rows after a long silence are no wrong dates."""
    best: dict[tuple[str, str], Row] = {}
    lowest: dict[tuple[str, str], int] = {}      # keys seen in a transient status
    n = 0
    for r in rows:
        n += 1
        k = (r.key, r.recipient)
        f = _FINALITY.get(r.status, 2)
        if f < 2:
            lowest[k] = min(f, lowest.get(k, 2))
        old = best.get(k)
        if old is None:
            best[k] = r
            continue
        fo = _FINALITY.get(old.status, 2)
        if f > fo or f == fo and r.order() < old.order():
            best[k] = r
    stats["duplicates"] += n - len(best)
    stats["status_upgraded"] += sum(_FINALITY.get(best[k].status, 2) > f for k, f in lowest.items())
    out = in_time(sorted(best.values(), key=lambda r: (r.ts, r.key, r.recipient)), lambda r: r.ts, sparse)
    stats["bad_time"] += len(best) - len(out)
    stats["rows"] += len(out)
    for k in STAT_KEYS:
        stats.setdefault(k, 0)
    return out


STRAY_DAYS, STRAY_GAP, STRAY_SHARE = 400, 7 * 86400, 0.01


def in_time(rows: list, at, sparse: bool = False) -> list:
    """`rows` (in order of their time `at(row)`) without wrong dates, judged without a clock: one row
    dated years ahead would make the whole baseline look out of date. Dropped are rows more than
    STRAY_DAYS from the middle row and, unless `sparse`, groups of under STRAY_SHARE of the rows with
    STRAY_GAP of silence around them."""
    if not rows:
        return rows
    middle = at(rows[len(rows) // 2])
    rows = [r for r in rows if abs(at(r) - middle) <= STRAY_DAYS * 86400]
    if sparse:
        return rows
    groups = [[rows[0]]]
    for r in rows[1:]:
        if at(r) - at(groups[-1][-1]) >= STRAY_GAP:
            groups.append([])
        groups[-1].append(r)
    return [r for g in groups if len(g) >= STRAY_SHARE * len(rows) for r in g]


def expand_paths(paths: Iterable[str | Path]) -> list[Path]:
    """Files as given; a directory stands for the files in it, by name."""
    out: list[Path] = []
    for p in map(Path, paths):
        out.extend(sorted(x for x in p.iterdir() if x.is_file()) if p.is_dir() else [p])
    return out


def _rows(streams: Iterable[BinaryIO], cfg: Config, stats: Counter, sieve=None) -> Iterator[Row]:
    for fp in streams:
        for rec in iter_records(fp, stats):
            r = parse_record(rec, cfg, stats, sieve)
            if r is not None:
                yield r


def _collect(rows, stats: Counter, target) -> list[Row]:
    """`rows(sieve)` de-duplicated; with a target only its rows, the others counted as `target_*`."""
    if target is None:
        return dedupe(rows(None), stats)
    sieve = Sieve(target)
    out = dedupe(rows(sieve), stats, sparse=True)
    sieve.count(out, stats)
    return out


def read_rows(paths: Iterable[str | Path], cfg: Config, stats: Counter, target=None) -> list[Row]:
    """De-duplicated, sorted rows of files and directories (.gz too); of a Target only, if given."""
    def rows(sieve):
        for p in expand_paths(paths):
            with jsonio.open_any(p) as fp:
                try:
                    yield from _rows([fp], cfg, stats, sieve)
                except (EOFError, zlib.error, gzip.BadGzipFile) as e:
                    raise ValueError(f"{p}: damaged gzip file ({e})") from None
    return _collect(rows, stats, target)


def rows_from_text(text: str | Iterable[str], cfg: Config, stats: Counter, target=None) -> list[Row]:
    """read_rows for text already in memory: one string, or several complete documents."""
    docs = [text] if isinstance(text, str) else text
    streams = (io.BufferedReader(io.BytesIO(t.encode("utf-8", "replace"))) for t in docs)
    return _collect(lambda sieve: _rows(streams, cfg, stats, sieve), stats, target)
