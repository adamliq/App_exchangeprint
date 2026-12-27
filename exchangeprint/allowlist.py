"""The analyst's allow-list (DESIGN.md section 9): sender addresses, domains and IP ranges the
user trusts, each with a reason and an optional expiry.

An allow-listed sender is still analysed and shown: ``apply`` marks its anomalies and table rows
(``allowlisted``), leaves the suppressed ones out of the alerts and ranks them last. Scores and
verdicts are never changed. A finding that must not be hidden is a ``conflict``: the operator's
threat list, a full kill chain, a look-alike domain, and (because the sender address is only
claimed) mail for an address or domain entry that came from a network new for it.

This is a pass over a finished report: pure, deterministic (expiry is taken against the run's
window end, never the clock) and idempotent. With no list it strips every mark and the report is
byte-identical to one never allow-listed.

The file formats (CSV, plain text, JSON), their limits and their error codes are shared with
``splunk/ui/src/engine/allowlist.js``. Imported files are untrusted: size, line and entry limits, a
strict grammar, cleaned reasons, forbidden JSON keys refused, and CSV cells formula-escaped on
export.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from pathlib import Path
from typing import Iterable, Mapping, Sequence

from .config import domain_of, is_freemail, registrable, sender_key
from .lexicons import INVISIBLE

ALLOWLIST_VERSION = 1
MAX_BYTES = 1 << 20
MAX_LINES = 20_000
MAX_LINE_BYTES = 1024
MAX_ENTRIES = 10_000
MAX_ITEM = 254
REASON_MAX = 200
ITEM_ECHO = 64
REPORT_MAX = 200                 # errors and warnings listed (the rest counted)
CONFLICTS_MAX = 500
JSON_MAX_DEPTH = 3
MIN_PREFIX = {4: 16, 6: 48}      # wider than this is `too_broad` (an error)
BROAD_PREFIX = {4: 24, 6: 64}    # wider than this is `broad` (a warning)
FORMATS = ("csv", "txt", "json")
KINDS = ("address", "domain", "ip")
ITEM_KEYS = ("item", "address", "sender", "domain", "ip", "cidr")
FIELD_KEYS = ("reason", "expires", "added", "kind")
JSON_TOP_KEYS = ("version", "entries", "generator", "digest")
FORBIDDEN_KEYS = ("__proto__", "constructor", "prototype")
CONFLICT_SIGNALS = ("threat_list", "lookalike_domain")
# the sender address is only claimed, so these hold against an address or domain entry
CLAIM_SIGNALS = ("novel_source_net", "own_domain_spoof")

MESSAGES = {
    "too_large": "the file is larger than 1 MiB",
    "encoding": "not UTF-8 text: save the file as CSV UTF-8 or plain UTF-8 text",
    "too_many_lines": "more than 20000 lines",
    "line_too_long": "the line is longer than 1024 bytes",
    "too_many": "more than 10000 entries",
    "empty": "no address, domain or IP range given",
    "too_long": "longer than 254 characters",
    "address": "not a sender address (local@domain, ASCII letters, digits and .!#$%&'*+/=?^_`{|}~-)",
    "domain": "not a domain name (at least two labels of ASCII letters, digits and hyphens)",
    "ip": "not an IPv4 or IPv6 address or CIDR range",
    "too_broad": "too broad: at least /16 (IPv4) or /48 (IPv6), or a domain below its public suffix",
    "host_bits": "host bits are set",
    "kind": "the kind column does not match the item (address, domain or ip)",
    "expires": "expires must be YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ (UTC, year 2000-2999)",
    "header": "no item, address, sender, domain, ip or cidr column in the CSV header",
    "header_semicolon": "no item, address, sender, domain, ip or cidr column in the CSV header (the "
                        "file must be comma-separated, not semicolons)",
    "columns": "more cells than the header",
    "quote": "unterminated or misplaced quote (a quoted cell must close on its own line)",
    "token": "unexpected text: a line is ITEM [expires=DATE] [# reason]",
    "json": "not valid JSON",
    "json_depth": "JSON nested deeper than 3 levels",
    "json_top": "the top level must be an object {\"version\": 1, \"entries\": [...]}",
    "json_entries": "entries must be a list",
    "version": "version must be 1",
    "version_config": "no entries list: this looks like a config file or a report, not an allow-list",
    "entry_type": "an entry must be an object",
    "field_type": "a field must be a string or null",
    "forbidden_key": "forbidden key (__proto__, constructor or prototype)",
    # warnings
    "dup": "the same item appears earlier; the first one is kept",
    "no_reason": "no reason given",
    "reason_truncated": "the reason is longer than 200 characters and was shortened",
    "broad": "a wide entry: a range wider than /24 (IPv4) or /64 (IPv6), or a free-mail domain",
    "unknown_column": "unknown column, ignored",
    "unknown_key": "unknown key, ignored",
    "digest_mismatch": "the digest does not match the entries: the file was edited after export",
    "added_ignored": "added is not a valid date and was ignored",
}

_WS = " \t\n\r\f\v"
_WS_RUN = re.compile(r"[ \t\n\r\f\v]+")
_DATE = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})(?:T([0-9]{2}):([0-9]{2}):([0-9]{2})Z)?")
_JSON_SPECIAL = re.compile(r'["\\\[\]{}]')
_FORMULA = "=+-@\t\r"
_NUMERIC = re.compile(r"-?[0-9]+(\.[0-9]+)?([eE]-?[0-9]+)?")
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_DOMAIN = re.compile(rf"{_LABEL}(?:\.{_LABEL})+")
_LOCAL = re.compile(r"[a-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}")
_IPISH = re.compile(r"[0-9.]+(?:/[0-9]*)?|[0-9a-f:.]*:[0-9a-f:.]*(?:/[0-9]*)?")
_OCTET = re.compile(r"0|[1-9][0-9]{0,2}")
_STRIP = re.compile(f"[\u2028\u2029{INVISIBLE}]")


class AllowlistError(ValueError):
    """An allow-list that cannot be used; ``errors`` as parse_text reports them."""

    def __init__(self, errors: list[dict], lines: Sequence[str] = ()) -> None:
        self.errors = list(errors)
        self.lines = list(lines)
        super().__init__("; ".join(f"line {e['line']}: {e['code']}: {e['message']}"
                                   for e in self.errors[:5]) or "invalid allow-list")


# ------------------------------------------------------------------------------ small helpers

def clean(s, cap: int):
    """Untrusted text: ASCII whitespace -> space; C0, DEL, C1, surrogates, noncharacters,
    bidi and zero-width controls removed; spaces collapsed and trimmed; capped at `cap` code
    points (cap-1, rstrip, "…"). Empty or not a string -> None."""
    if not isinstance(s, str):
        return None
    out = []
    for ch in s:
        o = ord(ch)
        if ch in _WS:
            out.append(" ")
        elif o < 0x20 or 0x7F <= o <= 0x9F or 0xD800 <= o <= 0xDFFF or _STRIP.match(ch):
            continue
        elif 0xFDD0 <= o <= 0xFDEF or (o & 0xFFFE) == 0xFFFE:
            continue
        else:
            out.append(ch)
    t = re.sub(" +", " ", "".join(out)).strip(" ")
    if not t:
        return None
    if len(t) > cap:
        t = t[:cap - 1].rstrip(" ") + "\u2026"
    return t


def _lower(s: str) -> str:
    """ASCII lower case only (A-Z), so both engines fold alike."""
    return "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in s)


def _trim(s: str) -> str:
    return s.strip(_WS)


def _days_from_civil(y: int, m: int, d: int) -> int:
    y -= m <= 2
    era = y // 400
    yoe = y - era * 400
    doy = (153 * (m + (-3 if m > 2 else 9)) + 2) // 5 + d - 1
    doe = yoe * 365 + yoe // 4 - yoe // 100 + doy
    return era * 146097 + doe - 719468


def _leap(y: int) -> bool:
    return y % 4 == 0 and (y % 100 != 0 or y % 400 == 0)


_DIM = (31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)


def expires_epoch(text) -> int | None:
    """Epoch seconds of an expiry (YYYY-MM-DD is the end of that UTC day, 23:59:59), or None
    when the text is not exactly one of the two forms (years 2000-2999)."""
    if not isinstance(text, str):
        return None
    m = _DATE.fullmatch(text)
    if not m:
        return None
    y, mo, d = int(m.group(1)), int(m.group(2)), int(m.group(3))
    if not (2000 <= y <= 2999 and 1 <= mo <= 12):
        return None
    dim = 29 if mo == 2 and _leap(y) else _DIM[mo - 1]
    if not 1 <= d <= dim:
        return None
    if m.group(4) is None:
        hh, mm, ss = 23, 59, 59
    else:
        hh, mm, ss = int(m.group(4)), int(m.group(5)), int(m.group(6))
        if hh > 23 or mm > 59 or ss > 59:
            return None
    return _days_from_civil(y, mo, d) * 86400 + hh * 3600 + mm * 60 + ss


def csv_cell(v) -> str:
    """report.js csvCell: quoted when needed, formula-escaped (a leading = + - @ TAB CR gets a
    "'" unless the cell is a plain number). A cell that is already "'"s before a formula
    character gets one more, so _csv_cells reads it back unchanged."""
    s = "" if v is None else str(v)
    t = s.lstrip("'")
    if t and t[0] in _FORMULA and not _NUMERIC.fullmatch(s):
        s = "'" + s
    if any(c in s for c in '",\r\n'):
        s = '"' + s.replace('"', '""') + '"'
    return s


def _parse_net(item: str):
    """The ip_network of an address or CIDR text (host bits masked), or None. Strict: no leading
    zeros, no zone, no embedded dotted quad, so Python and JavaScript agree."""
    addr, slash, pre = item.partition("/")
    v4 = ":" not in addr
    if v4:
        parts = addr.split(".")
        if len(parts) != 4 or not all(_OCTET.fullmatch(p) and int(p) < 256 for p in parts):
            return None
    elif "." in addr:
        return None
    if slash and not _OCTET.fullmatch(pre):
        return None
    try:
        return ipaddress.ip_network(f"{addr}/{pre if slash else (32 if v4 else 128)}", strict=False)
    except ValueError:
        return None


def parse_item(item: str):
    """(canonical item, kind, error code, broad) of one trimmed item. With code `host_bits` the
    canonical item is the range that was probably meant."""
    if not item:
        return None, None, "empty", False
    if len(item) > MAX_ITEM:
        return None, None, "too_long", False
    s = _lower(item)
    if "@" in s:
        local, _, dom = s.partition("@")
        if not local:                                  # "@contoso.com" means the domain
            s = dom
        elif not _LOCAL.fullmatch(local) or not _DOMAIN.fullmatch(dom):
            return None, None, "address", False
        else:
            return s, "address", None, False
    if _IPISH.fullmatch(s):
        net = _parse_net(s)
        if net is None:
            return None, None, "ip", False
        if net.prefixlen < MIN_PREFIX[net.version]:
            return None, None, "too_broad", False
        text = str(net)
        if int(_parse_net(s.partition("/")[0]).network_address) != int(net.network_address):
            return text, "ip", "host_bits", False
        return text, "ip", None, net.prefixlen < BROAD_PREFIX[net.version]
    if not _DOMAIN.fullmatch(s) or len(s) > 253:
        return None, None, "domain", False
    if registrable(s) == s and "." not in s.partition(".")[2] and registrable("x." + s) != s:
        return None, None, "too_broad", False          # a two-level public suffix (co.uk)
    return s, "domain", None, is_freemail(s)


def display(item: str) -> str:
    """A single IP address without its /32 or /128."""
    for suffix in ("/32", "/128"):
        if item.endswith(suffix) and (":" in item) == (suffix == "/128"):
            return item[:-len(suffix)]
    return item


def _key(e: Mapping):
    """Sort key of an entry: (kind, IP version, item, prefix) with IP ranges in address order."""
    k = KINDS.index(e["kind"])
    if e["kind"] == "ip":
        n = _parse_net(e["item"])
        return (k, n.version, int(n.network_address), n.prefixlen, "")
    return (k, 0, 0, 0, e["item"])


# ------------------------------------------------------------------------------ parsing

class _Out:
    def __init__(self, fmt: str) -> None:
        self.fmt = fmt
        self.errors: list[dict] = []
        self.warnings: list[dict] = []
        self.errors_more = 0
        self.warnings_more = 0
        self.entries: list[dict] = []
        self.seen: set[str] = set()
        self.lines = 0

    def _rec(self, line: int, item, code: str, message: str | None, where: str | None) -> dict:
        e = {"line": line, "item": clean(item, ITEM_ECHO) or "" if isinstance(item, str) else "",
             "code": code, "message": message or MESSAGES[code]}
        if where is not None:
            e["where"] = where
        return e

    def error(self, line, item, code, message=None, where=None) -> None:
        if len(self.errors) < REPORT_MAX:
            self.errors.append(self._rec(line, item, code, message, where))
        else:
            self.errors_more += 1

    def warn(self, line, item, code, message=None, where=None) -> None:
        if len(self.warnings) < REPORT_MAX:
            self.warnings.append(self._rec(line, item, code, message, where))
        else:
            self.warnings_more += 1

    def fatal(self, code: str, message: str | None = None) -> "_Out":
        self.entries = []
        self.errors = [self._rec(0, "", code, message, None)]
        self.errors_more = 0
        return self

    def entry(self, line: int, raw, kind, reason, expires, added, where=None) -> None:
        """Validate one entry's fields (raw strings or None) and keep it."""
        text = _trim(raw) if isinstance(raw, str) else ""
        item, k, code, broad = parse_item(text)
        if code is not None:
            self.error(line, text, code,
                       f"host bits are set: did you mean {item}?" if code == "host_bits" else None, where)
            return
        if isinstance(kind, str) and _trim(kind) and _lower(_trim(kind)) != k:
            self.error(line, text, "kind", None, where)
            return
        exp = _trim(expires) if isinstance(expires, str) and _trim(expires) else None
        if exp is not None and expires_epoch(exp) is None:
            self.error(line, exp, "expires", None, where)
            return
        if item in self.seen:
            self.warn(line, text, "dup", None, where)
            return
        full = clean(reason, 1 << 30)
        if full is None:
            self.warn(line, text, "no_reason", None, where)
        elif len(full) > REASON_MAX:
            self.warn(line, text, "reason_truncated", None, where)
        ad = _trim(added) if isinstance(added, str) and _trim(added) else None
        if ad is not None and expires_epoch(ad) is None:
            self.warn(line, ad, "added_ignored", None, where)
            ad = None
        if broad:
            self.warn(line, text, "broad", None, where)
        self.seen.add(item)
        self.entries.append({"item": item, "kind": k, "reason": clean(reason, REASON_MAX) or "",
                             "expires": exp, "added": ad})

    def result(self) -> dict:
        if len(self.entries) > MAX_ENTRIES:
            self.fatal("too_many")
        return {"format": self.fmt, "entries": canonical(self.entries), "errors": self.errors,
                "errors_more": self.errors_more, "warnings": self.warnings,
                "warnings_more": self.warnings_more, "lines": self.lines}


def _split_lines(text: str) -> list[str]:
    """Split on LF only, one trailing CR stripped per line; a final empty line dropped."""
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return [x[:-1] if x.endswith("\r") else x for x in lines]


def _csv_cells(line: str):
    """The cells of one CSV record on one line (RFC 4180 quoting), or None on a quote error.
    Cells are trimmed of ASCII whitespace; one "'" of a run of "'"s before a formula character
    is removed (csv_cell adds it)."""
    cells = []
    i, n = 0, len(line)
    while True:
        while i < n and line[i] in " \t":
            i += 1
        if i < n and line[i] == '"':
            i += 1
            buf = []
            while True:
                if i >= n:
                    return None
                c = line[i]
                if c == '"':
                    if i + 1 < n and line[i + 1] == '"':
                        buf.append('"')
                        i += 2
                        continue
                    i += 1
                    break
                if c in "\r\n":
                    return None
                buf.append(c)
                i += 1
            while i < n and line[i] in " \t":
                i += 1
            cell = "".join(buf)
            if i < n and line[i] != ",":
                return None
        else:
            j = line.find(",", i)
            j = n if j < 0 else j
            cell = line[i:j]
            if '"' in cell:
                return None
            i = j
        cell = _trim(cell)
        if cell[:1] == "'" and cell.lstrip("'")[:1] in tuple(_FORMULA):
            cell = cell[1:]
        cells.append(cell)
        if i >= n:
            return cells
        i += 1                                   # the comma


def _header_index(cells: Sequence[str]):
    """{field: column} of a CSV header (the first item alias, then the other fields), and the
    unknown columns [(index, name)]; None without an item column."""
    idx: dict[str, int] = {}
    unknown = []
    for i, c in enumerate(cells):
        k = _lower(c)
        if k in ITEM_KEYS and "item" not in idx:
            idx["item"] = i
        elif k in FIELD_KEYS and k not in idx:
            idx[k] = i
        else:
            unknown.append((i, c))
    if "item" not in idx:
        return None, unknown
    return idx, unknown


def _is_csv_header(line: str) -> bool:
    cells = _csv_cells(line)
    return cells is not None and any(_lower(c) in ITEM_KEYS for c in cells)


def _first_content_line(lines: Sequence[str]) -> str | None:
    for x in lines:
        t = _trim(x)
        if t and not t.startswith("#"):
            return x
    return None


def _too_long(line: str) -> bool:
    return len(line) > MAX_LINE_BYTES // 4 and len(line.encode("utf-8")) > MAX_LINE_BYTES


def _parse_txt(lines: Sequence[str], out: _Out) -> None:
    for ln, raw in enumerate(lines, 1):
        if _too_long(raw):
            out.error(ln, "", "too_long", MESSAGES["line_too_long"])
            continue
        line = _trim(raw)
        if not line or line.startswith("#"):
            continue
        reason = None
        for i in range(1, len(line)):
            if line[i] == "#" and line[i - 1] in _WS:
                reason = line[i + 1:]
                line = _trim(line[:i])
                break
        toks = [t for t in _WS_RUN.split(line) if t]
        item = toks[0] if toks else ""
        expires = None
        bad = None
        for t in toks[1:]:
            if _lower(t[:8]) == "expires=" and expires is None:
                expires = t[8:]
                if not expires:
                    bad = t
                    break
            else:
                bad = t
                break
        if bad is not None:
            out.error(ln, bad, "token")
            continue
        out.entry(ln, item, None, reason, expires, None)


def _parse_csv(lines: Sequence[str], out: _Out) -> None:
    header = None
    for ln, raw in enumerate(lines, 1):
        if _too_long(raw):
            out.error(ln, "", "too_long", MESSAGES["line_too_long"])
            continue
        t = _trim(raw)
        if header is None:
            if not t or t.startswith("#"):
                continue
            cells = _csv_cells(raw)
            idx, unknown = _header_index(cells or [])
            if cells is None or idx is None:
                out.fatal("header", MESSAGES["header_semicolon" if ";" in raw else "header"])
                return
            for _, name in unknown:
                out.warn(ln, name, "unknown_column")
            header = (idx, len(cells))
            continue
        if not t:
            continue
        cells = _csv_cells(raw)
        if cells is None:
            out.error(ln, t, "quote")
            continue
        idx, width = header
        if len(cells) > width:
            out.error(ln, t, "columns")
            continue
        cells += [""] * (width - len(cells))
        get = (lambda k: cells[idx[k]] if k in idx else None)
        out.entry(ln, get("item"), get("kind"), get("reason"), get("expires"), get("added"))
    if header is None:
        out.fatal("header")


def _json_depth_ok(text: str) -> bool:
    depth, in_str, skip = 0, False, -1
    for m in _JSON_SPECIAL.finditer(text):
        i = m.start()
        if i < skip:
            continue
        c = text[i]
        if in_str:
            if c == "\\":
                skip = i + 2
            elif c == '"':
                in_str = False
            continue
        if c == '"':
            in_str = True
        elif c in "[{":
            depth += 1
            if depth > JSON_MAX_DEPTH:
                return False
        elif c in "]}":
            depth -= 1
    return True


def _no_constant(name):
    raise ValueError(f"JSON constant {name} is not allowed")


def _is_one(v) -> bool:
    return type(v) in (int, float) and v == 1


def _parse_json(text: str, out: _Out) -> None:
    if not _json_depth_ok(text):
        out.fatal("json", MESSAGES["json_depth"])
        return
    try:
        # every number a double, as JSON.parse reads it: no int digit limit (a 5000-digit
        # literal is a ValueError for int() but a number for the browser engine)
        doc = json.loads(text, parse_constant=_no_constant, parse_int=float)
    except (ValueError, RecursionError):
        out.fatal("json")
        return
    if not isinstance(doc, dict):
        out.fatal("json", MESSAGES["json_top"])
        return
    keys = sorted(doc)
    if any(k in FORBIDDEN_KEYS for k in keys):
        out.fatal("forbidden_key")
        return
    if "entries" not in doc:
        out.fatal("version", MESSAGES["version_config"])
        return
    if not _is_one(doc.get("version")):
        out.fatal("version")
        return
    ents = doc["entries"]
    if not isinstance(ents, list):
        out.fatal("json", MESSAGES["json_entries"])
        return
    if len(ents) > MAX_ENTRIES:
        out.fatal("too_many")
        return
    for k in keys:
        if k not in JSON_TOP_KEYS:
            out.warn(0, k, "unknown_key")
    out.lines = len(ents)
    for i, e in enumerate(ents):
        ln, where = i + 1, f"entries[{i}]"
        if not isinstance(e, dict):
            out.error(ln, "", "entry_type", None, where)
            continue
        ekeys = sorted(e)
        if any(k in FORBIDDEN_KEYS for k in ekeys):
            out.error(ln, "", "forbidden_key", None, where)
            continue
        if any(not (v is None or isinstance(v, str)) for v in e.values()):
            out.error(ln, "", "field_type", None, where)
            continue
        ik = next((k for k in ITEM_KEYS if k in e), None)
        for k in ekeys:
            if k not in FIELD_KEYS and k != ik:
                out.warn(ln, k, "unknown_key", None, where)
        out.entry(ln, e.get(ik) if ik else None, e.get("kind"), e.get("reason"), e.get("expires"),
                  e.get("added"), where)
    dg = doc.get("digest")
    if isinstance(dg, str) and dg != (digest(out.entries) or ""):
        out.warn(0, "", "digest_mismatch")


def detect_format(text: str, name: str | None = None) -> str:
    """csv, txt or json: the extension of `name`, else the content (a `{` first means JSON, a
    first line with an item column name means CSV, anything else is text). A .txt file
    whose first line is a CSV header is CSV."""
    ext = _lower(name.rsplit(".", 1)[-1]) if isinstance(name, str) and "." in name else ""
    lines = None
    if ext in ("csv", "json"):
        return ext
    if ext != "txt" and _trim(text).startswith("{"):
        return "json"
    lines = _split_lines(text)
    first = _first_content_line(lines)
    if first is not None and _is_csv_header(first):
        return "csv"
    return "txt"


def parse_text(data, fmt: str | None = None, name: str | None = None) -> dict:
    """Parse and validate an allow-list file (bytes or text). Returns {format, entries (the
    canonical list), errors, errors_more, warnings, warnings_more, lines}; any error means the
    file must not be applied (a whole-file error leaves entries empty)."""
    if fmt is not None and fmt not in FORMATS:
        raise ValueError(f"format must be one of {', '.join(FORMATS)}")
    if isinstance(data, (bytes, bytearray, memoryview)):
        b = bytes(data)
        if len(b) > MAX_BYTES:
            return _Out(fmt or "txt").fatal("too_large").result()
        try:
            text = b.decode("utf-8")
        except UnicodeDecodeError:
            return _Out(fmt or "txt").fatal("encoding").result()
    elif isinstance(data, str):
        try:
            n = len(data.encode("utf-8"))
        except UnicodeEncodeError:
            return _Out(fmt or "txt").fatal("encoding").result()
        if n > MAX_BYTES:
            return _Out(fmt or "txt").fatal("too_large").result()
        text = data
    else:
        raise TypeError("an allow-list is bytes or text")
    if text.startswith("\ufeff"):
        text = text[1:]
    f = fmt or detect_format(text, name)
    out = _Out(f)
    if f == "json":
        _parse_json(text, out)
        return out.result()
    lines = _split_lines(text)
    out.lines = len(lines)
    if len(lines) > MAX_LINES:
        return out.fatal("too_many_lines").result()
    if f == "csv":
        _parse_csv(lines, out)
    else:
        _parse_txt(lines, out)
    return out.result()


def parse_file(path, fmt: str | None = None) -> dict:
    """parse_text of a file (read as bytes; at most MAX_BYTES + 1 are read)."""
    p = Path(path)
    with open(p, "rb") as fp:
        b = fp.read(MAX_BYTES + 1)
    return parse_text(b, fmt, p.name)


# ------------------------------------------------------------------------------ the list

def canonical(entries: Iterable[Mapping]) -> list[dict]:
    """Entries sorted by (kind, item; IP ranges by address), one per item (the first kept), as
    fresh dicts with exactly item, kind, reason, expires and added."""
    seen: dict[str, dict] = {}
    for e in entries or ():
        item, kind, code, _ = parse_item(e.get("item") or "")
        if code is None and item not in seen:
            seen[item] = {"item": item, "kind": kind, "reason": e.get("reason") or "",
                          "expires": e.get("expires"), "added": e.get("added")}
    return sorted(seen.values(), key=_key)


def digest(entries: Iterable[Mapping]) -> str | None:
    """sha256 of the canonical list's item, expires and reason (added is left out); None when the
    list is empty."""
    c = canonical(entries)
    if not c:
        return None
    text = "\n".join(f"{e['item']}\t{e['expires'] or ''}\t{e['reason']}" for e in c)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def merge(current: Iterable[Mapping], incoming: Iterable[Mapping], mode: str = "merge") -> dict:
    """The list after importing `incoming` into `current` (merge: the incoming reason and expiry
    win, added keeps the current date unless the incoming one is set; replace: the incoming
    list), with the diff {added, changed: [{item, before, after}], removed, unchanged}. More than
    MAX_ENTRIES entries refuses the import: entries is `current` and errors names it."""
    if mode not in ("merge", "replace"):
        raise ValueError("mode must be merge or replace")
    cur = {e["item"]: e for e in canonical(current)}
    inc = canonical(incoming)
    out: dict[str, dict] = {} if mode == "replace" else dict(cur)
    diff: dict[str, list] = {"added": [], "changed": [], "removed": [], "unchanged": []}
    for e in inc:
        old = cur.get(e["item"])
        new = dict(e)
        if old is not None and new["added"] is None:
            new["added"] = old["added"]
        if old is None:
            diff["added"].append(new)
        elif (old["reason"], old["expires"]) != (new["reason"], new["expires"]):
            diff["changed"].append({"item": e["item"],
                                    "before": {"reason": old["reason"], "expires": old["expires"]},
                                    "after": {"reason": new["reason"], "expires": new["expires"]}})
        else:
            diff["unchanged"].append(new)
        out[e["item"]] = new
    if mode == "replace":
        items = {e["item"] for e in inc}
        diff["removed"] = [e for i, e in cur.items() if i not in items]
    if len(out) > MAX_ENTRIES:
        return {"entries": list(cur.values()), "diff": diff,
                "errors": [{"line": 0, "item": "", "code": "too_many", "message": MESSAGES["too_many"]}]}
    return {"entries": canonical(out.values()), "diff": diff, "errors": []}


def export(entries: Iterable[Mapping], fmt: str) -> str:
    """The canonical file text: csv (CRLF, formula-escaped cells), txt (LF) or json."""
    c = canonical(entries)
    if fmt == "csv":
        lines = ["item,kind,reason,expires"]
        lines += [",".join(csv_cell(x) for x in (display(e["item"]), e["kind"], e["reason"],
                                                 e["expires"] or "")) for e in c]
        return "\r\n".join(lines) + "\r\n"
    if fmt == "txt":
        out = [f"# exchangeprint allow-list v{ALLOWLIST_VERSION}, {len(c)} entries"
               + (f", sha256 {digest(c)}" if c else "")]
        out += [display(e["item"]) + (f"  expires={e['expires']}" if e["expires"] else "")
                + (f"  # {e['reason']}" if e["reason"] else "") for e in c]
        return "\n".join(out) + "\n"
    if fmt == "json":
        from . import __version__
        doc = {"version": ALLOWLIST_VERSION, "generator": f"exchangeprint {__version__}",
               "digest": digest(c), "entries": [{**e, "item": display(e["item"])} for e in c]}
        return json.dumps(doc, indent=1, sort_keys=True, ensure_ascii=False) + "\n"
    raise ValueError(f"format must be one of {', '.join(FORMATS)}")


# ------------------------------------------------------------------------------ matching

class Matcher:
    """Finds the entry for a sender: the exact address first, then its domain (an entry covers its
    subdomains; the longest wins), then the source addresses (longest prefix)."""

    def __init__(self, entries: Iterable[Mapping]) -> None:
        self.exact: dict[str, Mapping] = {}
        self.addresses: dict[str, Mapping] = {}         # sender key -> entry
        self.domains: dict[str, Mapping] = {}
        self.nets: list[tuple] = []
        for e in entries:
            if e["kind"] == "address":
                self.exact.setdefault(e["item"], e)
                self.addresses.setdefault(sender_key(e["item"]), e)
            elif e["kind"] == "domain":
                self.domains.setdefault(e["item"], e)
            else:
                self.nets.append((_parse_net(e["item"]), e))
        self.nets.sort(key=lambda t: (-t[0].prefixlen, t[0].version, int(t[0].network_address)))

    def address(self, key: str):
        """The entry for a sender key: own addresses as they are, others with VERP digits folded,
        as in `snd:` entities."""
        return self.exact.get(key) or self.addresses.get(key) or self.domain(domain_of(key))

    def domain(self, dom: str):
        while dom:
            if dom in self.domains:
                return self.domains[dom]
            dom = dom.partition(".")[2]
        return None

    def ips(self, texts: Sequence[str], count: int | None = None, no_ip: int = 0):
        """The entry that contains every one of these addresses or ranges; None when there are
        none, when `count` says that the list was cut, or when messages came without one."""
        if not texts or no_ip or (count is not None and count > len(texts)):
            return None
        nets = [_parse_net(t) for t in texts]
        for net, e in self.nets:
            if all(n is not None and n.version == net.version and n.subnet_of(net) for n in nets):
                return e
        return None

    def entity(self, entity: str, ips: Sequence[str] = (), n_ips: int | None = None, no_ip: int = 0):
        """The entry for a session entity. Receiving mailboxes (`rcp:`) are never matched."""
        kind, _, key = entity.partition(":")
        if kind == "snd":
            return self.address(key) or self.ips(ips, n_ips, no_ip)
        if kind == "dom":
            return self.domain(key) or self.ips(ips, n_ips, no_ip)
        if kind == "net":
            return self.ips([key]) or self.ips(ips, n_ips, no_ip)
        return None


# ------------------------------------------------------------------------------ the report

TABLES = (("senders", "snd:"), ("domains", "dom:"), ("networks", "net:"))


def rollup_keys(a: Mapping) -> list[tuple[str, str]]:
    """The (table, key) rows that an anomaly counts for: a sender counts for its address, its
    domain and the networks it used."""
    kind, _, key = a["entity"].partition(":")
    if kind == "dom":
        return [("domains", key)]
    if kind == "net":
        return [("networks", key)]
    if kind != "snd":
        return []
    out = [("senders", key)]
    if not a["own"] and key != "<>":
        out.append(("domains", registrable(domain_of(key))))
        out += [("networks", n) for n in a["features"]["nets"]]
    return out


def anomaly_order(a: Mapping) -> tuple:
    """Report order: allow-listed last, then risk, start, entity."""
    return (suppressed(a), -a["analysis"]["risk_score"], a["start"], a["entity"])


def row_order(r: Mapping) -> tuple:
    risk = r["max_risk"]
    return (suppressed(r), -(-1 if risk is None else risk), -r["anomalies"], -r["messages"], r["key"])


def suppressed(x: Mapping) -> bool:
    """An anomaly or row that the allow-list hides: marked, with no conflict."""
    m = x.get("allowlisted")
    return isinstance(m, dict) and not m.get("conflicts")


def _conflicts(a: Mapping, entry: Mapping, chains: set) -> list[str]:
    kinds = {s["kind"] for s in a["signals"] if s["severity"] >= 2}
    out = [k for k in CONFLICT_SIGNALS if k in kinds]
    if entry["kind"] != "ip":               # the sender is only a claim
        out += [k for k in CLAIM_SIGNALS if k in kinds]
        if not a["own"]:
            out += [s["kind"] for s in a["signals"] if s["severity"] >= 3]
    if a.get("campaign") in chains:
        out.append("full_chain")
    return sorted(set(out))


def apply(report: dict, entries: Iterable[Mapping] | None) -> dict:
    """Mark the report's anomalies, sender rows and address rows with the active entries, in place. Earlier marks
    are removed first, so an empty list restores the report as it was."""
    anomalies = report["anomalies"]
    ips = report.get("ips", [])                  # a report of an earlier version has none
    for x in anomalies + [r for t, _ in TABLES for r in report[t]] + ips:
        x.pop("allowlisted", None)
    report.pop("allowlist", None)
    ents = canonical(entries or ())
    if ents:
        _mark(report, ents)
    anomalies.sort(key=anomaly_order)
    for t, _ in TABLES:
        report[t].sort(key=row_order)
    ips.sort(key=row_order)
    return report


def _mark(report: dict, ents: list[dict]) -> None:
    end = expires_epoch((report.get("window") or {}).get("end"))
    active = [e for e in ents if e["expires"] is None or end is None or expires_epoch(e["expires"]) >= end]
    m = Matcher(active)
    chains = {c["id"] for c in report["campaigns"] if (c["kill_chain"] or {}).get("full_chain")}
    hits = {e["item"]: {**{k: e[k] for k in ("item", "kind", "reason", "expires")},
                        "anomalies": 0, "rows": 0} for e in active}
    conflicts: dict[tuple, dict] = {}
    rolled: dict[tuple, list] = {}               # (table, key) -> the anomalies the row counts
    hidden = {"anomalies": 0, "rows": 0}
    for a in report["anomalies"]:
        for k in rollup_keys(a):
            rolled.setdefault(k, []).append(a)
        f = a["features"]
        e = m.entity(a["entity"], f["source_ips"], f["n_ips"], f["no_ip"])
        if e is None:
            continue
        why = _conflicts(a, e, chains)
        a["allowlisted"] = {"item": e["item"], "conflicts": why}
        hits[e["item"]]["anomalies"] += 1
        hidden["anomalies"] += not why
        for w in why:
            conflicts.setdefault((e["item"], a["entity"], w),
                                 {"item": e["item"], "entity": a["entity"], "reason": w})

    def mark_row(r: dict, e: Mapping | None, found: Iterable[Mapping], why: Iterable[str] = ()) -> None:
        if e is None:
            return
        why = {*why, *(w for a in found for w in _conflicts(a, e, chains))}
        r["allowlisted"] = {"item": e["item"], "conflicts": sorted(why)}
        hits[e["item"]]["rows"] += 1
        hidden["rows"] += bool(r["anomalies"] and not why)

    for table, prefix in TABLES:
        for r in report[table]:
            mark_row(r, m.entity(prefix + r["key"], r["source_ips"], r["n_ips"], r["no_ip"]),
                     rolled.get((table, r["key"]), ()))
    by_id = {a["session_id"]: a for a in report["anomalies"]}
    for r in report.get("ips", []):              # only an IP entry can vouch for an address
        mark_row(r, m.ips([r["key"]]), [by_id[s] for s in r["sessions"] if s in by_id],
                 ["threat_list"] if r["threat_list"] else [])
    report["allowlist"] = {
        "version": ALLOWLIST_VERSION, "digest": digest(ents), "entries": len(ents),
        "active": len(active), "expired": len(ents) - len(active),
        "hits": [h for h in hits.values() if h["anomalies"] or h["rows"]],
        "suppressed": hidden,
        "conflicts": [conflicts[k] for k in sorted(conflicts)][:CONFLICTS_MAX]}


def load(paths: Sequence, fmt: str | None = None) -> tuple[list[dict], list[str]]:
    """The merged list of allow-list files (in order). Raises AllowlistError with
    "FILE:LINE: code: message" lines on any error; returns (entries, warning lines)."""
    entries: list[dict] = []
    warns: list[str] = []
    bad: list[dict] = []
    lines: list[str] = []
    for p in paths:
        res = parse_file(p, fmt)
        for e in res["errors"]:
            bad.append(e)
            lines.append(f"{p}:{e['line']}: {e['code']}: {e['message']}"
                         + (f" ({e['item']})" if e["item"] else ""))
        if res["errors_more"]:
            lines.append(f"{p}: {res['errors_more']} more errors")
        for w in res["warnings"]:
            warns.append(f"{p}:{w['line']}: {w['code']}: {w['message']}"
                         + (f" ({w['item']})" if w["item"] else ""))
        if res["warnings_more"]:
            warns.append(f"{p}: {res['warnings_more']} more warnings")
        if not res["errors"]:
            m = merge(entries, res["entries"], "merge")
            if m["errors"]:
                bad.extend(m["errors"])
                lines.append(f"{p}:0: too_many: {MESSAGES['too_many']}")
            else:
                entries = m["entries"]
    if bad:
        raise AllowlistError(bad, lines)
    return entries, warns
