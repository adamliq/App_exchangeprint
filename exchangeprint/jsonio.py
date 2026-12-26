"""JSON and file plumbing shared by every reader and writer.

* `loads` turns every kind of bad input into ValueError (deep nesting included).
* `dumps_compact` and `canonical` are byte-stable; `canonical` is the form the Python and
  JavaScript engines compare.
* `iter_array` streams the elements of a top-level JSON array without loading the whole file.
* `read_gz_json` / `write_gz_json` hold the state file: same content, same bytes.

Imports nothing from the package.
"""
from __future__ import annotations

import gzip
import io
import json
import math
import os
import re
import zlib
from pathlib import Path
from typing import Any, BinaryIO, Iterator

_BUF = 1 << 20
MAX_STATE = 1 << 29        # bytes of JSON in a state file: a small gzip file can unpack to anything
GZ_LEVEL = 6
BOM = b"\xef\xbb\xbf"


class Truncated(ValueError):
    """The input ends in the middle of a value."""


def whole(x: float) -> str:
    """A number of 0 or more for a text, as a whole number, halves rounded up. Not Python's own
    formatting: that rounds halves to even, JavaScript's rounds them up."""
    return str(math.floor(x + 0.5))


def fixed2(x: float) -> str:
    """A number of 0 or more for a text, with two decimals, halves rounded up."""
    n = math.floor(x * 100 + 0.5)
    return f"{n // 100}.{n % 100:02d}"


def loads(b: bytes | bytearray | str) -> Any:
    """Parse one JSON value. Raises ValueError on bad input, including a value nested too deeply
    for the parser. A leading UTF-8 byte-order mark is ignored."""
    if isinstance(b, (bytes, bytearray)):
        b = bytes(b).decode("utf-8", errors="replace")
    if b[:1] == "\ufeff":
        b = b[1:]
    try:
        return json.loads(b)
    except RecursionError:
        raise ValueError("JSON nested too deeply") from None


def dumps_compact(obj: Any) -> str:
    """Compact JSON, keys sorted, no ASCII escaping."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _canon_value(v):
    if isinstance(v, bool) or v is None or isinstance(v, str):
        return v
    if isinstance(v, (int, float)):
        f = float(v)
        if math.isfinite(f) and f.is_integer() and abs(f) < 2 ** 53:
            return int(f)
        return f
    if isinstance(v, dict):
        return {k: _canon_value(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_canon_value(x) for x in v]
    return v


def canonical(obj: Any) -> str:
    """The canonical form both engines compare: numbers as float64 (integral values below 2^53
    as integers, others as Python's repr), keys sorted by code point, compact separators, no
    ASCII escaping."""
    return dumps_compact(_canon_value(obj))


def write_pretty(path: str | Path, obj: Any) -> None:
    """Indented JSON with sorted keys and a final newline."""
    with open(path, "w", encoding="utf-8", newline="\n") as fp:
        json.dump(obj, fp, indent=1, sort_keys=True, ensure_ascii=False)
        fp.write("\n")


def write_gz_json(path: str | Path, obj: Any) -> None:
    """Compact gzip JSON, written beside `path` and moved into place. mtime 0 and no file name
    in the header, so the bytes depend on the content only."""
    path = Path(path)
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "wb") as raw:
        with gzip.GzipFile("", "wb", GZ_LEVEL, raw, mtime=0) as gz:
            gz.write(dumps_compact(obj).encode("utf-8"))
        raw.flush()
        os.fsync(raw.fileno())
    os.replace(tmp, path)


def read_gz_json(path: str | Path) -> Any:
    """ValueError when the file is not gzip JSON, or unpacks to more than MAX_STATE bytes."""
    try:
        with gzip.open(path, "rb") as fp:
            data = fp.read(MAX_STATE + 1)
        if len(data) > MAX_STATE:
            raise ValueError(f"{path}: larger than {MAX_STATE >> 20} MB when unpacked")
        return loads(data)
    except FileNotFoundError:
        raise
    except (EOFError, OSError, zlib.error) as e:
        raise ValueError(f"{path}: not a gzip JSON file ({e})") from None


def open_any(path: str | Path) -> BinaryIO:
    """Open a file for binary reading, transparently gunzipped when the name ends in .gz."""
    if str(path).lower().endswith(".gz"):
        return io.BufferedReader(gzip.open(path, "rb"), _BUF)
    return open(path, "rb", buffering=_BUF)


# Strings (complete), a lone quote (a string cut by the block edge: read more) and structure.
_TOKENS = re.compile(rb'"(?:[^"\\]|\\.)*"|"|[\[\]{},]', re.S)


def iter_array(fp: BinaryIO, block: int = _BUF) -> Iterator[bytes]:
    """Raw bytes of each element of a top-level JSON array. Memory is one element plus one
    block. An array without an end raises Truncated after its complete elements."""
    buf = b""
    pos = 0          # scan position in buf
    start = -1       # start of the current element (after '[' or ',' at depth 1)
    depth = 0
    while True:
        more = fp.read(block)
        buf += more
        for m in _TOKENS.finditer(buf, pos):
            c = m.group()[:1]
            if c == b'"':
                if len(m.group()) == 1:
                    pos = m.start()        # unterminated string: wait for the next block
                    break
            elif c in b"[{":
                depth += 1
                if depth == 1:
                    start = m.end()
            elif c in b"]}":
                depth -= 1
                if depth == 0:
                    el = buf[start:m.start()].strip()
                    if el:
                        yield el
                    return
            elif depth == 1:               # a comma between elements
                el = buf[start:m.start()].strip()
                if el:
                    yield el
                start = m.end()
            pos = m.end()
        else:
            pos = len(buf)
        if not more:
            if depth >= 1:
                raise Truncated("the array has no end")
            return
        keep = min(pos, start) if depth >= 1 else pos
        buf, pos, start = buf[keep:], pos - keep, start - keep
