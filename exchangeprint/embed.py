"""Fingerprint tokens -> sparse vector, with the signed hashing trick.

Local and deterministic: no session data leaves the box. Each weighted token is hashed (FNV-1a 32
over UTF-8, then murmur3's fmix32 finaliser) to a slot ``h % dim`` and a sign (``+1`` when the top
bit is set), the weights are summed per slot in float64 in sorted token order, and the row is
L2-normalised to float32. The same hash in JavaScript (Math.imul) gives the same vectors.

Tokens in ``STOP_TOKENS`` and in the learned stop-list are skipped: they add nothing to similarity
and make the store's posting lists long.
"""
from __future__ import annotations

import math
import struct
from array import array
from functools import lru_cache
from typing import Iterable, Sequence

DIM = 2048
SparseRow = dict  # dict[int, float]: column -> float32 value, L2-normalised, columns ascending
STOP_TOKENS = frozenset({"b:size_kb:0"})        # says nothing: the size is missing or tiny

TOKEN_CACHE = 1 << 18


@lru_cache(maxsize=TOKEN_CACHE)
def token_hash(token: str) -> int:
    """FNV-1a 32-bit over UTF-8, then the murmur3 fmix32 finaliser.
    Trivial to reproduce bit for bit in JavaScript with Math.imul."""
    h = 0x811C9DC5
    for b in token.encode("utf-8"):
        h ^= b
        h = (h * 0x01000193) & 0xFFFFFFFF
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & 0xFFFFFFFF
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & 0xFFFFFFFF
    h ^= h >> 16
    return h


@lru_cache(maxsize=TOKEN_CACHE)
def _slot(token: str, dim: int) -> tuple[int, float]:
    h = token_hash(token)
    return h % dim, (1.0 if h >> 31 else -1.0)


_F32 = struct.Struct("<f")


def f32(x: float) -> float:
    """Round to the nearest float32 (Math.fround)."""
    return _F32.unpack(_F32.pack(x))[0]


def normalise(row: dict[int, float]) -> SparseRow:
    """L2-normalised copy: divide in float64 by sqrt(fsum of squares), round to float32, sorted
    by column, zeros dropped. An all-zero row stays empty."""
    cols = sorted(row)
    vals = [row[j] for j in cols]
    n = math.sqrt(math.fsum(v * v for v in vals))
    if n == 0.0:
        return {}
    out = array("f", (v / n for v in vals)).tolist()
    return {j: v for j, v in zip(cols, out) if v != 0.0}


def dot(a: SparseRow, b: SparseRow) -> float:
    """Cosine of two normalised rows: products in float64, summed in ascending column order from
    0.0, then rounded to float32 (the store's order)."""
    s = 0.0
    for j in sorted(a.keys() & b.keys()):
        s += a[j] * b[j]
    return f32(s)


def percentile(values: Sequence[float], p: float) -> float:
    """Linear-interpolation percentile, step by step as numpy.percentile's default (the lerp
    runs from the upper neighbour when gamma >= 0.5)."""
    xs = sorted(values)
    if not xs:
        raise ValueError("percentile of an empty sequence")
    virtual = (len(xs) - 1) * (p / 100.0)
    lo = math.floor(virtual)
    if lo >= len(xs) - 1:
        return float(xs[-1])
    gamma = virtual - lo
    a, b = xs[lo], xs[lo + 1]
    return b - (b - a) * (1.0 - gamma) if gamma >= 0.5 else a + (b - a) * gamma


class HashingEmbedder:
    """Signed hashing embedder producing L2-normalised sparse rows."""

    name = "hashing"

    def __init__(self, dim: int = DIM, stop: Iterable[str] = ()) -> None:
        if dim <= 0:
            raise ValueError("dim must be positive")
        self.dim = dim
        self.stop = STOP_TOKENS | frozenset(stop)

    def embed_one(self, tokens: dict[str, float]) -> SparseRow:
        """One token bag -> {column: float32 value}. Weights are summed in float64 in sorted
        token order, which makes the sums bit-identical across processes and languages."""
        acc: dict[int, float] = {}
        for tok in sorted(tokens):
            if tok not in self.stop:
                j, sign = _slot(tok, self.dim)
                acc[j] = acc.get(j, 0.0) + sign * tokens[tok]
        return normalise(acc)
