"""Exact cosine search over sparse rows, with an inverted index in NumPy.

Rows keep their insertion order; the older row wins a tie. A score is the float64 sum of the
products in ascending column order, rounded to float32: the same bits as `embed.dot` and as the
JavaScript engine.
"""
from __future__ import annotations

from typing import Collection, Iterator, Sequence

import numpy as np

from .embed import DIM, SparseRow, f32

Hit = tuple[str, float]         # (session id, score)


class VectorStore:
    def __init__(self, dim: int = DIM) -> None:
        self.dim = dim
        self.sids: list[str] = []
        self.entities: list[str] = []
        self.starts: list[float] = []
        self.vectors: list[SparseRow] = []
        self.real: list[bool] = []                  # it had a signal beyond everyday change
        self.index: dict[str, int] = {}             # session id -> row number
        self._post: list[tuple] | None = None       # column -> (row numbers, values)
        self._of: dict[str, list[int]] = {}         # entity -> row numbers

    def __len__(self) -> int:
        return len(self.sids)

    def add(self, sid: str, entity: str, start: float, row: SparseRow, real: bool = True) -> None:
        """Append, or replace the row of a known session id in place."""
        i = self.index.get(sid)
        if i is None:
            self.index[sid] = len(self.sids)
            self.sids.append(sid)
            self.entities.append(entity)
            self.starts.append(start)
            self.vectors.append(row)
            self.real.append(real)
        else:
            self.entities[i], self.starts[i], self.vectors[i], self.real[i] = entity, start, row, real
        self._post = None

    def rows(self) -> Iterator[tuple[str, str, float, SparseRow, bool]]:
        """(session id, entity, start, vector, real), oldest first."""
        return zip(self.sids, self.entities, self.starts, self.vectors, self.real)

    # --------------------------------------------------------------------------- searching
    def _build(self) -> None:
        n = sum(map(len, self.vectors))
        cols = np.fromiter((j for r in self.vectors for j in r), np.int64, n)
        vals = np.fromiter((x for r in self.vectors for x in r.values()), np.float64, n)
        nums = np.repeat(np.arange(len(self.vectors)), [len(r) for r in self.vectors])
        order = np.argsort(cols, kind="stable")
        cols, vals, nums = cols[order], vals[order], nums[order]
        cut = np.searchsorted(cols, np.arange(self.dim + 1))
        self._post = [(nums[cut[j]:cut[j + 1]], vals[cut[j]:cut[j + 1]]) for j in range(self.dim)]
        self._of = {}
        for i, e in enumerate(self.entities):
            self._of.setdefault(e, []).append(i)

    def scores(self, row: SparseRow) -> np.ndarray:
        """float32 cosine of `row` with every stored row."""
        if self._post is None:
            self._build()
        out = np.zeros(len(self.sids))
        for j in sorted(row):
            nums, vals = self._post[j]
            out[nums] += vals * row[j]              # a row occurs once per column
        return out.astype(np.float32)

    def search(self, row: SparseRow, k: int = 3, *, entity: str | None = None,
               exclude: Collection[str] = ()) -> tuple[list[Hit], Hit | None]:
        """The k best rows (score descending, ties to the older row) and the best row of
        `entity` itself. Rows named in `exclude` are left out of both."""
        if not self.sids:
            return [], None
        scores = self.scores(row)
        out = {self.index[s] for s in exclude if s in self.index}
        for i in out:
            scores[i] = -2.0
        own = None
        if entity is not None:
            mine = [i for i in self._of.get(entity, ()) if i not in out]
            if mine:
                i = min(mine, key=lambda i: (-scores[i], i))
                own = (self.sids[i], float(scores[i]))
        k = min(k, len(self.sids) - len(out))
        if k <= 0:
            return [], own
        floor = np.partition(scores, -k)[-k]
        top = np.flatnonzero(scores >= floor)
        top = top[np.argsort(-scores[top], kind="stable")][:k]
        return [(self.sids[i], float(scores[i])) for i in top.tolist()], own

    # ------------------------------------------------------------------------------- state
    def to_list(self) -> list[list]:
        """[[session id, entity, start, [columns], [values], real]]; nine significant digits are
        enough to restore a float32."""
        return [[sid, e, start, list(r), [float(f"{x:.9g}") for x in r.values()], real]
                for sid, e, start, r, real in self.rows()]

    @classmethod
    def from_list(cls, rows: Sequence[Sequence], dim: int = DIM) -> "VectorStore":
        self = cls(dim)
        for sid, entity, start, cols, vals, real in rows:
            self.add(sid, entity, start, {int(j): f32(x) for j, x in zip(cols, vals, strict=True)}, bool(real))
        return self
