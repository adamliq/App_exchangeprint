import math
import random

import numpy as np
import pytest

from exchangeprint.embed import HashingEmbedder, dot, percentile, token_hash
from exchangeprint.store import VectorStore


def test_token_hash_vectors():
    """Fixed values: the JavaScript engine must give the same."""
    assert [token_hash(t) for t in ("", "a", "kind:snd", "tpl:\U0001f525 sale")] == [2872998923, 444641715, 4090142147, 2139918617]


def bag(rng, n=12):
    """A random token bag."""
    return {f"t:{rng.randrange(300)}": rng.choice((0.5, 1.0, 1.6931471805599454))
            for _ in range(n)}


def test_embedding_is_normalised_and_order_free():
    rng = random.Random(3)
    e = HashingEmbedder()
    for _ in range(50):
        b = bag(rng)
        row = e.embed_one(b)
        assert list(row) == sorted(row) and math.isclose(sum(v * v for v in row.values()), 1, abs_tol=1e-6)
        items = list(b.items())
        rng.shuffle(items)
        assert e.embed_one(dict(items)) == row
    assert e.embed_one({}) == {}


def test_stop_tokens_are_skipped():
    assert HashingEmbedder(stop=["x"]).embed_one({"x": 5.0, "y": 1.0}) == HashingEmbedder().embed_one({"y": 1.0})
    with pytest.raises(ValueError):
        HashingEmbedder(0)


def test_percentile_is_numpys():
    rng = random.Random(5)
    for n in (1, 2, 7, 100):
        xs = [rng.random() for _ in range(n)]
        for p in (0, 0.5, 1, 50, 99, 100):
            assert percentile(xs, p) == float(np.percentile(xs, p))


def filled(n=300, seed=1):
    rng, e, s = random.Random(seed), HashingEmbedder(), VectorStore()
    for i in range(n):
        s.add(f"s{i}", f"e{i % 40}", float(i), e.embed_one(bag(rng)))
    return s, [e.embed_one(bag(rng)) for _ in range(40)]


def test_search_matches_brute_force_bit_for_bit():
    s, queries = filled()
    rows = list(s.rows())
    for q in queries + [rows[7][3]]:
        every = sorted(((dot(q, r[3]), i) for i, r in enumerate(rows) if i not in (7, 9)), key=lambda x: (-x[0], x[1]))
        hits, own = s.search(q, 5, entity="e7", exclude=("s7", "s9", "unknown"))
        assert hits == [(f"s{i}", v) for v, i in every[:5]]
        v, i = next((v, i) for v, i in every if i % 40 == 7)
        assert own == (f"s{i}", v)


def test_ties_upsert_and_edges():
    s, row = VectorStore(), HashingEmbedder().embed_one({"a": 1.0})
    assert s.search(row) == ([], None)
    for sid in ("z", "b", "a"):
        s.add(sid, "e", 0.0, row)
    assert [h[0] for h in s.search(row, 2)[0]] == ["z", "b"]            # the older row wins
    s.add("z", "e", 1.0, {})
    assert len(s) == 3 and [h[0] for h in s.search(row, 9)[0]] == ["b", "a", "z"]
    assert s.search(row, 3, entity="nobody") == (s.search(row, 3)[0], None)
    assert s.search(row, 3, entity="e", exclude=("z", "b", "a")) == ([], None)
    assert s.search({}, 1)[0] == [("z", 0.0)]


def test_state_round_trip_is_exact():
    s, _ = filled(100)
    again = VectorStore.from_list(s.to_list())
    assert list(again.rows()) == list(s.rows()) and again.to_list() == s.to_list()
