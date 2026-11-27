import random
from malhound.rdisasm import RangeSet


def test_matches_naive_set_on_random_ranges():
    rng = random.Random(7)
    rs, naive = RangeSet(), set()
    for _ in range(400):
        lo = rng.randrange(0, 5000)
        hi = lo + rng.randrange(0, 40)
        rs.add_range(lo, hi)
        naive.update(range(lo, hi))
    for x in range(0, 5100):
        assert (x in rs) == (x in naive)
    for lo, hi in [(0, 5100), (100, 200), (4990, 5100), (50, 50)]:
        assert rs.count_in(lo, hi) == sum(1 for x in naive if lo <= x < hi)


def test_large_range_is_one_interval_not_millions_of_ints():
    rs = RangeSet()
    rs.add_range(0x140001000, 0x140001000 + 50_000_000)
    rs.add_range(0x140001000 + 49_000_000, 0x140001000 + 60_000_000)
    assert rs.range_count() == 1
    assert rs.count_in(0x140001000, 0x140001000 + 60_000_000) == 60_000_000
    assert 0x140001000 + 59_999_999 in rs
    assert 0x140001000 + 60_000_000 not in rs


def test_adjacent_ranges_merge():
    rs = RangeSet()
    rs.add_range(10, 20); rs.add_range(20, 30)
    assert rs.range_count() == 1
