"""Aggregation rules, including the core SP29 claim: a poisoned worker is damped."""
import numpy as np
import pytest

from fedlearn import aggregate, coordinate_median, krum, mean, multi_krum


def honest(n=5, d=20, seed=0):
    rng = np.random.default_rng(seed)
    target = np.linspace(-1, 1, d)
    return target, [target + rng.normal(0, 0.05, d) for _ in range(n)]


def test_mean_is_sample_weighted():
    out = mean([np.array([0.0, 0.0]), np.array([4.0, 8.0])], weights=[3, 1])
    assert np.allclose(out.vector, [1.0, 2.0]) and out.accepted == (0, 1)


def test_mean_rejects_bad_weights():
    with pytest.raises(ValueError):
        mean([np.zeros(2), np.ones(2)], weights=[1, 0])


def test_median_is_coordinate_wise():
    out = coordinate_median([np.array([1.0, 10.0]), np.array([2.0, 30.0]), np.array([9.0, 20.0])])
    assert np.allclose(out.vector, [2.0, 20.0])


def test_krum_needs_enough_workers():
    with pytest.raises(ValueError):
        krum([np.zeros(3)] * 4, f=1)          # n = 4 is not > 2f + 2 = 4


def test_krum_picks_an_honest_update():
    _, ups = honest(n=6)
    ups[2] = ups[2] + 100.0                    # outlier
    out = krum(ups, f=1)
    assert out.accepted != (2,)
    assert np.allclose(out.vector, ups[out.accepted[0]])


def test_multi_krum_drops_the_outlier():
    _, ups = honest(n=6)
    ups[4] = -50.0 * np.ones_like(ups[4])
    out = multi_krum(ups, f=1)
    assert 4 not in out.accepted and len(out.accepted) == 5


@pytest.mark.parametrize("method", ["median", "krum", "multi_krum"])
def test_poisoned_worker_is_damped_but_moves_the_mean(method):
    target, ups = honest(n=6, seed=1)
    ups[0] = -20.0 * target                    # scaled sign-flip attack
    err_mean = np.linalg.norm(aggregate("mean", ups).vector - target)
    err_robust = np.linalg.norm(aggregate(method, ups, f=1).vector - target)
    assert err_mean > 1.0                      # one attacker drags FedAvg far away
    assert err_robust < 0.2                    # the robust rule stays near the honest target


def test_non_finite_updates_are_refused():
    with pytest.raises(ValueError):
        coordinate_median([np.array([np.nan, 1.0]), np.ones(2), np.ones(2)])


def test_unknown_method():
    with pytest.raises(ValueError):
        aggregate("trimmed_mean", [np.ones(2)])
