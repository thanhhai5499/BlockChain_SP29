"""Tests for pbft_sim.py -- run with:  python -m pytest -q"""
import asyncio

from pbft_sim import simulate


def run(**kw):
    return asyncio.run(simulate(n_requests=5, **kw))


def test_all_honest_commits_everything():
    r = run(n=4, faulty=0, behaviour="silent", faulty_primary=False)
    assert r["completed"] == 5 and r["safe"] and r["views"] == 0


def test_one_silent_backup_is_tolerated():
    r = run(n=4, faulty=1, behaviour="silent", faulty_primary=False)
    assert r["completed"] == 5 and r["safe"]


def test_silent_primary_triggers_view_change():
    r = run(n=4, faulty=1, behaviour="silent", faulty_primary=True)
    assert r["completed"] == 5 and r["safe"] and r["views"] >= 1


def test_equivocating_primary_cannot_break_safety():
    r = run(n=4, faulty=1, behaviour="equivocate", faulty_primary=True)
    assert r["safe"] and r["completed"] == 5


def test_more_than_f_faults_loses_liveness_not_safety():
    r = asyncio.run(simulate(n=4, faulty=2, behaviour="silent", faulty_primary=False, n_requests=1))
    assert r["completed"] == 0 and r["safe"]
