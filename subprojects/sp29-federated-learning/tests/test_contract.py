"""FLCoordinator on the in-process EVM: one round end to end, plus phase and access rules."""
import numpy as np
import pytest
from web3 import Web3
from web3.exceptions import ContractLogicError

from fedlearn import commitment, delta_hash, model_hash
from fedlearn.chain import deploy

try:
    from eth_tester.exceptions import TransactionFailed
    REVERT = (ContractLogicError, TransactionFailed)
except ImportError:
    REVERT = (ContractLogicError,)

MEDIAN = 2


@pytest.fixture
def env():
    w3 = Web3(Web3.EthereumTesterProvider())
    workers = w3.eth.accounts[1:4]
    chain = deploy(w3, workers, commit_blocks=5)
    return w3, chain, chain.c["FLCoordinator"], w3.eth.accounts[0], workers


def h(x):
    return model_hash(np.full(9, float(x)))


def test_one_round_end_to_end(env):
    w3, chain, fl, coord, workers = env
    chain.tx(fl.functions.openRound(h(0), MEDIAN), coord)
    assert fl.functions.currentRound().call() == 1
    deltas = {w: np.full(9, i + 1.0) for i, w in enumerate(workers)}
    for w, d in deltas.items():
        chain.tx(fl.functions.commitUpdate(1, commitment(1, delta_hash(d), w), 1000), w)
    commit_end = fl.functions.getRound(1).call()[5]
    chain.mine_until(commit_end + 1)
    chain.tx(fl.functions.finalizeRound(1, h(2), b"\x01" * 32, 3), coord)
    base, new, _, method, status, _, accepted, listed = fl.functions.getRound(1).call()
    assert (base, new, method, status, accepted) == (h(0), h(2), MEDIAN, 2, 3)
    assert listed == list(workers)
    assert fl.functions.globalModelHash().call() == h(2)
    w0 = workers[0]
    assert fl.functions.verifyUpdate(1, w0, delta_hash(deltas[w0])).call()
    assert not fl.functions.verifyUpdate(1, w0, delta_hash(deltas[w0] + 1)).call()    # tampered delta


def test_rounds_are_chained(env):
    w3, chain, fl, coord, workers = env
    chain.tx(fl.functions.openRound(h(0), MEDIAN), coord)
    with pytest.raises(REVERT):                                   # round 1 still open
        fl.functions.openRound(h(0), MEDIAN).transact({"from": coord})
    chain.tx(fl.functions.commitUpdate(1, commitment(1, h(5), workers[0]), 10), workers[0])
    chain.mine_until(fl.functions.getRound(1).call()[5] + 1)
    chain.tx(fl.functions.finalizeRound(1, h(1), b"\x01" * 32, 1), coord)
    with pytest.raises(REVERT):                                   # must build on round 1's model
        fl.functions.openRound(h(0), MEDIAN).transact({"from": coord})
    chain.tx(fl.functions.openRound(h(1), MEDIAN), coord)
    assert fl.functions.currentRound().call() == 2


def test_access_and_phase_rules(env):
    w3, chain, fl, coord, workers = env
    outsider = w3.eth.accounts[8]
    with pytest.raises(REVERT):                                   # only the coordinator opens
        fl.functions.openRound(h(0), MEDIAN).transact({"from": workers[0]})
    chain.tx(fl.functions.openRound(h(0), MEDIAN), coord)
    c = commitment(1, h(3), outsider)
    with pytest.raises(REVERT):                                   # unregistered worker
        fl.functions.commitUpdate(1, c, 10).transact({"from": outsider})
    chain.tx(fl.functions.commitUpdate(1, commitment(1, h(3), workers[0]), 10), workers[0])
    with pytest.raises(REVERT):                                   # one commit per round
        fl.functions.commitUpdate(1, commitment(1, h(4), workers[0]), 10).transact({"from": workers[0]})
    with pytest.raises(REVERT):                                   # no finalisation during commit window
        fl.functions.finalizeRound(1, h(1), b"\x01" * 32, 1).transact({"from": coord})
    chain.mine_until(fl.functions.getRound(1).call()[5] + 1)
    with pytest.raises(REVERT):                                   # commit window closed
        fl.functions.commitUpdate(1, commitment(1, h(4), workers[1]), 10).transact({"from": workers[1]})
    with pytest.raises(REVERT):                                   # only the coordinator finalizes
        fl.functions.finalizeRound(1, h(1), b"\x01" * 32, 1).transact({"from": workers[0]})
    with pytest.raises(REVERT):                                   # cannot accept more than committed
        fl.functions.finalizeRound(1, h(1), b"\x01" * 32, 2).transact({"from": coord})


def test_copied_commitment_does_not_verify_for_the_copier(env):
    w3, chain, fl, coord, workers = env
    a, b = workers[0], workers[1]
    chain.tx(fl.functions.openRound(h(0), MEDIAN), coord)
    dh = delta_hash(np.ones(9))
    c = commitment(1, dh, a)
    chain.tx(fl.functions.commitUpdate(1, c, 10), a)
    chain.tx(fl.functions.commitUpdate(1, c, 10), b)              # b free-rides on a's commitment
    assert fl.functions.verifyUpdate(1, a, dh).call()
    assert not fl.functions.verifyUpdate(1, b, dh).call()         # bound to a's address
