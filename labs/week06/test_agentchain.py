"""Tests for the mini AgentChain -- run with:  python -m pytest -q (in-process EVM)"""
import os

import pytest
from web3 import Web3
from web3.exceptions import ContractLogicError

from agentchain import (BENIGN, MALICIOUS, CompromisedAnalyst, build_team, deploy, run_alert)

try:
    from eth_tester.exceptions import TransactionFailed
    REVERT = (ContractLogicError, TransactionFailed)
except ImportError:
    REVERT = (ContractLogicError,)

quiet = dict(log=lambda *_: None)


@pytest.fixture
def env():
    w3 = Web3(Web3.EthereumTesterProvider())
    sentinel, analysts, responder = build_team()
    chain = deploy(w3, [sentinel, *analysts, responder])
    return w3, chain, sentinel, analysts, responder


def commitment(vote, salt, addr):
    return Web3.solidity_keccak(["uint8", "bytes32", "address"], [vote, salt, addr])


def test_end_to_end_scan_is_blocked_and_byzantine_agent_loses_reputation(env):
    w3, chain, sentinel, analysts, responder = env
    assert run_alert(chain, sentinel, analysts, responder, "198.51.100.77", 4, **quiet)["status"] == "Confirmed"
    assert run_alert(chain, sentinel, analysts, responder, "192.0.2.50", 2, **quiet)["status"] == "Rejected"
    rep = {a.name: chain.c["AlertConsensus"].functions.reputation(a.address).call() for a in analysts}
    assert rep == {"rule-analyst": 120, "llm-analyst": 120, "analyst-x": 60}
    assert responder.firewall == {"198.51.100.77"}
    assert chain.c["ResponsePlaybook"].functions.requests(1).call()[2] == 2      # Executed


def test_two_compromised_analysts_flip_the_outcome(env):
    """The BFT bound in action: with 2 of 3 voters Byzantine, consensus is wrong."""
    w3, chain, sentinel, analysts, responder = env
    analysts[1].__class__ = CompromisedAnalyst
    assert run_alert(chain, sentinel, analysts, responder, "198.51.100.77", 4, **quiet)["status"] == "Rejected"
    assert responder.firewall == set()


def test_copied_commitment_cannot_be_revealed(env):
    w3, chain, sentinel, analysts, responder = env
    ac, (a1, a2, _) = chain.c["AlertConsensus"], analysts
    chain.tx(ac.functions.openAlert("198.51.100.77", 4, os.urandom(32)), sentinel.address)
    salt = os.urandom(32)
    h = commitment(MALICIOUS, salt, a1.address)
    chain.tx(ac.functions.commit(1, h), a1.address)
    chain.tx(ac.functions.commit(1, h), a2.address)           # a2 copies a1's commitment
    chain.mine_until(ac.functions.getAlert(1).call()[6])
    chain.tx(ac.functions.reveal(1, MALICIOUS, salt), a1.address)
    with pytest.raises(REVERT):                                # bound to a1's address
        ac.functions.reveal(1, MALICIOUS, salt).transact({"from": a2.address})


def test_phase_and_role_rules(env):
    w3, chain, sentinel, analysts, responder = env
    ac, a1 = chain.c["AlertConsensus"], analysts[0]
    with pytest.raises(REVERT):                                # outsiders cannot open alerts
        ac.functions.openAlert("x", 3, os.urandom(32)).transact({"from": w3.eth.accounts[9]})
    chain.tx(ac.functions.openAlert("198.51.100.77", 4, os.urandom(32)), sentinel.address)
    with pytest.raises(REVERT):                                # reporter cannot vote
        ac.functions.commit(1, os.urandom(32)).transact({"from": sentinel.address})
    salt = os.urandom(32)
    chain.tx(ac.functions.commit(1, commitment(BENIGN, salt, a1.address)), a1.address)
    with pytest.raises(REVERT):                                # no reveal during commit phase
        ac.functions.reveal(1, BENIGN, salt).transact({"from": a1.address})
    with pytest.raises(REVERT):                                # no early finalisation
        ac.functions.finalize(1).transact({"from": a1.address})


def test_only_consensus_can_trigger_actions(env):
    w3, chain, sentinel, analysts, responder = env
    with pytest.raises(REVERT):
        chain.c["ResponsePlaybook"].functions.trigger(1, "10.0.0.1", 5).transact({"from": responder.address})
