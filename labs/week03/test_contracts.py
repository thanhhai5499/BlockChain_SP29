"""Contract tests on an in-process EVM (no Anvil needed).

    pip install "web3[tester]" py-solc-x pytest
    python -c "import solcx; solcx.install_solc('0.8.24')"
    python -m pytest -q
"""
import pytest
from web3 import Web3
from web3.exceptions import ContractLogicError
from web3.logs import DISCARD

from deploy import deploy

try:                                       # in-process EVM raises its own error type
    from eth_tester.exceptions import TransactionFailed
    REVERT = (ContractLogicError, TransactionFailed)
except ImportError:
    REVERT = (ContractLogicError,)

ETH = Web3.to_wei(1, "ether")


@pytest.fixture
def env():
    w3 = Web3(Web3.EthereumTesterProvider())
    info = deploy(w3, quorum=2, n_agents=4)
    reg = w3.eth.contract(address=info["AgentRegistry"]["address"], abi=info["AgentRegistry"]["abi"])
    tr = w3.eth.contract(address=info["ThreatReport"]["address"], abi=info["ThreatReport"]["abi"])
    return w3, reg, tr, info["agents"]


def tx(w3, fn, sender, value=0):
    return w3.eth.wait_for_transaction_receipt(fn.transact({"from": sender, "value": value}))


def test_agents_are_active(env):
    w3, reg, tr, agents = env
    assert reg.functions.agentCount().call() == 4
    assert all(reg.functions.isActive(a).call() for a in agents)
    assert not reg.functions.isActive(w3.eth.accounts[9]).call()


def test_quorum_confirms_threat(env):
    w3, reg, tr, (a1, a2, a3, a4) = env
    tx(w3, tr.functions.report("203.0.113.9", 4, b"\x01" * 32), a1)
    tx(w3, tr.functions.vote(1, True), a2)
    assert tr.functions.reports(1).call()[6] == 1            # still Open
    receipt = tx(w3, tr.functions.vote(1, True), a3)
    assert tr.functions.reports(1).call()[6] == 2            # Confirmed
    confirmed = tr.events.ThreatConfirmed().process_receipt(receipt, errors=DISCARD)
    assert confirmed[0]["args"]["indicator"] == "203.0.113.9"


def test_rejection_quorum(env):
    w3, reg, tr, (a1, a2, a3, a4) = env
    tx(w3, tr.functions.report("192.0.2.1", 2, b"\x02" * 32), a1)
    tx(w3, tr.functions.vote(1, False), a2)
    tx(w3, tr.functions.vote(1, False), a3)
    assert tr.functions.reports(1).call()[6] == 3            # Rejected


def test_reporter_and_double_votes_are_refused(env):
    w3, reg, tr, (a1, a2, a3, a4) = env
    tx(w3, tr.functions.report("evil.example", 5, b"\x03" * 32), a1)
    with pytest.raises(REVERT):
        tr.functions.vote(1, True).transact({"from": a1})
    tx(w3, tr.functions.vote(1, True), a2)
    with pytest.raises(REVERT):
        tr.functions.vote(1, True).transact({"from": a2})


def test_outsiders_and_suspended_agents_cannot_report(env):
    w3, reg, tr, (a1, a2, a3, a4) = env
    outsider = w3.eth.accounts[9]
    with pytest.raises(REVERT):
        tr.functions.report("x", 3, b"\x00" * 32).transact({"from": outsider})
    tx(w3, reg.functions.setStatus(a1, 3), w3.eth.accounts[0])   # suspend
    with pytest.raises(REVERT):
        tr.functions.report("x", 3, b"\x00" * 32).transact({"from": a1})


def test_only_registrar_changes_status_and_stake_is_refunded(env):
    w3, reg, tr, (a1, a2, a3, a4) = env
    with pytest.raises(REVERT):
        reg.functions.setStatus(a2, 3).transact({"from": a1})
    before = w3.eth.get_balance(a2)
    receipt = tx(w3, reg.functions.exit(), a2)
    fee = receipt["gasUsed"] * receipt["effectiveGasPrice"]
    assert w3.eth.get_balance(a2) == before + ETH - fee
    assert not reg.functions.isActive(a2).call()
