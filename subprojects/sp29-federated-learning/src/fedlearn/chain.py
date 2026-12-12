"""Compile and deploy FLCoordinator (+ the Week 3 AgentRegistry) for tests and demos.

Temporary glue that mirrors labs/week06 (build.py, Chain, deploy). It is replaced by
SP2's AgentSDK once that is merged; keeping the same shape makes the swap mechanical.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import solcx
from web3 import Web3

SP29 = Path(__file__).resolve().parents[2]          # subprojects/sp29-federated-learning
REPO = SP29.parents[1]
SOLC_VERSION = "0.8.24"
ACTIVE = 2                      # AgentRegistry.Status.Active
ROLE_ANALYST = 2                # workers register as analysts until SP6 adds a trainer role


def compile_contracts() -> dict[str, dict]:
    files = [SP29 / "contracts" / "IFLCoordinator.sol", SP29 / "contracts" / "FLCoordinator.sol",
             REPO / "labs" / "week03" / "contracts" / "AgentRegistry.sol"]
    std = {"language": "Solidity",
           "sources": {p.name: {"content": p.read_text(encoding="utf-8")} for p in files},
           "settings": {"optimizer": {"enabled": True, "runs": 200},
                        "outputSelection": {"*": {"*": ["abi", "evm.bytecode.object"]}}}}
    out = solcx.compile_standard(std, solc_version=SOLC_VERSION, allow_paths=str(REPO))
    errors = [e for e in out.get("errors", []) if e["severity"] == "error"]
    if errors:
        raise RuntimeError("\n".join(e["formattedMessage"] for e in errors))
    return {name: {"abi": c["abi"], "bytecode": "0x" + c["evm"]["bytecode"]["object"]}
            for contracts in out["contracts"].values() for name, c in contracts.items()
            if c["evm"]["bytecode"]["object"]}


@dataclass
class Chain:
    w3: Web3
    c: dict = field(default_factory=dict)

    def tx(self, fn, sender: str, value: int = 0):
        receipt = self.w3.eth.wait_for_transaction_receipt(fn.transact({"from": sender, "value": value}))
        assert receipt.status == 1, "transaction reverted"
        return receipt

    def mine_until(self, block: int) -> None:
        while self.w3.eth.block_number < block:
            self.w3.provider.make_request("evm_mine", [])


def deploy(w3: Web3, workers: list[str], commit_blocks: int = 5) -> Chain:
    """accounts[0] deploys (registrar + coordinator); each worker registers and is admitted."""
    art, admin = compile_contracts(), w3.eth.accounts[0]
    chain = Chain(w3)

    def new(name, *args):
        C = w3.eth.contract(abi=art[name]["abi"], bytecode=art[name]["bytecode"])
        addr = chain.tx(C.constructor(*args), admin).contractAddress
        chain.c[name] = w3.eth.contract(address=addr, abi=art[name]["abi"])
        return addr

    reg = new("AgentRegistry")
    new("FLCoordinator", reg, commit_blocks)
    for i, account in enumerate(workers):
        chain.tx(chain.c["AgentRegistry"].functions.register(ROLE_ANALYST, f"did:web:org{i}.example#fl-worker"),
                 account, Web3.to_wei(1, "ether"))
        chain.tx(chain.c["AgentRegistry"].functions.setStatus(account, ACTIVE), admin)
    return chain
