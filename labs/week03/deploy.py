"""deploy.py -- deploy AgentRegistry + ThreatReport to a local Anvil node.

    anvil                      # terminal 1 (Foundry); prints 10 funded test accounts
    python deploy.py           # terminal 2

Account 0 is the registrar; accounts 1..4 register as agents and are activated.
Addresses and ABIs are written to deployments.json for agent_listener.py.
"""
from __future__ import annotations

import json
from pathlib import Path

from web3 import Web3

from build import compile_contracts

ROLES = {"Sentinel": 1, "Analyst": 2, "Validator": 3, "Responder": 4, "Auditor": 5}


# [deployBegin]
def deploy(w3: Web3, quorum: int = 2, n_agents: int = 4) -> dict:
    art = compile_contracts()
    registrar, agents = w3.eth.accounts[0], w3.eth.accounts[1:1 + n_agents]

    def send(fn, sender, value=0):
        tx = fn.transact({"from": sender, "value": value})
        return w3.eth.wait_for_transaction_receipt(tx)

    Reg = w3.eth.contract(abi=art["AgentRegistry"]["abi"], bytecode=art["AgentRegistry"]["bytecode"])
    reg_addr = send(Reg.constructor(), registrar).contractAddress
    registry = w3.eth.contract(address=reg_addr, abi=art["AgentRegistry"]["abi"])

    TR = w3.eth.contract(abi=art["ThreatReport"]["abi"], bytecode=art["ThreatReport"]["bytecode"])
    tr_addr = send(TR.constructor(reg_addr, quorum), registrar).contractAddress

    for i, agent in enumerate(agents):                       # self-register + activation
        role = ROLES["Sentinel"] if i == 0 else ROLES["Analyst"]
        send(registry.functions.register(role, f"ipfs://agent-{i}"), agent, Web3.to_wei(1, "ether"))
        send(registry.functions.setStatus(agent, 2), registrar)   # 2 = Status.Active
    return {"AgentRegistry": {"address": reg_addr, "abi": art["AgentRegistry"]["abi"]},
            "ThreatReport": {"address": tr_addr, "abi": art["ThreatReport"]["abi"]},
            "agents": agents}
# [deployEnd]


if __name__ == "__main__":
    w3 = Web3(Web3.HTTPProvider("http://127.0.0.1:8545"))
    assert w3.is_connected(), "start `anvil` first"
    info = deploy(w3)
    Path("deployments.json").write_text(json.dumps(info, indent=1))
    print("AgentRegistry:", info["AgentRegistry"]["address"])
    print("ThreatReport: ", info["ThreatReport"]["address"])
    print("active agents:", info["agents"])
