"""agentchain.py -- Week 6 lab: an end-to-end mini AgentChain-Sec.

Five AI agents from different organisations are the participants of a
permissioned chain:
  * a sentinel detects suspicious network flows and opens alerts on-chain;
  * three analysts judge each alert independently and vote with commit-reveal;
    one of them is compromised (Byzantine) and always votes against the truth;
  * a responder executes the action the playbook contract requests.
AlertConsensus decides by reputation-weighted 2/3 majority, updates
reputations, and triggers ResponsePlaybook for confirmed alerts.

    python agentchain.py                 # in-process EVM, nothing to install but pip packages
    python agentchain.py --rpc http://127.0.0.1:8545   # against a running `anvil`
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import os
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from web3 import Web3
from web3.logs import DISCARD

from build import compile_contracts

HERE = Path(__file__).parent
MALICIOUS, BENIGN = 1, 2
STATUS = {1: "Open", 2: "Confirmed", 3: "Rejected", 4: "Inconclusive"}
ACTION = {1: "Monitor", 2: "RateLimit", 3: "BlockIP"}


def load_flows() -> list[dict]:
    with open(HERE / "data" / "flows.csv") as f:
        return list(csv.DictReader(f))


def flows_of(src: str) -> list[dict]:
    return [r for r in load_flows() if r["src_ip"] == src]


def evidence_hash(src: str) -> bytes:
    lines = ",".join(f"{r['ts']}:{r['dst_ip']}:{r['dst_port']}:{r['flags']}" for r in flows_of(src))
    return hashlib.sha256(lines.encode()).digest()


# [agentsBegin]
@dataclass
class Agent:
    name: str
    org: str
    role: str
    address: str = ""

    def judge(self, indicator: str) -> int:
        raise NotImplementedError


class Sentinel(Agent):
    """Flags sources that touch many ports (scan) or move a lot of data (volume)."""

    def detect(self) -> list[tuple[str, int, str]]:
        ports, packets = defaultdict(set), defaultdict(int)
        for r in load_flows():
            ports[r["src_ip"]].add(r["dst_port"])
            packets[r["src_ip"]] += int(r["packets"])
        alerts = [(s, 4, "port scan") for s, p in ports.items() if len(p) >= 20]
        alerts += [(s, 2, "high volume") for s, n in packets.items() if n >= 20_000]
        return alerts


class RuleAnalyst(Agent):
    """Deterministic expert rule: many distinct ports with SYN-only flows = scan."""

    def judge(self, indicator: str) -> int:
        fl = flows_of(indicator)
        syn_only = sum(r["flags"] == "S" for r in fl) / max(len(fl), 1)
        return MALICIOUS if len({r["dst_port"] for r in fl}) >= 20 and syn_only > 0.8 else BENIGN


class ReasoningAnalyst(Agent):
    """Stand-in for an LLM analyst: summarises the evidence and decides.
    Exercise: replace decide() with a Week 5 backend (OpenAI-compatible or Claude)."""

    def judge(self, indicator: str) -> int:
        fl = flows_of(indicator)
        summary = {"flows": len(fl), "ports": len({r["dst_port"] for r in fl}),
                   "avg_packets": sum(int(r["packets"]) for r in fl) / max(len(fl), 1)}
        return self.decide(summary)

    def decide(self, s: dict) -> int:      # tiny packets to many ports = reconnaissance
        return MALICIOUS if s["ports"] > 10 and s["avg_packets"] < 5 else BENIGN


class CompromisedAnalyst(RuleAnalyst):
    """A Byzantine agent (e.g. prompt-injected or stolen key): votes against the truth."""

    def judge(self, indicator: str) -> int:
        return BENIGN if super().judge(indicator) == MALICIOUS else MALICIOUS


# [analystsEnd]
class Responder(Agent):
    def __init__(self, *args, **kw) -> None:
        super().__init__(*args, **kw)
        self.firewall: set[str] = set()

    def execute(self, action: int, target: str) -> bytes:
        if ACTION[action] == "BlockIP":
            self.firewall.add(target)            # in the testbed: nftables / SDN rule (SP23)
        return hashlib.sha256(f"{ACTION[action]}:{target}:ok".encode()).digest()
# [agentsEnd]


@dataclass
class Chain:
    w3: Web3
    c: dict = field(default_factory=dict)       # contract objects by name

    def tx(self, fn, sender: str, value: int = 0):
        receipt = self.w3.eth.wait_for_transaction_receipt(fn.transact({"from": sender, "value": value}))
        assert receipt.status == 1, "transaction reverted"
        return receipt

    def mine_until(self, block: int) -> None:
        """Advance the chain so that the next transaction lands after `block`."""
        while self.w3.eth.block_number < block:
            self.w3.provider.make_request("evm_mine", [])


# [deployBegin]
def deploy(w3: Web3, agents: list[Agent], commit_blocks: int = 10, reveal_blocks: int = 10) -> Chain:
    art, admin = compile_contracts(), w3.eth.accounts[0]
    chain = Chain(w3)

    def new(name, *args):
        C = w3.eth.contract(abi=art[name]["abi"], bytecode=art[name]["bytecode"])
        addr = chain.tx(C.constructor(*args), admin).contractAddress
        chain.c[name] = w3.eth.contract(address=addr, abi=art[name]["abi"])
        return addr

    reg = new("AgentRegistry")
    cons = new("AlertConsensus", reg, commit_blocks, reveal_blocks)
    pb = new("ResponsePlaybook", reg, cons)
    chain.tx(chain.c["AlertConsensus"].functions.setPlaybook(pb), admin)
    roles = {"sentinel": 1, "analyst": 2, "responder": 4}
    for agent, account in zip(agents, w3.eth.accounts[1:]):
        agent.address = account
        chain.tx(chain.c["AgentRegistry"].functions.register(roles[agent.role], f"did:web:{agent.org}#{agent.name}"),
                 account, Web3.to_wei(1, "ether"))
        chain.tx(chain.c["AgentRegistry"].functions.setStatus(account, 2), admin)   # admitted
    return chain
# [deployEnd]


# [roundBegin]
def run_alert(chain: Chain, sentinel: Sentinel, analysts: list[Agent], responder: Responder,
              indicator: str, severity: int, log=print) -> dict:
    ac, pb = chain.c["AlertConsensus"], chain.c["ResponsePlaybook"]
    rcpt = chain.tx(ac.functions.openAlert(indicator, severity, evidence_hash(indicator)), sentinel.address)
    aid = ac.events.AlertOpened().process_receipt(rcpt, errors=DISCARD)[0]["args"]["id"]
    log(f"alert #{aid}: {sentinel.name} reports {indicator} (severity {severity})")

    secrets = {}
    for a in analysts:                                   # 1. commit hidden verdicts
        vote, salt = a.judge(indicator), os.urandom(32)
        secrets[a.address] = (vote, salt)
        h = Web3.solidity_keccak(["uint8", "bytes32", "address"], [vote, salt, a.address])
        chain.tx(ac.functions.commit(aid, h), a.address)
    commit_end, reveal_end = ac.functions.getAlert(aid).call()[6:8]
    chain.mine_until(commit_end)                         # commit phase ends
    for a in analysts:                                   # 2. reveal
        vote, salt = secrets[a.address]
        chain.tx(ac.functions.reveal(aid, vote, salt), a.address)
        log(f"  {a.name:>12} ({a.org}) votes {'MALICIOUS' if vote == MALICIOUS else 'benign'}")
    chain.mine_until(reveal_end)                         # reveal phase ends
    rcpt = chain.tx(ac.functions.finalize(aid), responder.address)   # 3. anyone may finalize
    status = STATUS[ac.functions.getAlert(aid).call()[3]]
    log(f"  consensus: {status}")

    for ev in pb.events.ActionRequested().process_receipt(rcpt, errors=DISCARD):     # 4. respond
        result = responder.execute(ev["args"]["action"], ev["args"]["target"])
        chain.tx(pb.functions.reportExecuted(aid, result), responder.address)
        log(f"  {responder.name} executed {ACTION[ev['args']['action']]} on {ev['args']['target']}")
    return {"id": aid, "status": status}
# [roundEnd]


def build_team() -> tuple[Sentinel, list[Agent], Responder]:
    sentinel = Sentinel("sentinel-1", "isp-b.example", "sentinel")
    analysts = [RuleAnalyst("rule-analyst", "bank-a.example", "analyst"),
                ReasoningAnalyst("llm-analyst", "hospital-c.example", "analyst"),
                CompromisedAnalyst("analyst-x", "univ-d.example", "analyst")]
    responder = Responder("responder-1", "isp-b.example", "responder")
    return sentinel, analysts, responder


# [mainBegin]
def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--rpc", help="JSON-RPC URL of a node (e.g. anvil); default: in-process EVM")
    a = p.parse_args()
    w3 = Web3(Web3.HTTPProvider(a.rpc)) if a.rpc else Web3(Web3.EthereumTesterProvider())
    sentinel, analysts, responder = build_team()
    chain = deploy(w3, [sentinel, *analysts, responder])
    for indicator, severity, reason in sentinel.detect():
        print(f"\n[{reason}]")
        run_alert(chain, sentinel, analysts, responder, indicator, severity)
    print("\nreputation:", {x.name: chain.c["AlertConsensus"].functions.reputation(x.address).call()
                            for x in analysts})
    print("firewall blocklist:", sorted(responder.firewall))
# [mainEnd]


if __name__ == "__main__":
    main()
