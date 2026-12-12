"""agent_listener.py -- an off-chain agent that reacts to on-chain events.

    python agent_listener.py --agent 2          # analyst agent (account index 2)
    python agent_listener.py --report 203.0.113.9 --agent 1   # sentinel reports

The "analysis" here is a deliberately simple rule (a local blocklist).
In Week 5 you replace `analyse()` with an LLM-based agent.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import time
from pathlib import Path

from web3 import Web3

LOCAL_BLOCKLIST = {"203.0.113.9", "198.51.100.23", "evil.example"}


def analyse(indicator: str) -> bool:
    """Return True if this agent believes the indicator is malicious."""
    return indicator in LOCAL_BLOCKLIST


# [listenBegin]
def listen(w3: Web3, threat, me: str, poll: float = 1.0, rounds: int | None = None) -> None:
    next_block = w3.eth.block_number
    while rounds is None or rounds > 0:
        latest = w3.eth.block_number
        if latest >= next_block:
            for ev in threat.events.ThreatReported().get_logs(from_block=next_block, to_block=latest):
                rid, ind = ev["args"]["id"], ev["args"]["indicator"]
                if ev["args"]["reporter"] == me or threat.functions.hasVoted(rid, me).call():
                    continue
                verdict = analyse(ind)
                tx = threat.functions.vote(rid, verdict).transact({"from": me})
                w3.eth.wait_for_transaction_receipt(tx)
                print(f"[{me[:8]}] report #{rid} {ind}: voted {'CONFIRM' if verdict else 'REJECT'}")
            for ev in threat.events.ThreatConfirmed().get_logs(from_block=next_block, to_block=latest):
                print(f"[{me[:8]}] >>> threat #{ev['args']['id']} CONFIRMED: block {ev['args']['indicator']}")
            next_block = latest + 1
        time.sleep(poll)
        if rounds is not None:
            rounds -= 1
# [listenEnd]


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--agent", type=int, default=2, help="index into deployments.json agents")
    p.add_argument("--report", help="report this indicator instead of listening")
    a = p.parse_args()
    info = json.loads(Path("deployments.json").read_text())
    w3 = Web3(Web3.HTTPProvider("http://127.0.0.1:8545"))
    threat = w3.eth.contract(address=info["ThreatReport"]["address"], abi=info["ThreatReport"]["abi"])
    me = info["agents"][a.agent - 1]
    if a.report:
        evidence = hashlib.sha256(f"pcap-for-{a.report}".encode()).digest()
        tx = threat.functions.report(a.report, 4, evidence).transact({"from": me})
        w3.eth.wait_for_transaction_receipt(tx)
        print(f"reported {a.report} from {me}")
    else:
        print(f"agent {me} listening ...")
        listen(w3, threat, me)


if __name__ == "__main__":
    main()
