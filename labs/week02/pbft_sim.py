"""pbft_sim.py -- Week 2 lab: Practical Byzantine Fault Tolerance in asyncio.

A teaching simulation of the PBFT normal case (pre-prepare / prepare /
commit) with a *simplified* view change, run over an in-memory network
with random delays. Some replicas can be made Byzantine.

    python pbft_sim.py                          # 4 honest replicas
    python pbft_sim.py --faulty 1 --behaviour silent
    python pbft_sim.py --faulty 1 --behaviour silent --faulty-primary
    python pbft_sim.py --faulty 1 --behaviour equivocate --faulty-primary
    python pbft_sim.py --n 4 --faulty 2 --behaviour silent   # f exceeded

Simplifications (see the slides): no signatures/MACs, no checkpoints or
garbage collection, and the view change re-proposes pending requests
without carrying prepared certificates.
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import random
import statistics
import time
from collections import defaultdict
from dataclasses import dataclass


def digest(data: str) -> str:
    return hashlib.sha256(data.encode()).hexdigest()[:16]


# [msgBegin]
@dataclass(frozen=True)
class Msg:
    kind: str          # REQUEST | PRE-PREPARE | PREPARE | COMMIT | REPLY | VIEW-CHANGE
    view: int
    seq: int
    digest: str
    sender: int        # replica id, or -1 for the client
    payload: str = ""
# [msgEnd]


class Network:
    """Delivers messages after a random delay; counts traffic."""

    def __init__(self, n: int, delay: tuple[float, float], seed: int) -> None:
        self.inboxes = [asyncio.Queue() for _ in range(n)]
        self.client_inbox: asyncio.Queue = asyncio.Queue()
        self.delay, self.rng, self.sent = delay, random.Random(seed), 0
        self._tasks: set[asyncio.Task] = set()

    async def _deliver(self, queue: asyncio.Queue, msg: Msg) -> None:
        await asyncio.sleep(self.rng.uniform(*self.delay))
        await queue.put(msg)

    def send(self, dst, msg: Msg) -> None:
        self.sent += 1
        queue = self.client_inbox if dst == "client" else self.inboxes[dst]
        task = asyncio.get_running_loop().create_task(self._deliver(queue, msg))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    def broadcast(self, msg: Msg) -> None:
        for i in range(len(self.inboxes)):
            self.send(i, msg)


class Replica:
    def __init__(self, i: int, n: int, net: Network, behaviour: str = "honest",
                 timeout: float = 0.3) -> None:
        self.i, self.n, self.net, self.behaviour = i, n, net, behaviour
        self.f = (n - 1) // 3
        self.quorum = 2 * self.f + 1
        self.view, self.next_seq, self.next_exec = 0, 1, 1
        self.accepted: dict[tuple[int, int], tuple[str, str]] = {}  # (v,s) -> (d, payload)
        self.prepares: dict[tuple, set[int]] = defaultdict(set)
        self.commits: dict[tuple, set[int]] = defaultdict(set)
        self.sent_commit: set[tuple] = set()
        self.committed: dict[int, str] = {}                           # seq -> payload
        self.executed: list[str] = []
        self.pending: dict[str, str] = {}                             # digest -> payload
        self.vc_votes: dict[int, set[int]] = defaultdict(set)
        self.timeout, self.progress = timeout, 0

    def primary(self, view: int | None = None) -> int:
        return (self.view if view is None else view) % self.n

    async def run(self) -> None:
        asyncio.get_running_loop().create_task(self.watchdog())
        while True:
            msg = await self.net.inboxes[self.i].get()
            if self.behaviour == "silent":            # crashed or mute node
                continue
            getattr(self, "on_" + msg.kind.lower().replace("-", "_"))(msg)

    # [requestBegin]
    def on_request(self, m: Msg) -> None:
        if m.digest in self.pending or m.payload in self.executed:
            return
        self.pending[m.digest] = m.payload
        if self.i == self.primary():
            self.propose(m.payload)

    def propose(self, payload: str) -> None:
        seq, self.next_seq = self.next_seq, self.next_seq + 1
        if self.behaviour == "equivocate":            # different value per replica
            for r in range(self.n):
                fake = payload if r % 2 else payload + "-FORGED"
                self.net.send(r, Msg("PRE-PREPARE", self.view, seq, digest(fake), self.i, fake))
        else:
            self.net.broadcast(Msg("PRE-PREPARE", self.view, seq, digest(payload), self.i, payload))
    # [requestEnd]

    # [prepBegin]
    def on_pre_prepare(self, m: Msg) -> None:
        key = (m.view, m.seq)
        if m.view != self.view or m.sender != self.primary() or key in self.accepted:
            return                                    # accept one value per (view, seq)
        if digest(m.payload) != m.digest:
            return
        self.accepted[key] = (m.digest, m.payload)
        self.prepares[(m.view, m.seq, m.digest)].add(m.sender)   # pre-prepare counts
        self.net.broadcast(Msg("PREPARE", m.view, m.seq, m.digest, self.i))
        self.check_prepared(m.view, m.seq, m.digest)

    def on_prepare(self, m: Msg) -> None:
        self.prepares[(m.view, m.seq, m.digest)].add(m.sender)
        self.check_prepared(m.view, m.seq, m.digest)

    def check_prepared(self, v: int, s: int, d: str) -> None:
        key = (v, s, d)
        if (self.accepted.get((v, s), ("",))[0] == d and len(self.prepares[key]) >= self.quorum
                and key not in self.sent_commit):
            self.sent_commit.add(key)                 # prepared: 2f+1 matching votes
            self.net.broadcast(Msg("COMMIT", v, s, d, self.i))
            self.check_committed(v, s, d)
    # [prepEnd]

    # [commitBegin]
    def on_commit(self, m: Msg) -> None:
        self.commits[(m.view, m.seq, m.digest)].add(m.sender)
        self.check_committed(m.view, m.seq, m.digest)

    def check_committed(self, v: int, s: int, d: str) -> None:
        key = (v, s, d)
        if key in self.sent_commit and len(self.commits[key]) >= self.quorum and s not in self.committed:
            self.committed[s] = self.accepted[(v, s)][1]
            self.execute()

    def execute(self) -> None:
        while self.next_exec in self.committed:
            payload = self.committed[self.next_exec]
            self.executed.append(payload)
            self.pending.pop(digest(payload), None)
            self.progress += 1
            result = f"{payload}:applied"
            self.net.send("client", Msg("REPLY", self.view, self.next_exec, digest(result), self.i, result))
            self.next_exec += 1
    # [commitEnd]

    # [viewchangeBegin]
    async def watchdog(self) -> None:
        """Suspect the primary if requests are pending but nothing executes."""
        while True:
            seen = self.progress
            await asyncio.sleep(self.timeout)
            if self.pending and self.progress == seen and self.behaviour != "silent":
                self.net.broadcast(Msg("VIEW-CHANGE", self.view + 1, 0, "", self.i))

    def on_view_change(self, m: Msg) -> None:
        self.vc_votes[m.view].add(m.sender)
        if m.view > self.view and len(self.vc_votes[m.view]) >= self.quorum:
            self.view = m.view                        # simplified NEW-VIEW
            self.next_seq = self.next_exec
            if self.i == self.primary():
                for payload in list(self.pending.values()):
                    self.propose(payload)
    # [viewchangeEnd]

    def on_reply(self, m: Msg) -> None:              # replicas ignore replies
        pass


# [clientBegin]
async def client(net: Network, f: int, n_requests: int, timeout: float) -> list[float]:
    """Closed-loop client: waits for f+1 matching replies before the next request."""
    latencies = []
    for k in range(n_requests):
        payload = f"alert-{k}"
        start = time.perf_counter()
        net.broadcast(Msg("REQUEST", 0, 0, digest(payload), -1, payload))
        votes: dict[str, set[int]] = defaultdict(set)
        try:
            while True:
                m = await asyncio.wait_for(net.client_inbox.get(), timeout)
                if m.payload.startswith(payload + ":"):
                    votes[m.digest].add(m.sender)
                    if len(votes[m.digest]) >= f + 1:   # f+1 matching => at least 1 honest
                        latencies.append(time.perf_counter() - start)
                        break
        except asyncio.TimeoutError:
            print(f"  request {payload}: no f+1 matching replies (liveness lost)")
            break
    return latencies
# [clientEnd]


async def simulate(n: int, faulty: int, behaviour: str, faulty_primary: bool,
                   n_requests: int, seed: int = 7) -> dict:
    net = Network(n, delay=(0.001, 0.010), seed=seed)
    bad = set(range(faulty)) if faulty_primary else set(range(n - faulty, n))
    replicas = [Replica(i, n, net, behaviour if i in bad else "honest") for i in range(n)]
    for r in replicas:
        asyncio.get_running_loop().create_task(r.run())
    f = (n - 1) // 3
    t0 = time.perf_counter()
    lat = await client(net, f, n_requests, timeout=3.0)
    elapsed = time.perf_counter() - t0
    honest = [r for r in replicas if r.behaviour == "honest"]
    # safety: honest replicas never execute different values at the same position
    logs = [r.executed for r in honest]
    safe = all(a[:min(len(a), len(b))] == b[:min(len(a), len(b))] for a in logs for b in logs)
    return {"n": n, "f": f, "faulty": faulty, "behaviour": behaviour,
            "completed": len(lat), "views": max(r.view for r in honest),
            "mean_ms": 1000 * statistics.mean(lat) if lat else float("nan"),
            "throughput": len(lat) / elapsed, "msgs_per_req": net.sent / max(len(lat), 1),
            "safe": safe}


# [mainBegin]
def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--n", type=int, default=4)
    p.add_argument("--faulty", type=int, default=0)
    p.add_argument("--behaviour", choices=["silent", "equivocate"], default="silent")
    p.add_argument("--faulty-primary", action="store_true")
    p.add_argument("--requests", type=int, default=20)
    a = p.parse_args()
    r = asyncio.run(simulate(a.n, a.faulty, a.behaviour, a.faulty_primary, a.requests))
    print(f"n={r['n']} f={r['f']} faulty={r['faulty']} ({r['behaviour']}) "
          f"views={r['views']} completed={r['completed']}/{a.requests}")
    print(f"mean latency {r['mean_ms']:.1f} ms | throughput {r['throughput']:.1f} req/s "
          f"| {r['msgs_per_req']:.0f} msgs/req | safety {'OK' if r['safe'] else 'VIOLATED'}")
# [mainEnd]


if __name__ == "__main__":
    main()
