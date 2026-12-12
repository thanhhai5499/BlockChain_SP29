# SP29 — Federated learning: design document (M1)

| | |
|---|---|
| Sub-project | SP29 · federated learning · WP6 Data & privacy · **EXT** · difficulty 4 |
| Consumes | SP16 (labelled flows / `Alert`), SP6 `IAgentRegistry`, SP2 AgentSDK (when merged) |
| Reports via | SP38 (F1, false-positive rate), SP37 testbed from W3 |
| Status | **Interfaces frozen at M1**. Changes after M1 go through a change request. |

## 1. Goal and claims

Organisations that each see only part of the attack landscape jointly train one
intrusion-detection model **without sharing raw traffic**. Only model deltas leave an
organisation, and only their **hashes** go on-chain. We will test two claims, and nothing more:

1. **C1 (benefit).** On a shared CIC-IDS2017 test set, the federated model has a higher F1 than
   a model trained by any single organisation on its own slice.
2. **C2 (robustness).** When one worker submits a poisoned delta, the Byzantine-robust
   aggregators (coordinate-wise median, Krum) limit the damage. Plain FedAvg (mean) does not.
   We measure the effect as the drop in F1, with and without the attacker.

Non-goals (stated so nobody over-reads the results): confidentiality of the deltas themselves
(secure aggregation, homomorphic encryption as in DeepChain), differential privacy, incentives or
payments, and deep models. Section 9 lists the extensions these would need.

## 2. Background (readings)

* **FedAvg** (McMahan et al., 2017). Each client runs E epochs of SGD on its own data. The
  server takes the sample-weighted mean of the results.
* **Byzantine-tolerant aggregation** (Blanchard et al., 2017). No linear rule survives even one
  Byzantine worker. **Krum** picks the update whose summed squared distance to its n−f−2 nearest
  neighbours is smallest, and requires n > 2f+2. Coordinate-wise median (Yin et al., 2018)
  tolerates fewer than n/2 Byzantine workers per coordinate.
* **Blockchained FL** (Kim et al., 2020) and **DeepChain** (Weng et al., 2021). The ledger
  removes the trusted aggregator as a single point of failure and makes every round auditable.
  Our chain is a permissioned QBFT chain (SP1), so it has instant finality and BlockFL's forking
  problem does not arise.

## 3. Roles and architecture

```
 org A worker ─┐  delta_A (off-chain)        ┌──────────────── chain (QBFT) ───────────────┐
 org B worker ─┼──────────────► coordinator  │ AgentRegistry (SP6)  isActive(worker)        │
 org C worker ─┘                 aggregates   │ FLCoordinator (SP29)                         │
      │  commitUpdate(round, H, n_k) ───────────►  openRound / commitUpdate / finalizeRound   │
      └──────────── global model (off-chain, hash on-chain) ◄──────────────────────────────┘
```

* **Worker**: one per organisation, or several per organisation (see §5). It is a registered,
  active agent in `AgentRegistry` and holds its labelled flows privately (`LabelledFlow`).
* **Coordinator**: a consortium agent (the deployer in tests). It opens rounds, collects deltas
  off-chain, aggregates them, and finalizes. It is **not trusted**: everything it does can be
  recomputed from on-chain hashes plus the off-chain deltas (§6).
* **Model**: binary logistic regression (benign/attack) over d CICFlowMeter features. The
  parameters are flat, `[w_1..w_d, b]`, so the model has d+1 values. It is small enough that
  communication cost is easy to state exactly, and it is deterministic.

## 4. One round

| Step | Who | What | Where |
|---|---|---|---|
| 1 | coordinator | publish `FLRoundConfig`; `openRound(baseModelHash, method)` | chain + off-chain |
| 2 | worker k | `local_train` from the global params: E epochs, lr, batch B, seed | local |
| 3 | worker k | δ_k = params_k − params_global; H_k = keccak256(float32-le(δ_k)) | local |
| 4 | worker k | `commitUpdate(r, keccak256(r ‖ H_k ‖ address_k), n_k)` before `commitEnd` | chain |
| 5 | worker k | send δ_k to the coordinator | off-chain |
| 6 | coordinator | check each δ_k with `verifyUpdate(r, k, H_k)`; drop mismatches and late deltas | chain (view) |
| 7 | coordinator | aggregate with the round's method; new model = base + aggregate | local |
| 8 | coordinator | publish `AggregationResult`; `finalizeRound(r, newModelHash, resultHash, accepted)` | chain + off-chain |

Rounds are **chained**. `openRound` for round r+1 must pass exactly the `globalModelHash`
that round r finalized, so nobody can silently swap the model between rounds. The method is
fixed at `openRound`, before any update is seen, so the coordinator cannot pick the rule that
suits it after the fact. Deadlines are measured in blocks (`commitBlocks`), as in
`AlertConsensus` (labs/week06).

## 5. Aggregation and the worker-count constraint

| Method | Rule | Tolerates | Weighted by n_k |
|---|---|---|---|
| `mean` (FedAvg) | Σ n_k δ_k / Σ n_k | 0 Byzantine | yes |
| `median` | per-coordinate median | < n/2 per coordinate | no |
| `krum` | argmin_i Σ_{j∈N(i)} ‖δ_i − δ_j‖², \|N(i)\| = n−f−2 | f, if n > 2f+2 | no |
| `multi_krum` | mean of the m best Krum scores (default m = n−f) | f, if n > 2f+2 | no |

**Constraint.** The spec says "two or three org slices". With f = 1, Krum needs at least
**5 workers**, and the median of 3 tolerates exactly one attacker. Decisions:

* With 3 organisations the default method is `median`. This setting is the C1 experiment.
* For the C2 experiment each organisation runs **2 workers** on disjoint halves of its slice,
  giving n = 6 and f = 1. Krum is then within its theoretical bound. The report states clearly
  that this is a simulation choice.
* `n_k` is self-reported, so a worker could inflate it to dominate FedAvg. Only `mean` uses
  it. This is one more reason the robust rules ignore it.

The aggregators are implemented and unit-tested at M1 (`fedlearn/aggregators.py`). The
tests already show that one scaled sign-flip attacker drags the mean far away from the honest
target while median, Krum and Multi-Krum stay close. W4 repeats this on real data.

## 6. On-chain commitment (frozen encoding)

* **Vector encoding**: the flat parameter or delta vector as float32, little-endian, C order,
  no header. 4·(d+1) bytes.
* **Delta / model hash**: `keccak256(encoding)`.
* **Commitment**: `keccak256(abi.encodePacked(uint64 round, bytes32 deltaHash, address worker))`.
  Binding the worker's address is the same trick `AlertConsensus` uses: a worker who copies
  another worker's commitment cannot make it verify as their own (tested).
* **Result hash**: `keccak256(canonical JSON of AggregationResult)`, where canonical means
  sorted keys, separators `,` and `:`, and UTF-8.

Gas stays constant per worker per round (one 32-byte commitment plus a sample count), whatever
the model size. Only hashes go on-chain; deltas never do.

**Audit.** Given the deltas, anyone can verify each one against its on-chain commitment,
re-run the deterministic aggregator, and compare the result with `newModelHash` and
`resultHash`. A coordinator that cheats is therefore *detected*, though not *prevented*;
preventing it would need SP36 governance or a zk/optimistic proof (out of scope).

## 7. Threat model

| Threat | Example | Mitigation in SP29 | Residual |
|---|---|---|---|
| Poisoned worker (data or model) | label flipping; scaled sign-flipped delta | median / Krum / Multi-Krum (C2, tested in W4) | coordinated attackers above f; slow, stealthy drift |
| Free-riding / copying | re-submit another worker's commitment | commitment binds `address` | a worker can still send a near-copy of the global model (low n_k is not verifiable) |
| Sybil workers | one org registers many workers | admission via `AgentRegistry` (SP6/SP10); stake | registrar is trusted |
| Late or replayed update | old delta reused in round r+1 | `round` inside commitment; block deadline; one commit per round | none known |
| Dishonest coordinator | skips honest deltas, alters the aggregate | method fixed at open; chained hashes; public, recomputable `AggregationResult` | detection only, no prevention |
| Inference from deltas | reconstruct training data from δ | out of scope (non-goal) | real risk; noted in paper |
| Inflated n_k | dominate FedAvg | robust methods ignore n_k | FedAvg baseline is exposed |

## 8. Data and evaluation plan

* **Dataset**: CIC-IDS2017, the CICFlowMeter CSVs (Sharafaldin et al., 2018). Cleaning steps:
  strip spaces from column names, drop the duplicate `Fwd Header Length`, replace ±inf with NaN
  and drop those rows, and standardise features with statistics computed only from each
  worker's own training data. Binary target: `label != BENIGN`.
* **Organisation slices (non-IID)**: org A gets DoS (Hulk, GoldenEye, slowloris, Slowhttptest);
  org B gets PortScan and DDoS; org C gets Web attacks, FTP/SSH brute force and Bot. Each org
  also gets an equal share of benign flows. An IID random split is the control.
* **Test set**: one shared, stratified held-out set containing every attack type. It is used
  by every model and fixed by its seed.
* **Baselines** (SP38 vocabulary): (i) single-org, meaning each org's own model; (ii) centralised,
  meaning all data pooled (an upper bound, not achievable in practice); (iii) FedAvg
  without attackers.
* **Metrics**: F1 and false-positive rate on the shared test set, also per attack family;
  rounds needed to reach the target F1; bytes uploaded per round (= n·4(d+1)); gas per round.
* **Reproducibility**: one seed per experiment, recorded in `FLRoundConfig.local_training.seed`.
  We report the mean ± std over 5 seeds.

## 9. Frozen interfaces (M1)

| Artifact | File | Direction |
|---|---|---|
| `IFLCoordinator` (Solidity) | `contracts/IFLCoordinator.sol` | exposes |
| `FLRoundConfig` | `schemas/fl_round_config.schema.json` | exposes |
| `ModelUpdateCommitment` | `schemas/model_update_commitment.schema.json` | exposes |
| `AggregationResult` | `schemas/aggregation_result.schema.json` | exposes |
| `LabelledFlow` | `schemas/labelled_flow.schema.json` | consumes (from SP16's feature set) |
| `Alert` | `schemas/alert.schema.json` | consumes (mirror; SP16's frozen file wins) |
| `IAgentRegistry.isActive` | framework | consumes |

Example documents live in `schemas/examples/`, and CI validates them.

**Change requests to other teams (raised at M1):**
* SP6: a `Trainer` role bit for FL workers. Until it exists, workers register as `Analyst`.
* SP16: confirm the feature names and the `Alert` field names; SP29 will follow SP16's file.

**Optional extension hooks** (not frozen): a `ReputationEvent` (SP8) for a worker that Krum
rejects in k consecutive rounds; an `AuditEntry` (SP34) per finalized round.

## 10. Plan and risks

| Week | Deliverable |
|---|---|
| W1 (M1) | this design doc; schemas and Solidity interface frozen; skeleton (`fedlearn`, `FLCoordinator`), 40 tests; CI |
| W2 | CIC-IDS2017 loader and slicer; worker and coordinator drivers running full rounds on chain; unit tests on 3 org slices |
| W3 (M2) | C1: federated model beats every single-org baseline on the shared test set; run on the SP37 testbed |
| W4 (M3) | C2: poisoned-worker experiments (label flip, scaled delta) × {mean, median, Krum, Multi-Krum}; communication cost and gas |
| W5 (M4) | short paper and demo (an attacker joins; FedAvg's F1 collapses and the median's does not) |

| Risk | Mitigation |
|---|---|
| CIC-IDS2017 is large (~2.8M flows) | sample a fixed, stratified subset per org; record its size |
| Known labelling errors in CIC-IDS2017 | report this as a limitation; optionally check with UNSW-NB15 |
| Logistic regression too weak for some attack families | report per-family F1 honestly; a small MLP is an optional extension |
| SP2 SDK not ready | `fedlearn/chain.py` mirrors labs/week06 and can be swapped for the SDK |

## References

McMahan et al., AISTATS 2017 · Blanchard et al., NeurIPS 2017 · Yin et al., ICML 2018 ·
Kim et al., IEEE Commun. Lett. 2020 · Weng et al., IEEE TDSC 2021 · Sharafaldin et al., ICISSP 2018.
