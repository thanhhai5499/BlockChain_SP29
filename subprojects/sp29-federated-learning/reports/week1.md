# SP29 — Week 1 report   (once per student, once per week)

```
Student / sub-project : <your name> / SP29 federated learning  (GitHub: <username>)
Done this week        : - Design doc: docs/design.md (rounds, mean/median/Krum, on-chain
                          commitment of model deltas, threat model, CIC-IDS2017 org slices, eval plan)
                        - Interfaces frozen: contracts/IFLCoordinator.sol; schemas/
                          (FLRoundConfig, ModelUpdateCommitment, AggregationResult, LabelledFlow,
                          Alert mirror) + validated examples
                        - Skeleton: fedlearn package (aggregators, commitments, logistic model),
                          FLCoordinator contract; 40 pytest tests; CI workflow .github/workflows/sp29.yml
                        - Ran reference implementation labs/week06 (5 tests green)
                        Links: <commit / PR link>
Interfaces            : frozen at M1 (files above). Change requests raised: SP6 (Trainer role bit),
                        SP16 (confirm feature names and Alert field names)
CI                    : <green / red> (<link>) --- sp29 pytest: schemas, aggregators,
                        model+commitments, FLCoordinator on in-process EVM
Integration           : AgentRegistry (week03 lab / SP6 interface) via isActive(); not yet SP16
Blockers / risks      : Krum needs n > 2f+2 (>= 5 workers for f = 1) -> 2 workers per org for the
                        Byzantine test; CIC-IDS2017 size -> fixed stratified subsets
Next week             : - CIC-IDS2017 loader + 3 non-IID org slices
                        - worker/coordinator drivers running full rounds on chain
                        - unit tests on the slices; first single-org baselines
Contribution          : PR #<...> --- merged <date>
```
