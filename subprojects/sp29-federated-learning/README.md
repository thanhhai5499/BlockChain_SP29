# SP29 — Federated learning (WP6, EXT)

Several organisations jointly train an intrusion-detection model without sharing raw traffic.
The pipeline uses FedAvg with Byzantine-robust aggregation (coordinate-wise median and Krum),
and commits the hashes of the model deltas on-chain through `FLCoordinator`.

* Design: [docs/design.md](docs/design.md)
* Frozen interfaces: [contracts/IFLCoordinator.sol](contracts/IFLCoordinator.sol), [schemas/](schemas/)
* Weekly reports: [reports/](reports/)

```
subprojects/sp29-federated-learning/
  README.md        this file
  pyproject.toml   package metadata + pytest config (pythonpath = src)
  requirements.txt
  docs/            design.md (M1 design doc); reading/ = personal notes, git-ignored
  reports/         weekly reports (week1.md, week2.md, ...)
  contracts/       IFLCoordinator.sol (frozen interface), FLCoordinator.sol
  schemas/         JSON Schemas (frozen at M1) + examples/
  src/fedlearn/    aggregators, commitments, model, schemas, chain (deploy glue)
  tests/           pytest: schemas, aggregators, model/commitments, contract on the in-process EVM
```

## Run

```
cd subprojects/sp29-federated-learning
pip install -r requirements.txt
python -c "import solcx; solcx.install_solc('0.8.24')"
python -m pytest -q
```

On Windows, `pip install "web3[tester]"` can fail while building `safe-pysha3`, because that
package needs a C compiler. One workaround is to install the resolved dependency list without
`safe-pysha3` (using `--no-deps`) and add `pycryptodome`. `eth-hash` then uses the
pycryptodome backend.
