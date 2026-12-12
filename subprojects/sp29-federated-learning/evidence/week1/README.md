# Evidence — week 1 (M1)

| File | What it shows |
|---|---|
| [pytest_sp29.log](pytest_sp29.log) | `python -m pytest -v` in `subprojects/sp29-federated-learning`: **40 passed** (schemas + examples, mean/median/Krum aggregators, model + commitments, `FLCoordinator` on the in-process EVM) |
| [pytest_labs_week06.log](pytest_labs_week06.log) | reference implementation `labs/week06` (agentchain.py, AlertConsensus.sol, ResponsePlaybook.sol): **5 passed** |
| CI | GitHub Actions workflow `.github/workflows/sp29.yml`, run on commit `ac30391`: **success** — https://github.com/thanhhai5499/BlockChain_SP29/actions/runs/48908453328 |

Reproduce:

```
cd subprojects/sp29-federated-learning
pip install -r requirements.txt
python -c "import solcx; solcx.install_solc('0.8.24')"
python -m pytest -v
```
