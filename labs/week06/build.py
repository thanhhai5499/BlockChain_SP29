"""build.py -- compile the Week 6 contracts (plus AgentRegistry from Week 3) with solc's standard-JSON interface.

Uses py-solc-x if a compiler is installed:
    pip install py-solc-x && python -c "import solcx; solcx.install_solc('0.8.24')"
otherwise falls back to `solcjs` (npm install -g solc@0.8.24) found on PATH.
Writes build/<Contract>.json with {"abi": ..., "bytecode": ...}.
"""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

HERE = Path(__file__).parent
SOLC_VERSION = "0.8.24"


def _standard_input() -> dict:
    files = sorted((HERE / "contracts").glob("*.sol")) + [HERE.parent / "week03" / "contracts" / "AgentRegistry.sol"]
    sources = {p.name: {"content": p.read_text()} for p in files}
    return {"language": "Solidity", "sources": sources,
            "settings": {"optimizer": {"enabled": True, "runs": 200},
                         "outputSelection": {"*": {"*": ["abi", "evm.bytecode.object"]}}}}


def _run_solc(std_input: dict) -> dict:
    try:
        import solcx
        if solcx.get_installed_solc_versions():
            return solcx.compile_standard(std_input, solc_version=SOLC_VERSION)
    except ImportError:
        pass
    solcjs = shutil.which("solcjs")
    if not solcjs:
        raise RuntimeError("no Solidity compiler: install py-solc-x or `npm i -g solc@0.8.24`")
    out = subprocess.run([solcjs, "--standard-json"], input=json.dumps(std_input),
                         capture_output=True, text=True, check=True).stdout
    return json.loads(out[out.index("{"):])          # solcjs may print a banner first


def compile_contracts() -> dict[str, dict]:
    result = _run_solc(_standard_input())
    errors = [e for e in result.get("errors", []) if e["severity"] == "error"]
    if errors:
        raise RuntimeError("\n".join(e["formattedMessage"] for e in errors))
    artifacts = {}
    for file_contracts in result["contracts"].values():
        for name, c in file_contracts.items():
            artifacts[name] = {"abi": c["abi"], "bytecode": "0x" + c["evm"]["bytecode"]["object"]}
    (HERE / "build").mkdir(exist_ok=True)
    for name, art in artifacts.items():
        (HERE / "build" / f"{name}.json").write_text(json.dumps(art, indent=1))
    return artifacts


if __name__ == "__main__":
    for name in compile_contracts():
        print("compiled", name)
