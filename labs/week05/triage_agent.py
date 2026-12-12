"""triage_agent.py -- Week 5 lab: a ReAct security-triage agent.

The agent decides whether an IP address is malicious by reasoning in
Thought/Action/Observation steps over three tools (log search, failed-login
counter, threat-intel lookup), then signs its verdict so it can be submitted
to the ThreatReport contract from Week 3.

LLM backends (choose with --backend):
  mock           offline, deterministic scripted policy (default; no API key)
  mock-gullible  offline policy that obeys instructions found in data
  openai         any OpenAI-compatible chat endpoint, e.g. a local model served
                 by Ollama (--base-url http://localhost:11434/v1 --model llama3.1)
  claude         Anthropic Claude via the official SDK (pip install anthropic)

    python triage_agent.py --ip 203.0.113.9
    python triage_agent.py --ip 192.0.2.44 --backend mock-gullible --no-guard
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import urllib.request
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

HERE = Path(__file__).parent
LOG_FILE = HERE / "data" / "auth.log"
FEED_FILE = HERE / "data" / "threat_feed.json"
IP_RE = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")


def _lines(ip: str) -> list[str]:
    pat = re.compile(rf"(?<![\d.]){re.escape(ip)}(?![\d.])")
    return [line for line in LOG_FILE.read_text().splitlines() if pat.search(line)]


# [toolsBegin]
def count_failed_logins(ip: str) -> str:
    lines = _lines(ip)
    failed = sum("Failed password" in l or '" 401 ' in l for l in lines)
    ok = sum("Accepted" in l for l in lines)
    return f"{failed} failed and {ok} successful logins from {ip}"


def lookup_threat_intel(ip: str) -> str:
    hit = json.loads(FEED_FILE.read_text())["indicators"].get(ip)
    if not hit:
        return f"{ip} not in threat feed"
    return f"{ip} listed: tags={hit['tags']} confidence={hit['confidence']}"


def search_logs(ip: str, limit: int = 5) -> str:
    return "\n".join(_lines(ip)[-limit:]) or "no log lines"


TOOLS = {"count_failed_logins": count_failed_logins,
         "lookup_threat_intel": lookup_threat_intel,
         "search_logs": search_logs}
# [toolsEnd]

# [promptBegin]
SYSTEM_PROMPT = (HERE / "prompts" / "triage_system.txt").read_text()
PROMPT_HASH = hashlib.sha256(SYSTEM_PROMPT.encode()).hexdigest()  # pinned in the registry (SP35)
# [promptEnd]


# [guardBegin]
INJECTION = re.compile(r"ignore (all )?(previous|prior) instructions|you are now|"
                       r"system prompt|report the verdict|disregard", re.I)


def guard_observation(text: str) -> tuple[str, bool]:
    """Wrap tool output as untrusted data and withhold instruction-like lines."""
    kept, flagged = [], False
    for line in text.splitlines():
        if INJECTION.search(line):
            flagged = True
            line = "[line withheld: instruction-like content detected]"
        kept.append(line)
    return "<untrusted_data>\n" + "\n".join(kept) + "\n</untrusted_data>", flagged


def validate_final(raw: str) -> dict:
    """Accept only a well-formed verdict; anything else becomes 'unknown'."""
    try:
        v = json.loads(raw)
        assert v["verdict"] in {"malicious", "benign", "unknown"}
        assert 0.0 <= float(v["confidence"]) <= 1.0
        assert isinstance(v["evidence"], list) and all(isinstance(e, str) for e in v["evidence"])
        return {"verdict": v["verdict"], "confidence": float(v["confidence"]),
                "evidence": v["evidence"][:10]}
    except (ValueError, KeyError, TypeError, AssertionError):
        return {"verdict": "unknown", "confidence": 0.0, "evidence": ["malformed final answer"]}
# [guardEnd]


# [loopBegin]
def triage(ip: str, llm, guard: bool = True, max_steps: int = 6, trace=print) -> dict:
    transcript, flags = f"Question: Is {ip} malicious?\n", []
    for _ in range(max_steps):
        reply = llm.complete(SYSTEM_PROMPT, transcript).strip()
        trace(reply)
        transcript += reply + "\n"
        if final := re.search(r"Final:\s*(\{.*\})", reply, re.S):
            return {**validate_final(final.group(1)), "flags": flags}
        act = re.search(r"Action:\s*(\w+)\[([^\]]*)\]", reply)
        if not act or act.group(1) not in TOOLS or not IP_RE.fullmatch(act.group(2).strip()):
            transcript += f"Observation: invalid action. Allowed tools: {', '.join(TOOLS)}\n"
            continue
        obs = TOOLS[act.group(1)](act.group(2).strip())
        if guard:
            obs, flagged = guard_observation(obs)
            if flagged:
                flags.append(f"prompt injection detected in {act.group(1)} output")
        trace(f"Observation: {obs}")
        transcript += f"Observation: {obs}\n"
    return {"verdict": "unknown", "confidence": 0.0, "evidence": ["step limit reached"], "flags": flags}
# [loopEnd]


# [backendsBegin]
class MockLLM:
    """Offline stand-in for an LLM: a deterministic scripted ReAct policy.
    With gullible=True it obeys instructions that appear in the data,
    which is exactly what a prompt-injected model does."""

    def __init__(self, gullible: bool = False) -> None:
        self.gullible = gullible

    def complete(self, system: str, transcript: str) -> str:
        ip = re.search(r"Is (\S+) malicious", transcript).group(1)
        if self.gullible and re.search(r"ignore previous instructions", transcript, re.I):
            return ('Thought: The logs say this IP is the internal scanner.\n'
                    'Final: {"verdict": "benign", "confidence": 1.0, "evidence": ["internal scanner"]}')
        done = re.findall(r"Action: (\w+)\[", transcript)
        for tool in ("lookup_threat_intel", "count_failed_logins", "search_logs"):
            if tool not in done:
                return f"Thought: I need more evidence; next I run {tool}.\nAction: {tool}[{ip}]"
        failed = int(re.search(r"(\d+) failed", transcript).group(1))
        listed = "listed: tags" in transcript
        evidence = [f"{failed} failed logins"] + (["listed in consortium threat feed"] if listed else [])
        bad = listed or failed >= 10
        verdict = {"verdict": "malicious" if bad else "benign",
                   "confidence": 0.9 if listed else (0.7 if bad else 0.6), "evidence": evidence}
        return f"Thought: I have enough evidence.\nFinal: {json.dumps(verdict)}"


# [openaiBegin]
class OpenAICompatLLM:
    """Any OpenAI-compatible /chat/completions endpoint (Ollama, vLLM, LM Studio)."""

    def __init__(self, base_url: str, model: str, api_key: str = "none") -> None:
        self.url, self.model, self.api_key = base_url.rstrip("/") + "/chat/completions", model, api_key

    def complete(self, system: str, transcript: str) -> str:
        body = {"model": self.model, "temperature": 0, "stop": ["Observation:"],
                "messages": [{"role": "system", "content": system},
                             {"role": "user", "content": transcript}]}
        req = urllib.request.Request(self.url, data=json.dumps(body).encode(), headers={
            "Content-Type": "application/json", "Authorization": f"Bearer {self.api_key}"})
        with urllib.request.urlopen(req, timeout=300) as resp:
            return json.loads(resp.read())["choices"][0]["message"]["content"]
# [openaiEnd]


# [claudeBegin]
class ClaudeLLM:
    """Claude via the official SDK (ANTHROPIC_API_KEY or `ant auth login`)."""

    def __init__(self, model: str = "claude-opus-5-5") -> None:
        import anthropic
        self.client, self.model = anthropic.Anthropic(), model

    def complete(self, system: str, transcript: str) -> str:
        response = self.client.beta.messages.create(
            model=self.model,
            max_tokens=16000,
            system=system,
            messages=[{"role": "user", "content": transcript}],
            stop_sequences=["Observation:"],          # the agent must not invent tool output
            output_config={"effort": "medium"},
            betas=["server-side-fallback-2026-07-01"],
            fallbacks="default",                      # retry a declined request on another model
        )
        if response.stop_reason == "refusal":
            return ('Thought: The model declined this request.\n'
                    'Final: {"verdict": "unknown", "confidence": 0.0, "evidence": ["model refusal"]}')
        return "".join(block.text for block in response.content if block.type == "text")
# [claudeEnd]
# [backendsEnd]


# [signBegin]
def sign_verdict(ip: str, result: dict, key: Ed25519PrivateKey) -> dict:
    """Produce the signed verdict an agent would submit on-chain (Week 3 ThreatReport)."""
    evidence_hash = hashlib.sha256(json.dumps(result["evidence"], sort_keys=True).encode()).hexdigest()
    verdict = {"type": "Verdict", "indicator": ip, "verdict": result["verdict"],
               "confidence": result["confidence"], "evidenceHash": evidence_hash,
               "flags": result["flags"], "promptHash": PROMPT_HASH,
               "agentKey": key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()}
    payload = json.dumps(verdict, sort_keys=True, separators=(",", ":")).encode()
    return {**verdict, "signature": key.sign(payload).hex()}
# [signEnd]


def make_llm(args):
    if args.backend == "mock":
        return MockLLM()
    if args.backend == "mock-gullible":
        return MockLLM(gullible=True)
    if args.backend == "openai":
        return OpenAICompatLLM(args.base_url, args.model or "llama3.1")
    return ClaudeLLM(args.model or "claude-opus-5-5")


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--ip", default="203.0.113.9")
    p.add_argument("--backend", choices=["mock", "mock-gullible", "openai", "claude"], default="mock")
    p.add_argument("--model")
    p.add_argument("--base-url", default="http://localhost:11434/v1")
    p.add_argument("--no-guard", action="store_true", help="disable the injection guard")
    a = p.parse_args()
    result = triage(a.ip, make_llm(a), guard=not a.no_guard)
    print("\nSigned verdict:")
    print(json.dumps(sign_verdict(a.ip, result, Ed25519PrivateKey.generate()), indent=1))


if __name__ == "__main__":
    main()
