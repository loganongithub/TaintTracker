"""Triage one finding with the LLM: build context, ask, validate, cache, fall back.

The LLM only produces a ranking signal. On any failure it defers to the existing
heuristic rank (never silently drops a finding), and it never confirms, dismisses
or reports anything.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from pathlib import Path

from taintscan.llm import prompt
from taintscan.llm.context import build_context


@dataclass
class LLMResult:
    repo: str
    rule: str
    file: str
    line: int
    score: int | None          # 0-100 when valid; None when it fell back
    label: str
    reason: str
    reasoning: str = ""
    saw_injection: bool = False
    disagree: bool = False     # label and score bands disagree -> low trust
    fell_back: bool = False    # LLM output was unusable; heuristic rank stands
    from_cache: bool = False
    key: str = ""


def validate(raw: str) -> dict | None:
    """Parse and check the model's JSON. Returns the clean dict or None."""
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return None
    if not isinstance(data, dict):
        return None
    score = data.get("score")
    if isinstance(score, bool) or not isinstance(score, (int, float)):
        return None
    score = int(round(score))
    if not 0 <= score <= 100:
        return None
    if data.get("label") not in prompt.LABELS:
        return None
    reason = data.get("reason") or data.get("reasoning") or ""
    return {
        "score": score,
        "label": data["label"],
        "reasoning": str(data.get("reasoning", ""))[:400],
        "reason": str(reason)[:200],
        "saw_injection_attempt": bool(data.get("saw_injection_attempt", False)),
    }


def _band_label(score: int) -> str:
    if score >= 60:
        return "likely-real"
    if score >= 40:
        return "needs-conditions"
    return "likely-fp"


def cache_key(identity: str, model_digest: str) -> str:
    blob = "\x1e".join((identity, prompt.prompt_identity(), model_digest))
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def triage_finding(finding: dict, repo: dict, client, cache_dir: Path,
                   clone_dir: Path) -> LLMResult:
    """Score one finding. `finding` has rule/file/line/confidence/entries."""
    ctx = build_context(finding, repo, clone_dir)
    key = cache_key(ctx.identity(), client.digest())
    cache_file = cache_dir / f"{key}.json"
    if cache_file.exists():
        try:
            cached = json.loads(cache_file.read_text(encoding="utf-8"))
            cached.update(from_cache=True, key=key)
            return LLMResult(**cached)
        except (OSError, json.JSONDecodeError, TypeError):
            pass  # unreadable cache entry: recompute

    system, user = prompt.build(finding["rule"], ctx.as_prompt_block())
    parsed = validate(client.generate(system, user))
    if parsed is None:  # one retry, then fall back
        parsed = validate(client.generate(system, user))

    base = dict(repo=repo.get("full_name", ""), rule=finding["rule"],
                file=finding["file"], line=finding["line"], key=key)
    if parsed is None:
        result = LLMResult(**base, score=None, label="needs-conditions",
                           reason="LLM output was not valid JSON; heuristic rank stands.",
                           fell_back=True)
    else:
        disagree = _band_label(parsed["score"]) != parsed["label"]
        result = LLMResult(**base, score=parsed["score"], label=parsed["label"],
                           reason=parsed["reason"], reasoning=parsed["reasoning"],
                           saw_injection=parsed["saw_injection_attempt"], disagree=disagree)

    cache_dir.mkdir(parents=True, exist_ok=True)
    to_store = {k: v for k, v in asdict(result).items() if k != "from_cache"}
    cache_file.write_text(json.dumps(to_store), encoding="utf-8")
    return result
