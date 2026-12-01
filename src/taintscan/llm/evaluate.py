"""Measure the LLM ranking against labels, honestly.

Ground truth: `real` (confirmed) = positive, `fp` = negative. `plausible` and
`unsure` are excluded from the strict metrics (not confirmed either way).

Per DECISIONS.md (2026-11-30): on the contaminated pool we report heuristic vs
LLM only (no combo), disclose the biases, and keep SSRF directional-only. The
test split is never used to tune anything.
"""

from __future__ import annotations

import json
import math
import random
import tomllib
from pathlib import Path

from taintscan import rank
from taintscan.cli import ranked_findings  # reuses heuristic scoring over the store

POS, NEG = "real", "fp"
_NEUTRAL = 50  # rank value given to a finding whose LLM call fell back


def load_labels(data: Path) -> dict[str, str]:
    f = data / "labels.toml"
    return tomllib.loads(f.read_text(encoding="utf-8")) if f.exists() else {}


def _llm_scores(db, model: str) -> dict[tuple, dict]:
    try:
        rows = db.execute(
            "SELECT repo, rule, file, line, score, fell_back FROM llm_results WHERE model=?",
            (model,)).fetchall()
    except Exception:
        return {}
    return {(r["repo"], r["rule"], r["file"], r["line"]):
            {"score": r["score"], "fell_back": r["fell_back"]} for r in rows}


def build_dataset(store, data: Path, model: str) -> list[dict]:
    """Every labeled (real/fp) finding with its heuristic and LLM scores."""
    labels = load_labels(data)
    llm = _llm_scores(store.db, model)
    out = []
    for f in ranked_findings(store):  # f has score (heuristic) + reasons
        key = f"{f['repo']}:{f['file']}:{f['line']}:{f['rule']}"
        verdict = labels.get(key)
        if verdict not in (POS, NEG):
            continue
        ident = (f["repo"], f["rule"], f["file"], f["line"])
        l = llm.get(ident)
        out.append({
            "key": key, "repo": f["repo"], "rule": f["rule"],
            "positive": verdict == POS,
            "heuristic": f["score"],
            "llm": (_NEUTRAL if (l and l["fell_back"]) else (l["score"] if l else None)),
            "has_llm": l is not None,
        })
    return out


def split(rows: list[dict], test_frac: float, seed: int) -> tuple[list, list]:
    """Stratified dev/test split by (rule, positive). Deterministic."""
    rng = random.Random(seed)
    dev, test = [], []
    strata: dict[tuple, list] = {}
    for r in rows:
        strata.setdefault((r["rule"], r["positive"]), []).append(r)
    for _, group in sorted(strata.items()):
        g = group[:]
        rng.shuffle(g)
        cut = round(len(g) * test_frac)
        test += g[:cut]
        dev += g[cut:]
    return dev, test


def _ranked(rows: list[dict], field: str) -> list[bool]:
    """Positive flags ordered by `field` descending (missing scores last)."""
    scored = [r for r in rows if r.get(field) is not None]
    scored.sort(key=lambda r: r[field], reverse=True)
    return [r["positive"] for r in scored]


def recall_at_p(flags: list[bool], p: float) -> float | None:
    total = sum(flags)
    if not total:
        return None
    k = max(1, math.ceil(len(flags) * p))
    return round(sum(flags[:k]) / total, 3)


def precision_at_k(flags: list[bool], k: int) -> float | None:
    if len(flags) < 1:
        return None
    k = min(k, len(flags))
    return round(sum(flags[:k]) / k, 3)


def average_precision(flags: list[bool]) -> float | None:
    total = sum(flags)
    if not total:
        return None
    hits = 0
    acc = 0.0
    for i, is_pos in enumerate(flags, 1):
        if is_pos:
            hits += 1
            acc += hits / i
    return round(acc / total, 3)


def metrics(rows: list[dict], field: str) -> dict:
    flags = _ranked(rows, field)
    return {
        "n": len(flags), "positives": sum(flags),
        "recall@10%": recall_at_p(flags, 0.1), "recall@20%": recall_at_p(flags, 0.2),
        "P@5": precision_at_k(flags, 5), "P@10": precision_at_k(flags, 10),
        "AP": average_precision(flags),
        "AUC": rank.auc([(r[field], r["positive"]) for r in rows if r.get(field) is not None]),
    }


def report(store, data: Path, model: str, *, test_frac: float = 0.5, seed: int = 0) -> str:
    rows = build_dataset(store, data, model)
    with_llm = [r for r in rows if r["has_llm"]]
    dev, test = split(rows, test_frac, seed)
    test_llm = [r for r in test if r["has_llm"]]

    lines = [f"# LLM triage evaluation ({model})", ""]
    lines.append(f"Labeled findings: {len(rows)} ({sum(r['positive'] for r in rows)} real, "
                 f"{sum(not r['positive'] for r in rows)} fp). "
                 f"With an LLM score: {len(with_llm)}.")
    lines.append(f"Dev/test split: stratified by (rule, verdict), seed {seed}, "
                 f"test_frac {test_frac} -> {len(dev)} dev / {len(test)} test "
                 f"({len(test_llm)} test have an LLM score).")
    lines.append("")
    lines.append("## Contaminated pool (report heuristic vs LLM only; no combo)")
    lines.append("- rank.py was tuned on these labels: heuristic is IN-sample, LLM is "
                 "OUT-of-sample, so an LLM win here is conservative.")
    lines.append("- Labels were found triaging in heuristic-rank order, so recall is "
                 "optimistic for the heuristic; treat the comparison as relative only.")
    lines.append("")

    def table(subset, title):
        if not subset:
            lines.append(f"### {title}\n(no findings)\n")
            return
        h, l = metrics(subset, "heuristic"), metrics(subset, "llm")
        lines.append(f"### {title}  (n={len(subset)}, positives={sum(r['positive'] for r in subset)})")
        lines.append("| metric | heuristic | LLM |")
        lines.append("|---|---|---|")
        for m in ("recall@10%", "recall@20%", "P@5", "P@10", "AP", "AUC"):
            lines.append(f"| {m} | {h[m]} | {l[m]} |")
        lines.append("")

    table(test_llm, "Test set (held out), all rules")
    for r in ("path-traversal", "ssrf"):
        sub = [x for x in test_llm if x["rule"] == r]
        note = "  — SSRF is DIRECTIONAL ONLY (too few positives)" if r == "ssrf" else ""
        table(sub, f"Test set — {r}{note}")

    # Honest failures: confirmed bugs the LLM ranked low.
    misses = sorted([r for r in with_llm if r["positive"] and (r["llm"] or 0) < 50],
                    key=lambda r: r["llm"] or 0)
    lines.append("## Failures: confirmed (real) findings the LLM scored < 50")
    if not misses:
        lines.append("None.")
    for r in misses:
        lines.append(f"- {r['key']}  LLM={r['llm']} heuristic={r['heuristic']}")
    lines.append("")

    out = data / "llm-eval-report.md"
    out.write_text("\n".join(lines), encoding="utf-8")
    return str(out)
