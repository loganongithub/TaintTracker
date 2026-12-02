"""Resumable batch runner: triage many findings, store results, show an ETA.

Resumable two ways: every result is cached on disk by content hash (so a rerun
is instant), and results are written to the `llm_results` table as each finding
finishes, so an interrupted run keeps its progress.
"""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path

from taintscan.llm.triage import LLMResult, triage_finding

RESULTS_SCHEMA = """
CREATE TABLE IF NOT EXISTS llm_results (
    repo TEXT NOT NULL, rule TEXT NOT NULL, file TEXT NOT NULL, line INTEGER NOT NULL,
    model TEXT NOT NULL, score INTEGER, label TEXT, reason TEXT, reasoning TEXT,
    saw_injection INTEGER, disagree INTEGER, fell_back INTEGER, key TEXT, ts TEXT,
    PRIMARY KEY (repo, rule, file, line, model)
);
"""


def _save(db: sqlite3.Connection, model: str, r: LLMResult) -> None:
    with db:
        db.execute(
            "INSERT OR REPLACE INTO llm_results (repo, rule, file, line, model, score, label,"
            " reason, reasoning, saw_injection, disagree, fell_back, key, ts) VALUES"
            " (?,?,?,?,?,?,?,?,?,?,?,?,?,datetime('now'))",
            (r.repo, r.rule, r.file, r.line, model, r.score, r.label, r.reason, r.reasoning,
             int(r.saw_injection), int(r.disagree), int(r.fell_back), r.key),
        )


def _done(db: sqlite3.Connection, model: str) -> set[tuple]:
    return {tuple(row) for row in db.execute(
        "SELECT repo, rule, file, line FROM llm_results WHERE model = ?", (model,))}


def run(store, client, data: Path, *, confidence: str | None = "high",
        rule: str | None = None, limit: int | None = None, rescan: bool = False) -> dict:
    """Triage findings from the store. Returns a small summary."""
    db = store.db
    db.executescript(RESULTS_SCHEMA)
    model = client.digest()
    cache_dir, clone_dir = data / "llm-cache", data / "eval-clones"
    done = set() if rescan else _done(db, model)

    rows = [dict(r) for r in store.findings(confidence if confidence != "all" else None)]
    if rule:
        rows = [r for r in rows if r["rule"] == rule]
    todo = [r for r in rows if (r["repo"], r["rule"], r["file"], r["line"]) not in done]
    if limit:
        todo = todo[:limit]

    print(f"model {model}: {len(rows)} findings, {len(rows) - len(todo)} already done, "
          f"{len(todo)} to do", flush=True)
    counts = {"done": 0, "fell_back": 0, "injection": 0, "cached": 0}
    start = time.time()
    for i, row in enumerate(todo, 1):
        repo = {"full_name": row["repo"], "url": row["url"], "commit_sha": row["commit_sha"]}
        finding = {"rule": row["rule"], "file": row["file"], "line": row["line"],
                   "confidence": row["confidence"], "entries": json.loads(row["entries"])}
        try:
            res = triage_finding(finding, repo, client, cache_dir, clone_dir)
        except Exception as exc:  # never let one finding kill an overnight run
            print(f"  [{i}/{len(todo)}] {row['repo']} {row['file']}:{row['line']} ERROR: {exc}",
                  flush=True)
            continue
        _save(db, model, res)
        counts["done"] += 1
        counts["fell_back"] += res.fell_back
        counts["injection"] += res.saw_injection
        counts["cached"] += res.from_cache
        rate = (time.time() - start) / i
        eta = rate * (len(todo) - i)
        print(f"  [{i}/{len(todo)}] {row['repo']} {row['file']}:{row['line']} -> "
              f"score={res.score} {res.label}"
              f"{' FALLBACK' if res.fell_back else ''}"
              f"{' INJECTION' if res.saw_injection else ''}"
              f"  ({rate:.0f}s/finding, ETA {eta/60:.0f}m)", flush=True)
    counts["seconds"] = round(time.time() - start)
    return counts
