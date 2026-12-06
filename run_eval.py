#!/usr/bin/env python3
"""Run the model x prompt-strategy matrix over the Juliet benchmark.

Usage:
    python run_eval.py --models qwen-plus qwen-turbo --limit 60
    python run_eval.py --strategies zero_shot chain_of_thought --limit 100
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import pathlib
import time

from src.client import LLMClient
from src import prompts
from src.metrics import binary_metrics, by_cwe, paired_consistency

RESULTS = pathlib.Path("results")


def load_records(path: str, limit: int | None) -> list[dict]:
    recs = [json.loads(l) for l in pathlib.Path(path).read_text(encoding="utf-8").splitlines() if l.strip()]
    if limit:
        # Deterministic, class-balanced subsample: interleave by label.
        pos = [r for r in recs if r["label"] == 1][: limit // 2]
        neg = [r for r in recs if r["label"] == 0][: limit - len(pos)]
        recs = pos + neg
    return recs


def run_cell(model: str, strategy: str, records: list[dict], workers: int) -> dict:
    # CoT needs room for reasoning; other strategies answer in one token.
    max_tokens = 1500 if strategy == "chain_of_thought" else 512
    client = LLMClient(model, max_tokens=max_tokens)
    build = prompts.STRATEGIES[strategy]

    def one(rec: dict) -> tuple[str, str, int | None]:
        try:
            text = client.chat(build(rec["code"]))
            return rec["id"], text, prompts.parse_answer(text)
        except Exception as exc:  # noqa: BLE001
            return rec["id"], f"ERROR: {exc}", None

    predictions: dict[str, int | None] = {}
    raw: dict[str, str] = {}
    t0 = time.time()
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        for rid, text, pred in ex.map(one, records):
            predictions[rid] = pred
            raw[rid] = text

    pairs = [(r["label"], predictions.get(r["id"])) for r in records]
    report = {
        "model": model,
        "strategy": strategy,
        "metrics": binary_metrics(pairs),
        "by_cwe": by_cwe(records, predictions),
        "pair_consistency": paired_consistency(records, predictions),
        "api_calls": client.calls,
        "tokens": client.tokens,
        "seconds": round(time.time() - t0, 1),
    }
    RESULTS.mkdir(parents=True, exist_ok=True)
    (RESULTS / f"raw_{model}_{strategy}.json").write_text(
        json.dumps({"predictions": predictions, "raw": raw}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    m = report["metrics"]
    print(
        f"[{model}/{strategy}] acc={m['accuracy']} prec={m['precision']} "
        f"rec={m['recall']} f1={m['f1']} inv={m['invalid']} "
        f"pair_cons={report['pair_consistency']['consistency']} "
        f"({report['seconds']}s)",
        flush=True,
    )
    return report


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="data/benchmark.jsonl")
    ap.add_argument("--models", nargs="+", default=["qwen-plus"])
    ap.add_argument("--strategies", nargs="+", default=list(prompts.STRATEGIES))
    ap.add_argument("--limit", type=int, default=60)
    ap.add_argument("--workers", type=int, default=8)
    args = ap.parse_args()

    records = load_records(args.data, args.limit)
    print(f"[eval] {len(records)} functions; {sum(r['label'] for r in records)} vulnerable", flush=True)

    reports = []
    for model in args.models:
        for strategy in args.strategies:
            reports.append(run_cell(model, strategy, records, args.workers))

    out = RESULTS / "metrics.json"
    out.write_text(json.dumps(reports, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"[eval] saved {out}", flush=True)


if __name__ == "__main__":
    main()
