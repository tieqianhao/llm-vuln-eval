"""Evaluation metrics: overall and per-CWE, with paired-function consistency."""
from __future__ import annotations

from collections import defaultdict


def binary_metrics(pairs: list[tuple[int, int | None]]) -> dict:
    """pairs = [(gold, prediction)]; unparseable predictions count as wrong."""
    tp = fp = tn = fn = invalid = 0
    for gold, pred in pairs:
        if pred is None:
            invalid += 1
            pred = 1 - gold  # count as a miss for the gold class
        if gold == 1 and pred == 1:
            tp += 1
        elif gold == 0 and pred == 1:
            fp += 1
        elif gold == 0 and pred == 0:
            tn += 1
        else:
            fn += 1
    total = len(pairs)
    acc = (tp + tn) / total if total else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    return {
        "n": total,
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "invalid": invalid,
        "accuracy": round(acc, 4),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
    }


def by_cwe(records: list[dict], predictions: dict[str, int | None]) -> dict:
    grouped: dict[str, list[tuple[int, int | None]]] = defaultdict(list)
    for r in records:
        grouped[r["cwe"]].append((r["label"], predictions.get(r["id"])))
    return {cwe: binary_metrics(p) for cwe, p in sorted(grouped.items())}


def paired_consistency(records: list[dict], predictions: dict[str, int | None]) -> dict:
    """For Juliet source files, check whether bad() and good() are both right.

    This reproduces the 'function-pair' sensitivity analysis of arXiv:2512.10485:
    a detector that answers VULNERABLE to both members of a pair shows no real
    discrimination, even if its surface accuracy looks high.
    """
    groups: dict[str, dict[int, int | None]] = defaultdict(dict)
    for r in records:
        groups[r["source_file"]].setdefault(r["label"], predictions.get(r["id"]))
    both_right = both_vuln = both_safe = split = 0
    for labels in groups.values():
        if 1 not in labels or 0 not in labels:
            continue
        bad, good = labels[1], labels[0]
        if bad == 1 and good == 0:
            both_right += 1
        elif bad == 1 and good == 1:
            both_vuln += 1
        elif bad == 0 and good == 0:
            both_safe += 1
        else:
            split += 1
    total = both_right + both_vuln + both_safe + split
    return {
        "pairs": total,
        "both_correct": both_right,
        "both_flagged": both_vuln,
        "both_clean": both_safe,
        "inverted_or_split": split,
        "consistency": round(both_right / total, 4) if total else 0.0,
    }
