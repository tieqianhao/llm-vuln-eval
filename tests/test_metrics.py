import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from src.metrics import binary_metrics, paired_consistency, by_cwe


def test_binary_metrics_perfect():
    m = binary_metrics([(1, 1), (1, 1), (0, 0), (0, 0)])
    assert m["accuracy"] == 1.0
    assert m["precision"] == 1.0
    assert m["recall"] == 1.0
    assert m["f1"] == 1.0


def test_binary_metrics_majority_bias():
    # Model predicts VULNERABLE for everything: accuracy 0.5 but recall 1.0,
    # precision 0.5, F1 0.667 — exposes the bias that arXiv:2512.10485 reports.
    m = binary_metrics([(1, 1), (1, 1), (0, 1), (0, 1)])
    assert m["accuracy"] == 0.5
    assert m["recall"] == 1.0
    assert m["precision"] == 0.5
    assert m["f1"] == 0.6667


def test_invalid_counts_as_miss():
    m = binary_metrics([(1, None), (0, 0)])
    assert m["invalid"] == 1
    assert m["accuracy"] == 0.5


def test_paired_consistency():
    recs = [
        {"id": "a", "label": 1, "source_file": "f1.c", "cwe": "X"},
        {"id": "b", "label": 0, "source_file": "f1.c", "cwe": "X"},
    ]
    preds = {"a": 1, "b": 0}
    pc = paired_consistency(recs, preds)
    assert pc["pairs"] == 1
    assert pc["both_correct"] == 1
    assert pc["consistency"] == 1.0
    preds2 = {"a": 1, "b": 1}
    pc2 = paired_consistency(recs, preds2)
    assert pc2["both_flagged"] == 1
    assert pc2["consistency"] == 0.0


def test_by_cwe():
    recs = [
        {"id": "a", "label": 1, "cwe": "X"},
        {"id": "b", "label": 0, "cwe": "Y"},
    ]
    out = by_cwe(recs, {"a": 1, "b": 0})
    assert set(out) == {"X", "Y"}
