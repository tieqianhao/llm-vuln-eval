import json, sys, pathlib
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.build_dataset import extract_functions, anonymize, strip_comments, label_of


def test_strip_comments():
    src = "int x; /* comment */ int y; // trailing\n return x;"
    out = strip_comments(src)
    assert "comment" not in out
    assert "trailing" not in out


def test_extract_functions():
    src = """
void bad() { int a = 1; }
static void goodG2B() { int b = 2; }
"""
    funcs = extract_functions(src)
    names = [n for n, _ in funcs]
    assert "bad" in names and "goodG2B" in names


def test_label_of():
    assert label_of("bad") == 1
    assert label_of("CWE121_foo_bad") == 1
    assert label_of("goodG2B") == 0
    assert label_of("good1") == 0
    assert label_of("helper") is None


def test_anonymize_removes_cwe():
    code = "void CWE121_Stack_bad() { CWE121 x; }"
    out = anonymize(code)
    assert "CWE" not in out
    assert "processData" in out


def test_benchmark_dataset_integrity():
    data = json.loads((ROOT / "data/benchmark.jsonl").read_text(encoding="utf-8").splitlines()[0])
    for key in ("id", "cwe", "label", "code", "source_file"):
        assert key in data
    assert data["label"] in (0, 1)


def test_dataset_balanced():
    lines = (ROOT / "data/benchmark.jsonl").read_text(encoding="utf-8").splitlines()
    recs = [json.loads(l) for l in lines if l.strip()]
    pos = sum(r["label"] for r in recs)
    assert len(recs) >= 40
    assert pos == len(recs) - pos
