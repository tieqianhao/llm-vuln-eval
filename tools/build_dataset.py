#!/usr/bin/env python3
"""Turn raw Juliet C files into a function-level, label-balanced benchmark.

Method (mirrors arXiv:2311.16169 §3.7 and arXiv:2311.12420 §3):
  1. Each Juliet file pairs a `bad()` function (ground-truth vulnerable) with
     one or more `good*()` functions (ground-truth non-vulnerable) in one file.
  2. Strip comments and the identifying CWE/sink tokens from identifiers so
     the model cannot infer the label from the function name (anti-leakage).
  3. Emit one JSONL record per function: {id, cwe, label, code, source_file}.

Labels: 1 = vulnerable (bad function), 0 = non-vulnerable (good function).
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re

# Maximum source characters sent to the LLM per function. Bounds cost and
# matches the function-level setting of the reproduced papers.
MAX_CHARS = 3500


def strip_comments(src: str) -> str:
    """Remove C block and line comments (strings are rare in these functions)."""
    src = re.sub(r"/\*.*?\*/", " ", src, flags=re.S)
    src = re.sub(r"//[^\n]*", " ", src)
    return src


def extract_functions(src: str) -> list[tuple[str, str]]:
    """Return [(name, body_text)] for top-level functions via brace matching."""
    src = strip_comments(src)
    results: list[tuple[str, str]] = []
    # Match a function definition: optional storage/type, name, (params), {
    pattern = re.compile(
        r"(?m)^(?:[A-Za-z_][\w\s\*]*?\b)?([A-Za-z_]\w*)\s*\([^;]*?\)\s*\{"
    )
    for m in pattern.finditer(src):
        name = m.group(1)
        start = m.start()
        brace = src.index("{", m.start())
        depth, i = 0, brace
        while i < len(src):
            if src[i] == "{":
                depth += 1
            elif src[i] == "}":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        body = src[start : i + 1].strip()
        results.append((name, body))
    return results


def anonymize(code: str) -> str:
    """Neutralize label-leaking identifiers, following arXiv:2311.16169."""
    # Rename the Juliet bad() / good*() functions to a neutral name.
    code = re.sub(r"\bCWE\d+_[A-Za-z0-9_]*?_(?:bad|good\d*[A-Za-z0-9_]*)\b", "processData", code)
    code = re.sub(r"\bbad\(\)", "processData()", code)
    code = re.sub(r"\bgood[A-Za-z0-9_]*\(\)", "processData()", code)
    # Remove any residual CWE number mentions in identifiers/strings.
    code = re.sub(r"CWE\d+", "ISSUE", code)
    return code


def label_of(name: str) -> int | None:
    low = name.lower()
    if "bad" in low:
        return 1
    if low.startswith("good") or "good" in low:
        return 0
    return None


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--raw", default="data/juliet_raw")
    ap.add_argument("--out", default="data/benchmark.jsonl")
    ap.add_argument("--max-per-cwe", type=int, default=12)
    ap.add_argument("--max-chars", type=int, default=MAX_CHARS)
    args = ap.parse_args()

    raw = pathlib.Path(args.raw)
    manifest_path = raw / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.exists() else []
    if not manifest:
        manifest = [{"cwe": "unknown", "file": p.name} for p in raw.glob("*.c")]

    records: list[dict] = []
    per_cwe: dict[str, int] = {}

    for item in manifest:
        path = raw / item["file"]
        if not path.exists():
            continue
        cwe = item.get("cwe", "unknown")
        src = path.read_text(encoding="utf-8", errors="replace")
        funcs = extract_functions(src)
        picked_bad = picked_good = 0
        for name, body in funcs:
            label = label_of(name)
            if label is None or len(body) > args.max_chars or len(body) < 80:
                continue
            if per_cwe.get(cwe, 0) >= args.max_per_cwe:
                continue
            # Keep at most one bad and one good per source file to avoid
            # intra-file correlation and to balance the two classes.
            if label == 1 and picked_bad == 0:
                picked_bad = 1
            elif label == 0 and picked_good == 0:
                picked_good = 1
            else:
                continue
            code = anonymize(body)
            records.append(
                {
                    "id": f"{cwe}-{path.stem}-{name}",
                    "cwe": cwe.replace("_", " "),
                    "label": label,
                    "code": code,
                    "source_file": path.name,
                }
            )
            per_cwe[cwe] = per_cwe.get(cwe, 0) + 1

    out = pathlib.Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")

    pos = sum(r["label"] for r in records)
    print(f"[build] {len(records)} functions -> {out}")
    print(f"[build] vulnerable={pos} non-vulnerable={len(records)-pos}")
    print(f"[build] per CWE: {json.dumps(per_cwe, ensure_ascii=False)}")


if __name__ == "__main__":
    main()
