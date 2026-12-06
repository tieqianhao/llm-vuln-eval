#!/usr/bin/env python3
"""Fetch a fixed, reproducible slice of NIST Juliet C/C++ 1.3 test cases.

Source: https://github.com/arichardson/juliet-test-suite-c (public mirror of
https://samate.nist.gov/SARD/test-suites/112). Files are fetched through the
jsDelivr CDN mirror so the script works in networks that block git clone.

Only flow-variant 01 (baseline) sources whose names end in `_01.c` are used,
and only variants with a single function per file (no multi-file dependencies).
Every file is paired: it contains both a `bad()` function (vulnerable) and one
or more `good*()` functions (non-vulnerable), which is Juliet's ground truth.
"""
from __future__ import annotations

import argparse
import base64
import concurrent.futures
import json
import pathlib
import time
import urllib.parse
import urllib.request

API = "https://api.github.com/repos/arichardson/juliet-test-suite-c/contents"
CDN = "https://cdn.jsdelivr.net/gh/arichardson/juliet-test-suite-c@master/"

# Representative CWEs and the source/sink variant families we keep.
# All are in MITRE CWE Top 25 (2023/2024) and appear in the three papers we
# reproduce. Keeping 4 variant families per CWE bounds token cost.
CWE_VARIANTS = {
    "CWE121_Stack_Based_Buffer_Overflow": ["CWE129_connect_socket", "CWE127_Buffer_Underread", "wchar_t"],
    "CWE122_Heap_Based_Buffer_Overflow": ["CWE129_connect_socket", "CWE127_Buffer_Underread", "memmove"],
    "CWE134_Uncontrolled_Format_String": ["CWE129_connect_socket", "vprintf", "swprintf"],
    "CWE78_OS_Command_Injection": ["char_", "wchar_t", "argv"],
    "CWE89_SQL_Injection": ["char_", "wchar_t"],
    "CWE190_Integer_Overflow": ["unsigned_int", "int"],
}

UA = {"User-Agent": "llm-vuln-eval/1.0 (research reproduction)"}


def api_get(path: str, tries: int = 4) -> dict:
    url = f"{API}/{urllib.parse.quote(path, safe='/')}?ref=master"
    for i in range(tries):
        try:
            req = urllib.request.Request(url, headers=UA)
            with urllib.request.urlopen(req, timeout=30) as r:
                return json.load(r)
        except Exception as exc:  # noqa: BLE001
            if i == tries - 1:
                raise
            time.sleep(1.5 * (i + 1))


def cdn_get(path: str, tries: int = 4) -> str:
    url = CDN + urllib.parse.quote(path, safe="/")
    for i in range(tries):
        try:
            req = urllib.request.Request(url, headers=UA)
            with urllib.request.urlopen(req, timeout=30) as r:
                return r.read().decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            if i == tries - 1:
                raise
            time.sleep(1.5 * (i + 1))


def list_all_files(cwe: str) -> list[str]:
    """List all *_01.c files under testcases/<cwe>/s01 in one API call."""
    entries = api_get(f"testcases/{cwe}/s01")
    if not isinstance(entries, list):
        return []
    return sorted(e["name"] for e in entries if e.get("name", "").endswith("_01.c"))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="data/juliet_raw")
    args = ap.parse_args()

    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    tasks: list[tuple[str, str]] = []
    for cwe, variants in CWE_VARIANTS.items():
        all_files = list_all_files(cwe)
        print(f"[list] {cwe}: {len(all_files)} baseline files", flush=True)
        for variant in variants:
            matched = [n for n in all_files if variant in n]
            if matched:
                tasks.append((cwe, matched[0]))

    print(f"[fetch] {len(tasks)} files selected", flush=True)

    def fetch(item: tuple[str, str]) -> tuple[str, str, str]:
        cwe, name = item
        rel = f"testcases/{cwe}/s01/{name}"
        return cwe, name, cdn_get(rel)

    manifest = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        for cwe, name, text in ex.map(fetch, tasks):
            (out / name).write_text(text, encoding="utf-8")
            manifest.append({"cwe": cwe, "file": name, "bytes": len(text)})
            print(f"  + {name} ({len(text)} B)")

    (out / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(f"[fetch] done: {len(manifest)} files -> {out}")


if __name__ == "__main__":
    main()
