#!/usr/bin/env python3
"""Download Juliet files listed in data/cwe_names.json via jsDelivr CDN.

The file-name list was obtained once from the GitHub contents API and is
committed to the repo, so re-running this needs no GitHub API calls at all.
"""
from __future__ import annotations

import concurrent.futures
import json
import pathlib
import urllib.parse
import urllib.request

CDN = "https://cdn.jsdelivr.net/gh/arichardson/juliet-test-suite-c@master/"
UA = {"User-Agent": "llm-vuln-eval/1.0"}


def fetch(item: tuple[str, str]) -> tuple[str, str, str] | None:
    cwe, name = item
    rel = f"testcases/{cwe}/s01/{name}"
    url = CDN + urllib.parse.quote(rel, safe="/")
    for i in range(4):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=40) as r:
                text = r.read().decode("utf-8", "replace")
            if len(text) < 500:  # 404 page from CDN
                return None
            return cwe, name, text
        except Exception:  # noqa: BLE001
            if i == 3:
                return None
    return None


def main() -> None:
    names = json.loads(pathlib.Path("data/cwe_names.json").read_text(encoding="utf-8"))
    per_cwe = 6
    tasks: list[tuple[str, str]] = []
    for cwe, files in names.items():
        for name in files[:per_cwe]:
            tasks.append((cwe, name))

    print(f"[fetch] {len(tasks)} candidate files", flush=True)
    out = pathlib.Path("data/juliet_raw")
    out.mkdir(parents=True, exist_ok=True)
    manifest = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        for result in ex.map(fetch, tasks):
            if not result:
                continue
            cwe, name, text = result
            (out / name).write_text(text, encoding="utf-8")
            manifest.append({"cwe": cwe, "file": name, "bytes": len(text)})
            print(f"  + {name} ({len(text)} B)", flush=True)

    (out / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(f"[fetch] {len(manifest)} files saved", flush=True)


if __name__ == "__main__":
    main()
