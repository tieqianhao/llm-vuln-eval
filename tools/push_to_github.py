#!/usr/bin/env python3
"""Create repo + push all files via GitHub Data API (works behind proxies
that block git smart HTTP). Reads token from a temp file, never argv/env.

Usage:
    # 1. put your PAT (repo scope) into a temp file, e.g. .token.tmp
    # 2. python tools/push_to_github.py --token-file .token.tmp
    # 3. rm .token.tmp
"""
from __future__ import annotations

import argparse
import base64
import json
import pathlib
import time
import urllib.error
import urllib.request

API = "https://api.github.com"
OWNER = "tieqianhao"
REPO = "llm-vuln-eval"
BRANCH = "main"
SKIP_DIRS = {".git", "results/cache", "__pycache__"}
SKIP_FILES = {"guide.html"}  # internal HTML source for PDF; not needed in repo
SKIP_SUFFIX = (".pyc",)


def api(method: str, path: str, token: str, body: dict | None = None, tries: int = 4):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        API + path,
        data=data,
        method=method,
        headers={
            "Authorization": "Bearer " + token,
            "Accept": "application/vnd.github+json",
            "User-Agent": "llm-vuln-eval-push/1.0",
            "Content-Type": "application/json",
        },
    )
    for i in range(tries):
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                return json.load(r) if r.status != 204 else None
        except urllib.error.HTTPError as exc:
            if i == tries - 1:
                print(f"  [api error] {method} {path} -> {exc.code}: {exc.read()[:300].decode('utf-8','replace')}", flush=True)
                raise
            if exc.code in (409, 429, 500, 502, 503):
                time.sleep(3 * (i + 1))
                continue
            raise
        except Exception:  # noqa: BLE001
            if i == tries - 1:
                raise
            time.sleep(2 * (i + 1))


def create_repo(token: str) -> None:
    existed = True
    try:
        api("GET", f"/repos/{OWNER}/{REPO}", token)
        print("[repo] exists")
    except urllib.error.HTTPError as exc:
        if exc.code != 404:
            raise
        existed = False
        body = {
            "name": REPO,
            "description": "LLM 漏洞检测可复现评测：NIST Juliet 基准、提示词工程对照、复现三篇论文方法、真实 API 调用",
            "private": False,
            "auto_init": False,
        }
        api("POST", "/user/repos", token, body)
        print("[repo] created")

    # Git Data API requires at least one commit in the repo. Seed a README
    # via the contents API to create the initial commit + default branch.
    try:
        api("GET", f"/repos/{OWNER}/{REPO}/git/ref/heads/{BRANCH}", token)
        return
    except urllib.error.HTTPError as exc:
        if exc.code not in (404, 409):
            raise
    seed = "# llm-vuln-eval\n\nInitial commit; full contents pushed next.\n"
    api(
        "PUT",
        f"/repos/{OWNER}/{REPO}/contents/README.md",
        token,
        {
            "message": "chore: seed repository",
            "content": base64.b64encode(seed.encode()).decode("ascii"),
            "branch": BRANCH,
        },
    )
    print("[repo] seeded initial commit")


BINARY_SUFFIX = (".pdf", ".png", ".jpg", ".jpeg", ".gif", ".zip")


def collect(root: pathlib.Path) -> list[tuple[str, str, str]]:
    """Return (relpath, content, encoding) tuples. Binary files use base64."""
    files = []
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(root).as_posix()
        if any(rel.startswith(s + "/") for s in SKIP_DIRS):
            continue
        if rel in SKIP_FILES or rel.endswith(SKIP_SUFFIX):
            continue
        if rel.lower().endswith(BINARY_SUFFIX):
            content = base64.b64encode(p.read_bytes()).decode("ascii")
            encoding = "base64"
        else:
            content = p.read_text(encoding="utf-8", errors="replace")
            encoding = "utf-8"
        files.append((rel, content, encoding))
    return files


def push(root: pathlib.Path, token: str) -> None:
    files = collect(root)
    print(f"[push] {len(files)} files")

    # Stage 1: upload blobs
    blobs = []
    for rel, content, encoding in files:
        r = api(
            "POST",
            f"/repos/{OWNER}/{REPO}/git/blobs",
            token,
            {"content": content, "encoding": encoding},
        )
        blobs.append((rel, r["sha"]))
        print(f"  blob {rel}")

    # Stage 2: build tree. Get base tree if repo has a commit.
    base_tree = None
    parent_sha = None
    try:
        ref = api("GET", f"/repos/{OWNER}/{REPO}/git/ref/heads/{BRANCH}", token)
        parent_sha = ref["object"]["sha"]
        commit = api("GET", f"/repos/{OWNER}/{REPO}/git/commits/{parent_sha}", token)
        base_tree = commit["tree"]["sha"]
    except urllib.error.HTTPError as exc:
        if exc.code not in (404, 409):
            raise

    tree_body = {
        "tree": [
            {"path": rel, "mode": "100644", "type": "blob", "sha": sha}
            for rel, sha in blobs
        ]
    }
    if base_tree:
        tree_body["base_tree"] = base_tree
    tree = api("POST", f"/repos/{OWNER}/{REPO}/git/trees", token, tree_body)
    commit_body = {
        "message": "init: llm-vuln-eval (Juliet benchmark + prompt-engineering matrix)",
        "tree": tree["sha"],
    }
    if parent_sha:
        commit_body["parents"] = [parent_sha]
    commit = api("POST", f"/repos/{OWNER}/{REPO}/git/commits", token, commit_body)
    ref_exists = True
    try:
        api("GET", f"/repos/{OWNER}/{REPO}/git/ref/heads/{BRANCH}", token)
    except urllib.error.HTTPError as exc:
        if exc.code not in (404, 409):
            raise
        ref_exists = False
    if ref_exists:
        api(
            "PATCH",
            f"/repos/{OWNER}/{REPO}/git/refs/heads/{BRANCH}",
            token,
            {"sha": commit["sha"], "force": False},
        )
    else:
        api(
            "POST",
            f"/repos/{OWNER}/{REPO}/git/refs",
            token,
            {"ref": f"refs/heads/{BRANCH}", "sha": commit["sha"]},
        )
    print(f"[push] done: {commit['sha'][:8]}")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--token-file", required=True)
    ap.add_argument("--root", default=".")
    args = ap.parse_args()
    token = pathlib.Path(args.token_file).read_text(encoding="utf-8").strip()
    root = pathlib.Path(args.root).resolve()
    create_repo(token)
    push(root, token)


if __name__ == "__main__":
    main()
