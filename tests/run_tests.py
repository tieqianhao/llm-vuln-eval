#!/usr/bin/env python3
"""Zero-dependency runner for the function-style tests in this directory.

CI uses pytest; this shim lets the suite run with the standard library alone.
"""
from __future__ import annotations

import importlib.util
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

passed = failed = 0
for path in sorted(HERE.glob("test_*.py")):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    for name in sorted(dir(mod)):
        if not name.startswith("test_"):
            continue
        fn = getattr(mod, name)
        if not callable(fn):
            continue
        try:
            fn()
            print(f"PASS {path.stem}::{name}")
            passed += 1
        except Exception as exc:  # noqa: BLE001
            print(f"FAIL {path.stem}::{name}: {type(exc).__name__}: {exc}")
            failed += 1

print(f"\n{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
