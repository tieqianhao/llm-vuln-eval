#!/usr/bin/env python3
"""One-off helper: rebuild data/cwe_names.json from the GitHub contents API.

The committed file already contains the result, so normal reproduction does
not need this (and thus does not need GitHub API quota). Run from repo root.
"""
import urllib.request, json, time, pathlib, sys
UA={'User-Agent':'llm-vuln-eval/1.0'}
cwes=["CWE122_Heap_Based_Buffer_Overflow","CWE134_Uncontrolled_Format_String","CWE89_SQL_Injection","CWE190_Integer_Overflow","CWE121_Stack_Based_Buffer_Overflow","CWE78_OS_Command_Injection"]
out=pathlib.Path('data/cwe_names.json')
res=json.loads(out.read_text(encoding='utf-8')) if out.exists() else {}
for c in cwes:
    if c in res and res[c]: continue
    u=f"https://api.github.com/repos/arichardson/juliet-test-suite-c/contents/testcases/{c}/s01?ref=master"
    for attempt in range(3):
        try:
            with urllib.request.urlopen(urllib.request.Request(u,headers=UA),timeout=70) as r:
                d=json.load(r)
            res[c]=sorted(x['name'] for x in d if x['name'].endswith('_01.c'))
            out.write_text(json.dumps(res,ensure_ascii=False,indent=2),encoding='utf-8')
            print(f"OK {c}: {len(res[c])} -> {res[c][0] if res[c] else 'NONE'}",flush=True)
            break
        except Exception as e:
            print(f"retry {c} {type(e).__name__}",flush=True); time.sleep(4)
