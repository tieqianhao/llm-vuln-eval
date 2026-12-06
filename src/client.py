"""DashScope OpenAI-compatible client (stdlib only, with disk cache)."""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import time
import urllib.error
import urllib.request

COMPAT_URL = "https://dashscope.aliyuncs.com/compatible-mode/v1/chat/completions"


class LLMClient:
    def __init__(self, model: str, cache_dir: str = "results/cache", temperature: float = 0.0,
                 max_tokens: int = 512):
        self.model = model
        self.temperature = temperature
        self.max_tokens = max_tokens
        self.key = os.environ.get("DASHSCOPE_API_KEY", "")
        if not self.key:
            raise RuntimeError("DASHSCOPE_API_KEY is not set")
        self.cache_dir = pathlib.Path(cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.calls = 0
        self.tokens = 0

    def _cache_path(self, messages: list[dict]) -> pathlib.Path:
        raw = json.dumps(
            {"model": self.model, "t": self.temperature,
             "mt": self.max_tokens, "messages": messages},
            sort_keys=True,
        )
        digest = hashlib.sha256(raw.encode()).hexdigest()[:24]
        return self.cache_dir / f"{self.model}-{digest}.json"

    def chat(self, messages: list[dict], tries: int = 4) -> str:
        path = self._cache_path(messages)
        if path.exists():
            try:
                return json.loads(path.read_text(encoding="utf-8"))["content"]
            except Exception:  # noqa: BLE001
                pass

        body = json.dumps(
            {
                "model": self.model,
                "messages": messages,
                "temperature": self.temperature,
                "max_tokens": self.max_tokens,
            },
            ensure_ascii=False,
        ).encode("utf-8")
        last = None
        for i in range(tries):
            try:
                req = urllib.request.Request(
                    COMPAT_URL,
                    data=body,
                    headers={
                        "Content-Type": "application/json",
                        "Authorization": "Bearer " + self.key,
                    },
                )
                with urllib.request.urlopen(req, timeout=90) as r:
                    data = json.load(r)
                content = data["choices"][0]["message"]["content"] or ""
                usage = data.get("usage", {})
                self.calls += 1
                self.tokens += usage.get("total_tokens", 0)
                path.write_text(
                    json.dumps({"content": content, "usage": usage}, ensure_ascii=False),
                    encoding="utf-8",
                )
                return content
            except urllib.error.HTTPError as exc:
                last = exc
                if exc.code in (429, 500, 502, 503):
                    # Exponential-ish backoff; 429 from DashScope needs longer
                    # waits than a plain retry. Respect Retry-After if present.
                    retry_after = exc.headers.get("Retry-After")
                    wait = float(retry_after) if retry_after else 5 * (2 ** i)
                    time.sleep(min(wait, 60))
                    continue
                break
            except Exception as exc:  # noqa: BLE001
                last = exc
                time.sleep(2 * (i + 1))
        raise RuntimeError(f"LLM call failed after {tries} tries: {last}")
