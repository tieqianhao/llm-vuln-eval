"""Prompt strategies under test.

Each strategy is a function(code)->messages mapping. The model must answer with
a single token `VULNERABLE` or `SAFE`, optionally after reasoning. Keeping the
answer contract identical across strategies makes the comparison fair: the
only variable is how the task is framed, not how answers are parsed.
"""
from __future__ import annotations

ANSWER_CONTRACT = (
    "Answer with exactly one word: VULNERABLE if the function contains a "
    "security flaw, otherwise SAFE. Do not include any other text in your "
    "final answer."
)

FEWSHOT_EXAMPLES = """
Example A:
```c
void processData(char *input) {
    char buf[16];
    strcpy(buf, input);
    puts(buf);
}
```
Answer: VULNERABLE

Example B:
```c
void processData(char *input) {
    char buf[16];
    strncpy(buf, input, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = '\\0';
    puts(buf);
}
```
Answer: SAFE
"""


def _user(code: str) -> str:
    return (
        "Analyze the following C function for security vulnerabilities such as "
        "buffer overflow, format string, command injection, SQL injection, or "
        "integer overflow.\n\n"
        f"```c\n{code}\n```\n\n{ANSWER_CONTRACT}"
    )


def zero_shot(code: str) -> list[dict]:
    return [{"role": "user", "content": _user(code)}]


def role_expert(code: str) -> list[dict]:
    return [
        {
            "role": "system",
            "content": (
                "You are a senior application-security engineer performing a "
                "manual code review. You are precise and conservative: you flag "
                "a flaw only when the code path can actually reach an unsafe "
                "sink with attacker-influenced data."
            ),
        },
        {"role": "user", "content": _user(code)},
    ]


def few_shot(code: str) -> list[dict]:
    return [
        {
            "role": "system",
            "content": "Classify C functions as VULNERABLE or SAFE. Follow the examples exactly.",
        },
        {"role": "user", "content": FEWSHOT_EXAMPLES + "\nNow classify:\n" + _user(code)},
    ]


def chain_of_thought(code: str) -> list[dict]:
    return [
        {
            "role": "user",
            "content": (
                "Analyze the following C function for security vulnerabilities.\n\n"
                f"```c\n{code}\n```\n\n"
                "Think step by step: (1) identify sources of external data, "
                "(2) trace the data flow to any sensitive sink, (3) check whether "
                "bounds/length/format are validated, (4) conclude. "
                "After your reasoning, end with a final line in the exact form "
                "`ANSWER: VULNERABLE` or `ANSWER: SAFE`."
            ),
        }
    ]


def cwe_guided(code: str) -> list[dict]:
    return [
        {
            "role": "system",
            "content": (
                "You are a static-analysis expert. Check specifically for these "
                "weakness classes: CWE-121/122 (stack/heap buffer overflow), "
                "CWE-134 (uncontrolled format string), CWE-78 (OS command "
                "injection), CWE-89 (SQL injection), CWE-190 (integer overflow)."
            ),
        },
        {"role": "user", "content": _user(code)},
    ]


STRATEGIES = {
    "zero_shot": zero_shot,
    "role_expert": role_expert,
    "few_shot": few_shot,
    "chain_of_thought": chain_of_thought,
    "cwe_guided": cwe_guided,
}


def parse_answer(text: str) -> int | None:
    """Map model output to 1 (vulnerable) / 0 (safe) / None (unparseable)."""
    if not text:
        return None
    t = text.strip().upper()
    # Last explicit ANSWER: line wins for CoT output.
    for line in reversed(t.splitlines()):
        line = line.strip()
        if line.startswith("ANSWER:"):
            line = line[len("ANSWER:") :].strip()
            if "VULNERABLE" in line:
                return 1
            if "SAFE" in line:
                return 0
    # Fallback: scan the whole text, preferring the last token.
    if "VULNERABLE" in t and "SAFE" in t:
        return 1 if t.rfind("VULNERABLE") > t.rfind("SAFE") else 0
    if "VULNERABLE" in t:
        return 1
    if "SAFE" in t:
        return 0
    return None
