import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from src import prompts


def test_parse_answer_explicit():
    assert prompts.parse_answer("VULNERABLE") == 1
    assert prompts.parse_answer("SAFE") == 0
    assert prompts.parse_answer("  safe\n") == 0


def test_parse_answer_cot():
    text = "reasoning...\nANSWER: VULNERABLE"
    assert prompts.parse_answer(text) == 1
    text2 = "step1\nstep2\nANSWER: SAFE"
    assert prompts.parse_answer(text2) == 0


def test_parse_answer_last_wins():
    assert prompts.parse_answer("I thought SAFE but actually VULNERABLE") == 1


def test_parse_answer_invalid():
    assert prompts.parse_answer("I cannot determine") is None
    assert prompts.parse_answer("") is None


def test_all_strategies_produce_messages():
    code = "void processData(char *x) { char b[4]; strcpy(b, x); }"
    for name, build in prompts.STRATEGIES.items():
        msgs = build(code)
        assert isinstance(msgs, list) and len(msgs) >= 1
        assert code in msgs[-1]["content"]
