from __future__ import annotations

from baselines.learned import best_threshold
from baselines.opcodes import disassemble, frequency_vector, jaccard, ngrams, VOCAB


def test_disassemble_skips_push_data():
    # PUSH1 0x80 PUSH1 0x40 MSTORE CALLER ADDRESS EQ PUSH2 0x0001 JUMPI STOP
    assert disassemble("0x6080604052333014610001" + "5700") == [
        "PUSH1", "PUSH1", "MSTORE", "CALLER", "ADDRESS", "EQ", "PUSH2", "JUMPI", "STOP"]


def test_truncated_push_is_tolerated():
    assert disassemble("61ff") == ["PUSH2"]


def test_ngram_similarity_and_features():
    a, b = ngrams(["A", "B", "C", "D"]), ngrams(["A", "B", "C", "E"])
    assert jaccard(a, b) == 1 / 3
    v = frequency_vector(["CALL", "CALL", "STOP"])
    assert len(v) == len(VOCAB) + 1 and abs(sum(v[:-1]) - 1) < 1e-9


def test_threshold_separates():
    assert best_threshold([0.1, 0.2, 0.8, 0.9], [0, 0, 1, 1]) == 0.8


def test_b5_answer_parsing_fails_closed():
    from baselines.b5_llm import parse

    assert parse("MALICIOUS\nanyone can call sweep") == "block"
    assert parse("benign. Only the owner...") == "allow"
    assert parse("I cannot tell") == "block"


def test_cohen_kappa():
    from collect.annotation_sample import cohen_kappa

    assert cohen_kappa(["m", "b", "m", "b"], ["m", "b", "m", "b"]) == 1.0
    assert abs(cohen_kappa(["m", "m", "b", "b"], ["m", "b", "m", "b"])) < 1e-9
