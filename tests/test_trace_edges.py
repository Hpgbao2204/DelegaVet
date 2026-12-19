from experiments.e2_confirm import ACCOUNT
from experiments.trace_edges import basic_blocks, bb_of, transitions


def test_basic_blocks_split_at_jumpdest_and_after_jumps():
    # PUSH1 4 JUMP INVALID JUMPDEST STOP
    code = bytes([0x60, 0x04, 0x56, 0xFE, 0x5B, 0x00])
    assert basic_blocks(code) == [0, 3, 4]
    assert bb_of([0, 3, 4], 5) == 4


def test_transitions_only_in_frames_of_the_delegate():
    acc = "0x" + ACCOUNT[2:].rjust(64, "0")
    other = "0x" + "11" * 32
    logs = [
        {"pc": 2, "op": "JUMP", "depth": 1}, {"pc": 4, "op": "JUMPDEST", "depth": 1},
        {"pc": 5, "op": "CALL", "depth": 1, "stack": [other, "0x10"]},
        {"pc": 7, "op": "JUMP", "depth": 2}, {"pc": 9, "op": "JUMPDEST", "depth": 2},  # other contract
        {"pc": 6, "op": "CALL", "depth": 1, "stack": [acc, "0x10"]},
        {"pc": 7, "op": "JUMP", "depth": 2}, {"pc": 11, "op": "JUMPDEST", "depth": 2},  # self-call
        {"pc": 8, "op": "JUMPI", "depth": 1}, {"pc": 9, "op": "PUSH1", "depth": 1},
    ]
    assert transitions(logs) == {(2, 4), (7, 11), (8, 9)}


def test_contracted_edges_skip_blocks_without_statements():
    from experiments.trace_edges import contracted_edges

    starts = [0, 10, 20, 30]
    # 0 -> 10 (a trampoline the decompiler removes) -> 20, then 20 falls through to 30 and jumps back to 0
    seqs = [[(5, 10), (12, 20), (35, 0)]]
    assert contracted_edges(seqs, starts, real={0, 20, 30}) == {(0, 20), (30, 0)}
