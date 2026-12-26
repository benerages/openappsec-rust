#!/usr/bin/env python3
"""Compare two files with answers of an oracle, by the rules of docs/learnd/behaviour/steps.md.

compare.py EXPECTED ACTUAL

A file whose name ends in .gz is unpacked.
"""
import gzip
import json
import struct
import sys


def canonical(value, name=""):
    """Equal texts mean equal answers. Lists have no order, except for those where the order has a meaning."""
    if isinstance(value, dict):
        return "{" + ",".join(json.dumps(k) + ":" + canonical(v, k) for k, v in sorted(value.items())) + "}"
    if isinstance(value, list):
        parts = [canonical(part) for part in value]
        return "[" + ",".join(parts if name == "LastMonitors" else sorted(parts)) + "]"
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return struct.pack(">d", value).hex()
    return json.dumps(value)


def comparable(answer, ordered):
    answer = {name: value for name, value in answer.items() if name != "in"}
    for part in answer, answer.get("value"):  # of errors only empty or not counts
        if isinstance(part, dict) and "error" in part:
            part["error"] = part["error"] != ""
    return json.dumps(answer, sort_keys=True) if ordered else canonical(answer)


def ordered(answer):
    """The cases of tuning, never and ln have one value, in which every order counts."""
    return "value" in answer and "encoding" not in answer


def integer(text):
    return -0.0 if text == "-0" else int(text)


def read(path):
    with (gzip.open if path.endswith(".gz") else open)(path, "rt", encoding="utf-8") as lines:
        return [json.loads(line, parse_int=integer) for line in lines]


expected, actual = read(sys.argv[1]), read(sys.argv[2])
wrong = 0
for number in range(max(len(expected), len(actual))):
    want, got = (lines[number] if number < len(lines) else {} for lines in (expected, actual))
    same = all(want.get(field) == got.get(field) for field in ("id", "step", "runs"))
    want_answers, got_answers = (sorted(comparable(a, ordered(a)) for a in line.get("answers", [])) for line in (want, got))
    if not same or want_answers != got_answers:
        wrong += 1
        print(f"line {number + 1}\n  expected {json.dumps(want)}\n  got      {json.dumps(got)}")
print(f"{sys.argv[1]}: {len(expected)} answers, {wrong} different")
sys.exit(1 if wrong else 0)
