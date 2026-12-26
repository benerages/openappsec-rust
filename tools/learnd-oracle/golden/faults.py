#!/usr/bin/env python3
"""Keep the first sequences that have a fault, with their numbers.

faults.py COUNT < STEPS > STEPS

Some depend on the order in which the parts of the centralised data are learned. They ask for 64 runs, which
is enough for one of the orders to occur. Here they get 1024, so that all of them do.
"""
import itertools
import json
import sys

left = int(sys.argv[1])
for _, lines in itertools.groupby(sys.stdin, key=lambda line: json.loads(line)["id"]):
    lines = list(lines)
    if left and any("fault" in json.loads(line) for line in lines):
        left -= 1
        print("".join(lines).replace('"runs":64', '"runs":1024', 1), end="")
sys.exit(f"{left} are missing" if left else 0)
