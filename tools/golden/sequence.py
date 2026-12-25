#!/usr/bin/env python3
"""One sequence of artificial requests, and what the C++ agent finds if its state goes on from one to the next.

sequence.py --oracle 'request_oracle --data DIR --policy policy.json --sequence'
    `policy.json` is the file of `requests.py make`. The first line of the answers stays: it describes the run.
"""

import json
import os
import random
import subprocess

from common import GOLDEN, arguments, b64, write_packed
from requests import JSON, Cases, make_policy_requests, mixed, nested

AGENTS = [b"agent/1.0", b"agent/2.0", b"agent/3.0", None]


def make():
    rng = random.Random("sequence")
    cases = Cases()
    mixed(cases, rng, 400)
    # A user limit ends these: after the headers, at the end, and before the last part of the body.
    cases.add("/" + "a" * 33000)
    cases.add("/", JSON, body=nested(41))
    cases.add("/", JSON, body=[nested(41), " "])
    lines = [json.loads(line) for line in [*cases.lines, *make_policy_requests().lines]]
    rng.shuffle(lines)
    for number, line in enumerate(lines, 1):
        line["id"] = number
        agent = rng.choice(AGENTS)
        if agent:
            line["headers"].append([b64(b"User-Agent"), b64(agent)])
    return "".join(json.dumps(line, separators=(",", ":")) + "\n" for line in lines).encode()


def main():
    options = arguments(__doc__).parse_args()
    cases = make()
    run = subprocess.run(options.oracle, input=cases, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True)
    if run.stdout.count(b"\n") != cases.count(b"\n") + 1:
        raise SystemExit("a request has no answer")
    for name, data in (("cases", cases), ("oracle", run.stdout)):
        write_packed(os.path.join(GOLDEN, f"sequence.{name}.jsonl.gz"), data)


if __name__ == "__main__":
    main()
