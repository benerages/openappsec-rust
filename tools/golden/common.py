"""What all scripts in this folder share: derived inputs, the call of the oracle and the compressed files."""

import argparse
import base64
import json
import os
import shlex
import subprocess

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
GOLDEN = os.path.join(ROOT, "crates", "oas-eval", "tests", "golden")
TESTDATA = os.path.join(ROOT, "testdata")

# With them a change often moves the input to another rule of a format.
MARKS = [bytes([byte]) for byte in b"\0\t\n\r !\"#$%&'()*+,-./0129:;<=>?@AZ[\\]^_`az{|}~\x7f\x80\xc3\xe9\xff"]


def arguments(description, oracle=True):
    """The parser of the command line, with the option for the oracle."""
    parser = argparse.ArgumentParser(description=description)
    if oracle:
        parser.add_argument(
            "--oracle",
            required=True,
            type=shlex.split,
            help="command that starts request_oracle, with --data but without --mode",
        )
    return parser


def b64(data):
    return base64.b64encode(data).decode()


def in_three_pieces(rng, data):
    """The input cut at two places. None if it is too short."""
    if len(data) < 3:
        return None
    first, second = sorted(rng.sample(range(1, len(data)), 2))
    return [data[:first], data[first:second], data[second:]]


def changed(rng, data, others, words):
    """The input cut, doubled, joined with another one or with one place changed."""
    place = rng.randrange(len(data) + 1)
    kind = rng.randrange(8)
    if kind == 0:
        return data[:place]
    if kind == 1:
        return data + data
    if kind == 2:
        other = rng.choice(others)
        return data[:place] + other[rng.randrange(len(other) + 1) :]
    if kind == 3:
        return data[:place] + rng.choice(words) + data[place:]
    if kind == 4:
        return data[:place] + data[place + 1 :]
    new = rng.choice(MARKS) if kind < 7 else bytes([rng.randrange(256)])
    return data[:place] + new + data[place + 1 :]


def derived(rng, seeds, words, count, usable=lambda data: True):
    """`count` different inputs: the seeds, then changed ones. Not longer than 1500 bytes."""
    found = dict.fromkeys(data for data in seeds if usable(data))
    seeds = list(found)
    while len(found) < count:
        data = rng.choice(seeds)
        for _ in range(rng.choice([1, 1, 1, 2, 3])):
            data = changed(rng, data, seeds, words)
        if len(data) <= 1500 and usable(data):
            found[data] = None
    return list(found)


def ask(oracle, mode, cases):
    """The answers of the oracle without its first line, which tells its version."""
    lines = "".join(json.dumps({"id": number, **case}) + "\n" for number, case in enumerate(cases, 1))
    result = subprocess.run(
        [*oracle, "--mode", mode], input=lines.encode(), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True
    )
    header, *answers = [json.loads(line) for line in result.stdout.splitlines()]
    if "tool" not in header or len(answers) != len(cases):
        raise SystemExit(f"{len(cases)} cases, {len(answers)} answers")
    for number, answer in enumerate(answers, 1):
        if answer.pop("id") != number or isinstance(answer.get("error"), str):
            raise SystemExit(f"case {number} has no answer: {cases[number - 1]}")
        if answer.get("error", None) is None:
            answer.pop("error", None)
    return answers


def write_packed(path, data):
    """With gzip -9n the same content gives the same file."""
    with open(path, "wb") as file:
        subprocess.run(["gzip", "-9n"], input=data, stdout=file, check=True)
    size = os.path.getsize(path)
    print(f"{os.path.relpath(path, ROOT)}: {size} bytes")


def write_lines(name, objects):
    lines = (
        json.dumps({"id": number, **fields}, separators=(",", ":"), ensure_ascii=False)
        for number, fields in enumerate(objects, 1)
    )
    os.makedirs(GOLDEN, exist_ok=True)
    write_packed(os.path.join(GOLDEN, name + ".jsonl.gz"), "".join(line + "\n" for line in lines).encode())


def write_pair(name, cases, answers):
    write_lines(name + ".cases", cases)
    write_lines(name + ".oracle", answers)
