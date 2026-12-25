#!/usr/bin/env python3
"""Writes lists of keywords and sequences of requests with the numbers that the C++ agent computes for them."""

import gzip
import json
import os
import random

import common

LISTS = 2050
SEQUENCES = 201

KEYWORDS = [b"a", b"b", b"select", b"union", b"probing", b"../", b"/etc/passwd"]
SCORES = [0.0, 1.0, 1.5, 2.0, 2.5, 3.0, 4.0, 5.0, 6.8783018560940592, 8.0, 9.5, 10.0]
LOCATIONS = ["url", "url_param", "body", "header", "cookie", "referer"]


def model():
    """The keywords of the model, those with a pair and the pairs, all as bytes."""
    with gzip.open(os.path.join(common.TESTDATA, "waap.data.gz")) as file:
        scores = json.load(file)["waap_scores"]["keyword_data"]
    keys = [entry["key"].encode() for entry in scores if entry["value"]["type"] == 1]
    known = set(keys)
    pairs = []
    for entry in scores:
        if entry["value"]["type"] == 2:
            words = entry["key"].encode()
            cuts = [place for place in range(1, len(words)) if words[place : place + 1] == b" "]
            pairs += [(words[:cut], words[cut + 1 :]) for cut in cuts if {words[:cut], words[cut + 1 :]} <= known]
    return keys, pairs


def score_cases(rng):
    keys, pairs = model()
    lists = dict.fromkeys(
        [
            (),
            (b"nosuch",),
            (b"probing", b"repetition"),
            (b"select", b"union"),
            (b"../", b"/etc/passwd"),
            (b"/etc/passwd", b"select"),
            (b"nosuch1", b"nosuch2", b"nosuch3"),
            # The entry score-key-nul.
            (b"",),
            (b"\0",),
            (b"\0", b"/etc/passwd"),
            (b"\0\0",),
            (b"\x01\0\0", b"repetition"),
        ]
    )
    while len(lists) < LISTS:
        words = []
        for _ in range(rng.choice([1, 1, 2, 3, 5, 12])):
            kind = rng.random()
            if kind < 0.5:
                words += rng.choice(pairs)
            elif kind < 0.9:
                words.append(rng.choice(keys))
            else:
                words.append(b"nosuch%d" % rng.randrange(5))
        lists[tuple(sorted(set(words)))] = None
    for number, words in enumerate(lists):
        pool = "headers_scores" if number % 5 == 4 else "base_scores"
        yield {"function": "score", "keywords": [common.b64(word) for word in words], "pool": pool}


def event(
    source=b"192.0.2.1", agent=b"agent/1.0", uri=b"/a", param=b"p", location="", keywords=(), score=0.0, repeat=1
):
    fields = {
        "source": common.b64(source),
        "agent": common.b64(agent),
        "uri": common.b64(uri),
        "param": common.b64(param),
        "location": location,
        "keywords": [common.b64(word) for word in sorted(keywords)],
        "score": score,
    }
    return {**fields, "repeat": repeat} if repeat > 1 else fields


def sequence(rng):
    """Requests of a few clients. Some of them have a finding."""
    clients = [(b"192.0.2.%d" % rng.randrange(1, 6), rng.choice([b"agent/1.0", b"agent/2.0", b""])) for _ in range(3)]
    share = rng.choice([0.1, 0.5, 0.9])
    events = []
    for _ in range(rng.randrange(1, 40)):
        source, agent = rng.choice(clients)
        page = {"source": source, "agent": agent, "uri": rng.choice([b"/", b"/a", b"/b"])}
        if rng.random() < share:
            words = rng.sample(KEYWORDS, rng.randrange(1, 6))
            found = {
                "param": rng.choice([b"p", b"q"]),
                "location": rng.choice(LOCATIONS),
                "keywords": words,
                "score": rng.choice(SCORES),
            }
            events.append(event(**page, **found, repeat=rng.choice([1, 1, 1, 2, 25])))
        else:
            events.append(event(**page, param=b"", repeat=rng.choice([1, 1, 5, 200])))
    return events


def stage2_cases(rng):
    attack = {"location": "url_param", "keywords": [b"a", b"b"], "score": 5.0}
    yield [event(param=b"")]
    yield [event(param=b"", repeat=200)]
    yield [event(**attack) for _ in range(6)]
    for score in SCORES:
        yield [event(location="header", keywords=[b"a"], score=score)]
    yield [event(location="body", keywords=[b"a", b"probing"], score=9.5)]
    yield [event(location="body", keywords=[b"a", b"b", b"probing"], score=9.5)]
    yield [event(param=b"", repeat=100), event(location="url_param", keywords=[b"a"], score=4.0)]
    # The counter starts at 1000. At every multiple of 200000 the counts of the clients are cleaned.
    yield [
        event(**attack),
        event(source=b"192.0.2.2", param=b"", repeat=198990),
        event(**attack, repeat=20),
        event(**attack),
        event(source=b"192.0.2.3", param=b"", repeat=199990),
        event(source=b"192.0.2.2", param=b"", repeat=20),
        event(**attack),
    ]
    # Of one page and one parameter, until the factor has changed twice.
    yield [event(**attack, repeat=20) for _ in range(6)]
    for _ in range(SEQUENCES - 21):
        yield sequence(rng)


def main():
    options = common.arguments(__doc__).parse_args()
    cases = list(score_cases(random.Random("score")))
    common.write_pair("score", cases, common.ask(options.oracle, "function", cases))
    cases = [{"function": "stage2", "events": events} for events in stage2_cases(random.Random("stage2"))]
    print(len(cases), "sequences")
    common.write_pair("stage2", cases, common.ask(options.oracle, "function", cases))


if __name__ == "__main__":
    main()
