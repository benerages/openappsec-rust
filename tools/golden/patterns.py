#!/usr/bin/env python3
"""Writes texts for the patterns of the model and where PCRE2 finds the patterns in them.

The patterns are the lines of testdata/patterns.tsv.gz, counted from 0. Those of a list are put in parentheses first,
as the C++ agent does. A search starts at the end of the match before. The first five matches are written.
"""

import ctypes
import gzip
import json
import os
import random
import re
import warnings

import common

# Texts for each pattern: those that it matches, and all others that were tried.
MATCHING = 4
MISSING = 1
MATCHES = 5

ANY = [chr(code) for code in range(32, 127)] + ["\t", "\r", "\v", "\0", "\x80", "\xa0", "\xff"]
AROUND = [
    "",
    "",
    "a",
    "_",
    "0",
    " ",
    "\n",
    ".",
    "/",
    '"',
    "'",
    "-",
    "<",
    ">",
    "&",
    "=",
    "(",
    ")",
    "\x80",
    "\r\n",
    ";",
    "|",
    "%",
    "A",
    ",",
    ":",
]
WORD = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")
CLASSES = {"WORD": WORD, "DIGIT": set("0123456789"), "SPACE": set(" \t\n\r\v\f")}
ALL = {chr(code) for code in range(256)}


def read_patterns():
    """List, pattern and rewrite of each line."""
    with gzip.open(os.path.join(common.TESTDATA, "patterns.tsv.gz"), "rt", encoding="latin-1", newline="\n") as file:
        rows = [line.rstrip("\n").split("\t") for line in file][1:]
    with gzip.open(os.path.join(common.TESTDATA, "waap.data.gz")) as file:
        signatures = json.load(file)["waap_signatures"]
    for name, index, _, _, _, pattern, _ in rows:
        if index and signatures[name][int(index)] != pattern:
            raise SystemExit(f"{name} {index} is another pattern in the model")
    return [(name if index else None, pattern) for name, index, _, _, _, pattern, _ in rows]


class Text:
    """Makes a text that a pattern probably matches."""

    def __init__(self, pattern):
        # Python knows no look-behind of variable length and no conditions on the text before.
        for part in (
            "(?<!0x|%u)",
            "(?<!(?<!%)[0-9a-f][0-9a-f])",
            "(?<!(?<!0x|%u)[0-9a-f][0-9a-f])",
            "(?<!)",
            "(?<=^|\\s)",
        ):
            pattern = pattern.replace(part, "")
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            self.tree = re._parser.parse(pattern.replace(r"\_", "_").replace(r"(\4)", r"(\3)"))

    def make(self, rng):
        self.rng = rng
        self.groups = {}
        return self.parts(self.tree)

    def parts(self, tree):
        return "".join(self.part(str(kind), value) for kind, value in tree)

    def part(self, kind, value):
        if kind == "LITERAL":
            return chr(value)
        if kind == "NOT_LITERAL":
            return self.rng.choice([char for char in ANY if char != chr(value)])
        if kind == "ANY":
            return self.rng.choice(ANY)
        if kind == "IN":
            return self.one_of(value)
        if kind == "CATEGORY":
            return self.one_of([(kind, value)])
        if kind == "BRANCH":
            return self.parts(self.rng.choice(value[1]))
        if kind == "SUBPATTERN":
            text = self.parts(value[3])
            self.groups[value[0]] = text
            return text
        if kind == "ATOMIC_GROUP":
            return self.parts(value)
        if kind in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"):
            least, most, tree = value
            count = min(least + self.rng.choice([0, 0, 1, 1, 2, 3]), int(most))
            return "".join(self.parts(tree) for _ in range(count))
        if kind == "GROUPREF":
            return self.groups.get(value, "a")
        if kind == "ASSERT" and value[0] > 0:
            return self.rng.choice([self.parts(value[1]), ""])
        return ""

    def one_of(self, items):
        chars, negated = set(), False
        for kind, value in items:
            kind = str(kind)
            if kind == "NEGATE":
                negated = True
            elif kind == "LITERAL":
                chars.add(chr(value))
            elif kind == "RANGE":
                chars |= {chr(code) for code in range(value[0], value[1] + 1)}
            else:
                _, *no, name = str(value).split("_")
                chars |= ALL - CLASSES[name] if no else CLASSES[name]
        if negated:
            return self.rng.choice([char for char in [*ANY, "\n"] if char not in chars] or ["?"])
        return self.rng.choice(sorted(chars))


def text_like(rng, text):
    """A text of the pattern, often with something around it or one character changed."""
    value = text.make(rng)
    if rng.random() < 0.3 and value:
        place = rng.randrange(len(value))
        value = value[:place] + rng.choice(AROUND) + value[place + rng.choice([0, 1]) :]
    if rng.random() < 0.15:
        value += rng.choice(AROUND) + value
    if rng.random() < 0.5:
        value = rng.choice(AROUND) + value + rng.choice(AROUND)
    return value.encode("latin-1")[:1000]


class Pcre2:
    """The patterns, compiled without options as in the C++ agent."""

    NO_MATCH = -1
    VERSION = 11
    JIT_COMPLETE = 1

    def __init__(self, path, patterns):
        self.library = library = ctypes.CDLL(path)
        pointer, size = ctypes.c_void_p, ctypes.c_size_t
        library.pcre2_compile_8.restype = pointer
        library.pcre2_compile_8.argtypes = [ctypes.c_char_p, size, ctypes.c_uint32, pointer, pointer, pointer]
        library.pcre2_jit_compile_8.argtypes = [pointer, ctypes.c_uint32]
        library.pcre2_match_data_create_from_pattern_8.restype = pointer
        library.pcre2_match_data_create_from_pattern_8.argtypes = [pointer, pointer]
        library.pcre2_get_ovector_pointer_8.restype = ctypes.POINTER(size)
        library.pcre2_get_ovector_pointer_8.argtypes = [pointer]
        library.pcre2_match_8.argtypes = [pointer, ctypes.c_char_p, size, size, ctypes.c_uint32, pointer, pointer]
        text = ctypes.create_string_buffer(64)
        library.pcre2_config_8(self.VERSION, text)
        self.version = text.value.decode()
        self.patterns = [self.compile(name, pattern) for name, pattern in patterns]

    def compile(self, name, pattern):
        source = (f"({pattern})" if name else pattern).encode("latin-1")
        error, place = ctypes.c_int(), ctypes.c_size_t()
        code = self.library.pcre2_compile_8(source, len(source), 0, ctypes.byref(error), ctypes.byref(place), None)
        if not code:
            raise SystemExit(f"error {error.value} at {place.value} in {pattern}")
        self.library.pcre2_jit_compile_8(code, self.JIT_COMPLETE)
        data = self.library.pcre2_match_data_create_from_pattern_8(code, None)
        return code, data, self.library.pcre2_get_ovector_pointer_8(data)

    def ranges(self, number, value):
        """The first matches. None if a search has no answer."""
        code, data, places = self.patterns[number]
        found, start = [], 0
        while len(found) < MATCHES:
            result = self.library.pcre2_match_8(code, value, len(value), start, 0, data, None)
            if result == self.NO_MATCH:
                break
            if result <= 0:
                return None
            found.append([places[0], places[1]])
            if places[1] == places[0]:
                break
            start = places[1]
        return found


def values_for(rng, pcre2, number, pattern):
    """Texts that the pattern matches, and some that it does not."""
    text = Text(pattern)
    found = {True: {}, False: {}}
    for _ in range(3000):
        value = text_like(rng, text)
        ranges = pcre2.ranges(number, value)
        if ranges is None:
            continue
        group = found[bool(ranges)]
        if len(group) < (MATCHING if ranges else MISSING):
            group[value] = None
        if len(found[True]) == MATCHING and found[False]:
            break
    return [*found[True], *found[False]]


def main():
    parser = common.arguments(__doc__, oracle=False)
    parser.add_argument("--pcre2", required=True, help="path of libpcre2-8.so")
    options = parser.parse_args()
    patterns = read_patterns()
    pcre2 = Pcre2(options.pcre2, patterns)
    print("PCRE2", pcre2.version)
    rng = random.Random("patterns")
    values = {b"": None}
    for number, (_, pattern) in enumerate(patterns):
        values.update(dict.fromkeys(values_for(rng, pcre2, number, pattern)))
    cases, answers = [], []
    for value in values:
        ranges = [pcre2.ranges(number, value) for number in range(len(patterns))]
        if None not in ranges:
            cases.append({"value": common.b64(value)})
            answers.append({"matches": [[number, found] for number, found in enumerate(ranges) if found]})
    seen = {number for answer in answers for number, _ in answer["matches"]}
    print(len(cases), "texts, no match for", [number for number in range(len(patterns)) if number not in seen])
    common.write_pair("pattern_ranges", cases, answers)


if __name__ == "__main__":
    main()
