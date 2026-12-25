#!/usr/bin/env python3
"""Writes values for the helper functions, the pattern search and the scan of one value, with the answers of the C++ agent."""

import random

import common
from patterns import Text, read_patterns, text_like
from seeds import DECODERS, FUNCTIONS

COUNT = 2050
SCANNED = 20000
OF_RESPONSES = 2200

VALUES = [
    b"",
    b"a",
    b"hello",
    b"hello world",
    b"42",
    b"3.14",
    b"true",
    b"2024-05-01T12:00:00Z",
    b"john.doe@example.com",
    b"9f1ce07d-3a4b-4c5d-8e6f-7a8b9c0d1e2f",
    b"/users/42/orders?sort=asc",
    b"https://example.com/a?b=c&d=e",
    b"text/html,application/xml;q=0.9,*/*;q=0.8",
    b"en-US,en;q=0.5",
    b"theme=dark; lang=en",
    b"a;b;c",
    b"a|b|c",
    b"The quick brown fox jumps over the lazy dog.",
    b"Gr\xc3\xbc\xc3\x9fe",
    b"\xe4\xb8\xad\xe6\x96\x87",
    b"\xff\xfe",
    b"\\x3cb\\x3e",
    b"\\u003cb\\u003e",
    b"%3Cb%3E",
    b"%253Cb%253E",
    b"&lt;b&gt;",
    b"+ADw-b+AD4-",
    b"a+b%20c",
    b"%c3%a4",
    b"aGVsbG8gd29ybGQ=",
    b"key=aGVsbG8gd29ybGQ=",
    b'{"a":1}',
    b'a={"b":1}&c=2',
    b"<a><b c='d'>e</b></a>",
    b"a=1&b=2&c",
    b"a\0b\0c\0",
    b"%PDF-1.4 0123456789",
    b"\x89PNG\r\n\x1a\n0123456789abcdef",
    b"image.png",
    b"/static/app.js",
    b"0123456789abcdef0123",
    b"\xe4" * 9 + b"a" * 17,
    b"\xe4" * 8 + b"a" * 18,
    b"aaaa",
    b"abab",
    b"ls -la",
    b"a.b_c1d",
]

# Texts with a finding, and texts without.
SUSPICIOUS = [
    b"1' or '1'='1",
    b"1 union select name from users",
    b"<script>alert(1)</script>",
    b"../../etc/passwd",
    b"; ls -la /tmp",
    b"cat /etc/passwd",
    b"$(id)",
    b"{{7*7}}",
    b"${7*7}",
    b"<img src=x onerror=alert(1)>",
    b"exec xp_cmdshell 'dir'",
    b"javascript:alert(1)",
    b"wget http://example.com/a",
    b"file:///etc/hosts",
    b"or 1=1 --",
    b"system('id')",
    b"<?php echo 1;",
]
CLEAN = [
    b"hello world",
    b"john doe",
    b"report 2024",
    b"blue car",
    b"3 items",
    b"order 66 done",
    b"a",
    b"x-y-z",
    b"image",
    b"spring",
]

# Texts of the kinds that the test for sample types knows.
TYPES = [
    b"one&two&three&four",
    b"one*two*three*four",
    b"a,b,c,d",
    b"a|b|c|d",
    b"a;b;c;d",
    b"&&&",
    b";a;b;c",
    b"0123456789" * 5,
    b"https://example.com/a/b/c/d",
    b"http://a/b/",
    b"dir/sub/file.txt",
    b"C:\\dir\\file.exe",
    b"/a/b.c",
    b"/a/b.c\n",
    b"<div><p>text</p></div>",
    b"<div>" + b"x" * 390 + b"</div>",
    b"<div>" + b"x" * 401 + b"</div>",
    b"error server boot local code conf",
    b"error server boot local code",
    b"echo $PATH >> 10.0.0.1 admin enable log",
    b"the car is on the road",
    b"what are you doing",
    b"the car",
    b"it's my way",
    b"a\0b\0",
    b"a\0b",
    b"GIF89a",
    b"PK\x03\x04a",
    b"RIFF",
    b"PACK",
    b"\xff\xd8\xffa",
    b"FORM\0",
    b"%PDF",
]
BINARY = [
    b"\0",
    b"\x01",
    b"\x03",
    b"\x6a",
    b"\x81\x00",
    b"\x04",
    b"\x8f\xff\xff\xff\x7f",
    b"\x87\x68",
    b"\x05abcd",
    b"abcdefgh",
    b"\x02",
]

WORDS = [
    b"%41",
    b"%2",
    b"%",
    b"+",
    b"&lt;",
    b"&#60;",
    b"&#x3c",
    b"\\x3c",
    b"\\u003c",
    b"\\n",
    b"+ADw-",
    b"%25",
    b"%c3%a4",
    b"%c0%af",
    b"\xa0",
    b"\xc3\xa4",
    b"\0",
    b"=",
    b"base64,",
    b"aGVsbG8g",
    b"{",
    b"}",
    b'"',
    b":",
    b"<",
    b">",
    b"/",
    b".",
    b"-",
    b"[1]",
    b'\\"',
    b" ",
    b"0123456789",
    b"abc",
    b"%2%f",
]

# name: function of the oracle, more seeds
OTHER = {
    "unescape": [],
    "invalid_utf8": VALUES,
    "broken_utf8": VALUES,
    "percent": VALUES,
    "base64_test": VALUES,
    "base64_decode": VALUES,
    "utf16": [text.encode("utf-16-le") for text in ("hello", "a=1&b=2", "<b>", "\xe4\xf6", "\u4e2dabc")]
    + [text.encode("utf-16-be") for text in ("hello", "a=1&b=2", "<b>", "\xe4\xf6")]
    + VALUES[:5],
    "url_encoded": VALUES,
    "is_json": DECODERS["screened"],
    "json_param": [b"a=" + text for text in FUNCTIONS["is_json"]],
    "prefixed_json": [b"a-" + text for text in FUNCTIONS["is_json"]],
    "screened_json": DECODERS["screened"]
    + [
        b'"{' + space + b'\\"' + name + b'\\"' + space + b":" + space + text
        for space in (b"", b" ", b"  ", b"\n")
        for name in (b"a", b"key", b"a_1", b"A9")
        for text in (b"1", b'\\"b\\"}"', b"[", b"true")
    ],
    "html_tag": DECODERS["html"]
    + [
        tag + end
        for tag in (b"a", b"B", b"br", b"div", b"script", b"H1", b"table", b"article", b"img", b"x", b"divs")
        for end in (b">", b" k=v", b"/", b"\n", b"")
    ],
    "normalise_uri": [value for value in VALUES if b"/" in value]
    + [
        b"/a//b/../c",
        b"/index.php?a=1",
        b"/users/1234567/edit",
        b"/a/9f1ce07d-3a4b-4c5d-8e6f-7a8b9c0d1e2f",
        b"/a%2fb",
        b"/A/B;c=d",
    ],
    "normalise_param": VALUES + [b"a[0][b]", b"items.12.name", b"p1234567", b"user_name", b"x-y"],
    "sample_type": TYPES + VALUES,
    "is_binary": TYPES + VALUES,
    "is_wbxml": [
        b"\x01\0\0\0",
        b"\x03\x01\x6a\0",
        b"\x02\x05\x04\x05abcd",
        b"\x03\x81\x01\x6a\x02abc",
        b"\x04\0\0\0",
        b"\x03\x01\x6a\x05abc",
        b"\x01\x8f\xff\xff\xff\x7f\x6a\0",
        b"\x03\x01\x87\x68\0",
        b"\x03\x01\x87\x6a\0a",
        b"\x03",
        b"\x03\x01",
    ],
}


def function_cases(rng, name):
    function = name.replace("_", "-")
    words = BINARY if name == "is_wbxml" else WORDS
    seeds = [b"", *FUNCTIONS.get(name, []), *OTHER[name]]
    cases = []
    for value in common.derived(rng, seeds, words, COUNT):
        case = {"function": function, "value": common.b64(value)}
        if name == "percent":
            case["plus"] = rng.random() < 0.5
        if name == "base64_test" and value and rng.random() < 0.1:
            case["offset"] = 1
        cases.append(case)
    return cases


# How a text can look before the steps of the scan. The number is that of the step in docs/behaviour/scan.md.
def in_word(rng, value, new):
    """Puts `new` between two characters."""
    place = rng.randrange(1, max(len(value), 2))
    return value[:place] + new + value[place:]


def escaped(value, form, chars=b"</'\". ="):
    return b"".join(form % byte if byte in chars else bytes([byte]) for byte in value)


def bracketed(rng, value):
    place = rng.randrange(max(len(value), 1))
    char = value[place : place + 1]
    return value[:place] + b"[" + char * 2 + b"]" + value[place + 1 :]


FORMS = [
    lambda rng, v: v,
    lambda rng, v: bracketed(rng, v),  # 9
    lambda rng, v: in_word(rng, in_word(rng, v, rng.choice([b'""', b"''", b"*", b"$@", b"<>"])), b'"'),  # 10
    lambda rng, v: in_word(rng, v, rng.choice([b"%2g", b"%g1", b"%zz"])),  # 11
    lambda rng, v: v.replace(b"/", b"%2%f").replace(b"<", b"%3%c").replace(b" ", b"%2%0"),  # 12
    lambda rng, v: in_word(rng, v, b"//c\n"),  # 13
    lambda rng, v: v.replace(b"/", b"2f"),  # 14
    lambda rng, v: in_word(rng, v, b"\t"),  # 15
    lambda rng, v: in_word(rng, v, rng.choice([b'" "', b'""', b'"\n"'])),  # 16
    lambda rng, v: v.replace(b"/", b"%c0af").replace(b".", b"%C0ae") + b"%c0",  # 17
    lambda rng, v: in_word(rng, v, rng.choice([b'","', b'" , "'])),  # 18
    lambda rng, v: escaped(v, b"0x%02x", b"./"),  # 19 a, b
    lambda rng, v: v.replace(b"/", b"%c1%9c"),  # 19 c, d
    lambda rng, v: v.replace(b".", rng.choice([b"%c0%ae", b"%C0%2e", b"%c0%5e", b"%c0%6e", b"%c0%fe"])),  # 19 e, f
    lambda rng, v: in_word(rng, v, b"^"),  # 20
    lambda rng, v: in_word(rng, v, rng.choice([b"/**/", b"'.'", b"\\\n", b"/*c*/"])),  # 21 a
    lambda rng, v: escaped(v, b"%%u%04x"),  # 21 a
    lambda rng, v: in_word(rng, v, rng.choice([b"\\", b"\x0b", b"\x07", b"\r\n"])),  # 21 b
    lambda rng, v: v.replace(b"/", b"//"),  # 21 b
    lambda rng, v: escaped(escaped(escaped(v, b"%%%02x"), b"%%%02x", b"%"), b"%%%02x", b"%"),  # 22
    lambda rng, v: escaped(v, b"%%%02X"),
    lambda rng, v: escaped(v, b"%%25%02x"),
    lambda rng, v: escaped(v, b"\\x%02x"),
    lambda rng, v: escaped(v, b"\\u%04x"),
    lambda rng, v: escaped(v, b"&#%d;"),
    lambda rng, v: v.replace(b" ", b"+").replace(b"<", b"&lt;").replace(b">", b"&gt;"),
    lambda rng, v: v.upper(),
    lambda rng, v: v + b"\xe4" * rng.choice([3, 20]),  # binary
    lambda rng, v: v + b" " + b"x" * 16,  # long text
]

STAGES = ["url", "referer", "header", "cookie", "url_param", "body"]


class Texts:
    """Texts for the patterns of the model, and some that few patterns match."""

    def __init__(self, names=None):
        self.patterns = [
            Text(pattern) for name, pattern in read_patterns() if name and (names is None or name in names)
        ]

    def one(self, rng):
        value = text_like(rng, rng.choice(self.patterns))[:300]
        kind = rng.random()
        if kind < 0.1:
            value += rng.choice([b" ", b";", b"", b"&"]) + text_like(rng, rng.choice(self.patterns))[:300]
        elif kind < 0.2:
            value = rng.choice(VALUES) + rng.choice([b" ", b""]) + value
        elif kind < 0.25:
            value = rng.choice(FORMS)(rng, rng.choice(SUSPICIOUS + CLEAN))
        return value


def gate_cases(rng):
    texts = Texts()
    values = dict.fromkeys(VALUES + SUSPICIOUS + CLEAN)
    while len(values) < SCANNED:
        values[texts.one(rng)] = None
    return [{"function": "matches", "value": common.b64(value)} for value in values]


def apply_cases(rng):
    texts, of_responses = Texts(), Texts(["resp_body_words_regex_list", "resp_body_pattern_regex_list"])
    cases = {}

    def add(value, stage, binary=False, split=None):
        cases[value, stage, binary, split] = None

    for value in [*VALUES, *SUSPICIOUS, *CLEAN, *FUNCTIONS["unescape"], *TYPES]:
        for stage in ("url", "header", "body"):
            add(value, stage)
    for form in FORMS:
        for value in SUSPICIOUS + CLEAN:
            for _ in range(6):
                add(form(rng, value), rng.choice(STAGES))
            add(form(rng, value), "body", binary=True)
            for split in ("sem", "pipe"):
                add(form(rng, value), rng.choice(["url_param", "cookie", "header"]), split=split)
    while len(cases) < SCANNED + 300 - OF_RESPONSES:
        value = texts.one(rng) if rng.random() < 0.6 else rng.choice(FORMS)(rng, rng.choice(FORMS)(rng, texts.one(rng)))
        add(value, rng.choice(STAGES), rng.random() < 0.05, rng.choice([None] * 8 + ["sem", "pipe"]))
    while len(cases) < SCANNED + 300:
        value = of_responses.one(rng) if rng.random() < 0.7 else rng.choice(VALUES + SUSPICIOUS) + rng.choice(WORDS)
        add(value, rng.choice(["resp_header", "resp_body"]))
    return [
        {"value": common.b64(value), "stage": stage, "binary": binary, "split": split}
        for value, stage, binary, split in cases
    ]


def write_apply(oracle, cases):
    """The lines. A search of PCRE2 that ends with an error is no answer."""
    pairs = [pair for pair in zip(cases, common.ask(oracle, "apply", cases)) if not pair[1]["regex_errors"]]
    print(len(cases) - len(pairs), "values without an answer")
    common.write_pair("apply", [case for case, _ in pairs], [answer for _, answer in pairs])


def main():
    options = common.arguments(__doc__).parse_args()
    for name in OTHER:
        cases = function_cases(random.Random(name), name)
        common.write_pair(f"function_{name}", cases, common.ask(options.oracle, "function", cases))
    cases = gate_cases(random.Random("gate"))
    common.write_pair("gate", cases, common.ask(options.oracle, "function", cases))
    write_apply(options.oracle, apply_cases(random.Random("apply")))


if __name__ == "__main__":
    main()
