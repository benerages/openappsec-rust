#!/usr/bin/env python3
"""Writes the inputs of the decoders and the answers of the C++ agent to crates/oas-eval/tests/golden.

Every input is there as a whole and in three pieces. C++ gets it as a whole, and this answer counts for the pieces too.
"""

import gzip
import random
import zlib

import common
from seeds import DECODERS

COUNT = 2050

# Parts of the formats.
WORDS = {
    "percent": [b"%41", b"%2", b"%", b"%%", b"+", b"zz", b"%c3%a4", b"%0a"],
    "pairs": [b"a=", b"=", b"&", b"{", b"}", b"[", b"]", b'"', b"%41", b" ", b"&b=2", b'={"x":1}'],
    "delimited": [b"|", b"||", b"a", b"bc", b"\0", b" "],
    "screened": [b'"', b'\\"', b"{", b"}", b":", b"\\\\", b"\\n", b"\\u0041", b"1"],
    "header_value": [b"a=", b"=", b";", b"; ", b'"b"', b"%41", b"%z", b" ", b"text/html", b"+", b'name="x"'],
    "content_type": [
        b"multipart/form-data",
        b"text/html",
        b";",
        b" ",
        b"boundary=",
        b"B",
        b'"',
        b"; charset=utf-8",
        b"BOUNDARY=",
        b"%41",
        b"+",
    ],
    "multipart": [
        b"--B\r\n",
        b"\r\n--B\r\n",
        b'Content-Disposition: form-data; name="a"\r\n',
        b"\r\n",
        b"--B--\r\n",
        b"Content-Type: text/plain\r\n",
        b"; name=b",
        b'; filename="c"',
        b"--B",
        b"--B--",
        b"-",
    ],
    "xml": [
        b"<a>",
        b"</a>",
        b"<b c='d'>",
        b"</b>",
        b"<e/>",
        b"text",
        b"&lt;",
        b"<!-- c -->",
        b"<![CDATA[x]]>",
        b" ",
        b"&#60;",
        b"&foo;",
        b' k="v"',
        b"\r\n",
        b"\xc3\xa4",
    ],
    "html": [
        b"<p>",
        b"</p>",
        b"<a href='x'>",
        b"</a>",
        b"<br/>",
        b"text",
        b"&amp;",
        b"<!-- c -->",
        b" ",
        b"<div>",
        b"</div>",
        b" k=v",
        b"<li>",
        b"&#60;",
        b"\xc3\xa4",
    ],
    "confluence": [b"{code}", b"{", b"}", b"macro", b":", b"a=b", b"|", b"text", b" ", b"{a:b=c|d=e}"],
    "pdf": [b"%PDF-1.4", b"%%EOF", b"%", b"\n", b"\r\n", b" ", b"trailer"],
    "file": [b"IEND\xaeB`\x82", b"\xff\xd9", b"%%EOF", b"IEND", b"\xff", b"x" * 9, b"\n"],
    "sensor": [b'{"sensor_data":"', b'"}', b'"', b'\\"', b" ", b"abc"],
    "binary": [b"\0", b"abcdefghij", b"abcde", b"\n", b"\x01", b"\xc3\xa4", b" "],
    "graphql": [
        b"{",
        b"}",
        b"query Q",
        b"a",
        b"(x:",
        b"1",
        b'"s"',
        b")",
        b"[",
        b"]",
        b"@d",
        b"...F",
        b" ",
        b"$v",
        b":",
        b'"""',
        b"true",
        b"null",
        b"\\u0041",
        b"# c\n",
    ],
    "php": [b"a:1:{", b"}", b"i:0;", b's:1:"x";', b"b:1;", b"N;", b"d:1.5;", b'O:3:"Foo":1:{', b"r:1;", b"C:"],
    "urlencoded_options": [
        b"a=",
        b"=",
        b"&",
        b";",
        b"|",
        b"*",
        b",",
        b"%41",
        b"%3D",
        b"%",
        b"+",
        b"\n",
        b"\xc3\xa4",
        b"b",
    ],
}

SEEDS = {
    **DECODERS,
    "graphql": DECODERS["graphql"] + [b"{...F} fragment F on T{a}", b"{...on T{a}}", b"{...on}"],
    "sensor": DECODERS["sensor"]
    + [
        b'{"sensor_data":"' + text + end
        for text in (b"", b"a", b"1;2;3", b"a b c", b'\\"', b"a\\", b"-1,2,-94", b"\xc3\xa4")
        for end in (b'"}', b'"} ', b'"', b'"}\n', b"")
    ],
    "file": DECODERS["file"]
    + [
        text + end + b"x" * more
        for text in (b"", b"abc", b"\xff\xd8\xff\xe0 1", b"\x89PNG\r\n\x1a\n")
        for end in (b"\xff\xd9", b"%%EOF", b"IEND\xaeB`\x82")
        for more in (0, 1, 9, 10, 12, 13, 20)
    ],
    "delimited": DECODERS["delimited"] + [b"a;b", b"a,b,c", b"a*b", b"a&b&&", b",;|*&", b"one|two;three,four*five&six"],
    "content_type": [
        b"text/html",
        b"text/html; charset=utf-8",
        b"application/json",
        b"Application/JSON",
        b"application/x-www-form-urlencoded",
        b"multipart/form-data; boundary=B",
        b'multipart/form-data; boundary="B"',
        b"multipart/form-data;boundary=B;x=1",
        b"multipart/form-data; Boundary=B",
        b"multipart/form-data; charset=utf-8; boundary=----abc123",
        b'multipart/form-data; boundary="a;b"',
        b'multipart/form-data; boundary="a\\"b"',
        b"multipart/form-data; boundary=",
        b"multipart/form-data; boundary",
        b"multipart/form-data",
        b"boundary=B",
        b"boundary=B; multipart/form-data",
        b"multipart/form-data; boundary=A; boundary=B",
        b"multipart/form-data; boundary=%41b",
        b"multipart/form-data; boundary=a b",
        b" multipart/form-data ; boundary = B ",
        b"multipart/form-data; a%zcd=1; boundary=B",
        b"text/xml",
        b"application/graphql",
        b'application/soap+xml; charset="utf-8"; action="a"',
        b";",
        b"; boundary=B",
        b"a/b;;boundary=B",
        b"=",
        b"a=b=c",
    ],
    "urlencoded_options": [
        b"a=1&b=2",
        b"a=1;b=2",
        b"a=1|b=2",
        b"a=1*b=2",
        b"a=1,b=2",
        b"a",
        b"a=",
        b"=v",
        b"&&",
        b"a=b=c",
        b"a+b=c+d",
        b"a%3Db=c",
        b"a=%41%42",
        b"%61=1",
        b"a=%4",
        b"a=%",
        b"a=%zz",
        b"a=1&a=2;b=3|c=4*d=5,e=6",
        b"+a=1",
        b"a=+",
        b" a = 1 ",
        b"a=\xc3\xa4",
        b"a=1\nb=2",
        b"a=%26b%3D1",
        b"theme=dark; lang=en",
        b"k=v&k2=v2&k3",
        b"a[]=1&a[]=2",
        b"a=%2B+%20",
    ],
}

# Text that every parser gets as it is, and one longer than the pieces that the C++ parsers keep.
LONG = {
    "percent": [b"%41" * 256 + b"b" * 20],
    "multipart": [
        b'--B\r\nContent-Disposition: form-data; name="a"\r\n\r\n' + b"x" * size + b"\r\n--B--"
        for size in (16384, 16390, 70000)
    ],
    "binary": [b"x" * 16384, b"x" * 16390 + b"\0"],
    "xml": [b"<a>" + b"x " * 9000 + b"</a>"],
    "html": [b"<p>" + b"x" * 1200 + b" y</p>"],
    "urlencoded_options": [b"a=" + b"x" * 20000 + b"&b=2"],
}

PARSERS = {
    "delimited": "delimiter",
    "screened": "screened-json",
    "header_value": "header-value",
    "content_type": "content-type",
    "urlencoded_options": "urlencoded",
}
SEPARATORS = {"|": "pipe", ";": "sem", "*": "asterisk", ",": "comma", "&": "amp"}


def arguments(rng, name):
    if name == "multipart":
        return {"boundary": common.b64(b"B")}
    if name == "delimited":
        separator = rng.choice(list(SEPARATORS))
        return {"separator": separator, "name": SEPARATORS[separator]}
    if name == "file":
        return {"type": rng.choice(["png", "jpeg", "pdf"])}
    if name == "sensor":
        return {"source": "sensor-data"}
    if name == "urlencoded_options":
        return {
            "separator": rng.choice(list(SEPARATORS)),
            "percent": rng.random() < 0.6,
            "plus": rng.random() < 0.5,
        }
    return None


def php_value(rng, depth):
    kind = rng.randrange(8 if depth else 6)
    text = bytes(rng.choice(b"abz01 <'%;:") for _ in range(rng.choice([0, 1, 2, 5, 16])))
    if kind < 2:
        return b's:%d:"%s";' % (len(text), text)
    if kind < 6:
        return [
            b"i:%d;" % rng.randrange(-5, 5000),
            b"b:%d;" % rng.randrange(2),
            b"N;",
            b"d:%d.5;" % rng.randrange(-9, 9),
        ][kind - 2]
    count = rng.randrange(1, 4)
    keys = [b"i:%d;" % key if rng.random() < 0.6 else b's:2:"k%d";' % key for key in range(count)]
    items = b"".join(key + php_value(rng, depth - 1) for key in keys)
    if kind == 6:
        return b"a:%d:{%s}" % (count, items)
    return b'O:3:"Foo":%d:{%s}' % (count, b"".join(b's:1:"p";' + php_value(rng, depth - 1) for _ in keys))


def graphql_value(rng, depth):
    kind = rng.randrange(9 if depth else 7)
    if kind < 7:
        return [b"1", b"-2.5e3", b'"a b"', b"true", b"null", b"ENUM", b"$v"][kind]
    parts = [graphql_value(rng, depth - 1) for _ in range(rng.randrange(1, 4))]
    if kind == 7:
        return b"[" + rng.choice([b",", b" "]).join(parts) + b"]"
    return b"{" + b" ".join(b"k%d:%s" % part for part in enumerate(parts)) + b"}"


def graphql_fields(rng, depth):
    fields = []
    for _ in range(rng.randrange(1, 4)):
        field = rng.choice([b"", b"x: "]) + rng.choice([b"a", b"user", b"items", b"on"])
        if rng.random() < 0.5:
            field += (
                b"("
                + b", ".join(b"p%d: %s" % (number, graphql_value(rng, 2)) for number in range(rng.randrange(1, 3)))
                + b")"
            )
        if rng.random() < 0.2:
            field += b" @skip(if: " + graphql_value(rng, 0) + b")"
        if depth and rng.random() < 0.5:
            field += graphql_fields(rng, depth - 1)
        elif depth and rng.random() < 0.2:
            field = b"... on T " + graphql_fields(rng, depth - 1)
        fields.append(field)
    return b"{" + b" ".join(fields) + b"}"


def graphql_document(rng):
    start = rng.choice([b"", b"query ", b"query Q", b"mutation M", b"query Q($v: Int = 5)", b"subscription S"])
    end = rng.choice([b"", b"", b" fragment F on T " + graphql_fields(rng, 1)])
    return start + graphql_fields(rng, 2) + end


def element(rng, depth, names):
    name = rng.choice(names)
    attributes = b"".join(
        b' k%d="%s"' % (number, rng.choice([b"v", b"a b", b"&lt;x"])) for number in range(rng.randrange(3))
    )
    parts = [rng.choice([b"text", b" a b ", b"x &amp; y", b"\xc3\xa4", b""])]
    for _ in range(rng.randrange(3) if depth else 0):
        parts += [element(rng, depth - 1, names), rng.choice([b"", b"tail", b"\r\n"])]
    return b"<%s%s>%s</%s>" % (name, attributes, b"".join(parts), name)


def multipart(rng):
    parts = []
    for number in range(rng.randrange(1, 4)):
        name = rng.choice(
            [b'name="a%d"' % number, b"name=b%d" % number, b'filename="f.txt"', b'name="a b"; filename="f"']
        )
        parts.append(b"--B\r\nContent-Disposition: form-data; " + name + b"\r\n")
        parts.append(rng.choice([b"", b"Content-Type: text/plain\r\n", b'X-A: b; c="d"\r\n']))
        parts.append(b"\r\n" + rng.choice([b"x", b"", b"line\r\nline", b'{"a":1}', b"--b"]) + b"\r\n")
    return b"".join(parts) + b"--B--\r\n"


# Inputs that follow the grammar. Most changes of one byte give an error in these formats.
GRAMMARS = {
    "php": lambda rng: php_value(rng, 3),
    "graphql": graphql_document,
    "xml": lambda rng: element(rng, 3, [b"a", b"b", b"n:c", b"item"]),
    "html": lambda rng: element(rng, 3, [b"p", b"div", b"b", b"li", b"td"]),
    "multipart": multipart,
}


def packed(rng):
    """Data in the formats that zlib writes, whole and damaged."""
    texts = [b"", b"a", b"hello world", b'{"a":1}', b"a=1&b=2" * 40, b"x" * 2000, bytes(range(256)) * 2]
    whole = [gzip.compress(text, level, mtime=0) for text in texts for level in (0, 1, 9)]
    whole += [zlib.compress(text) for text in texts]
    raw = [zlib.compress(text)[2:-4] for text in texts]
    named = []
    for flags, extra in ((8, b"name\0"), (16, b"comment\0"), (4, b"\x03\0abc"), (24, b"n\0c\0"), (2, b"\0\0")):
        data = gzip.compress(texts[2], mtime=0)
        named.append(data[:3] + bytes([flags]) + data[4:10] + extra + data[10:])
    found = dict.fromkeys(
        [b"", *whole, *raw, *named, gzip.compress(b"a" * 100000, mtime=0), whole[7] + whole[4], whole[7] + b"junk"]
    )
    whole += named
    while len(found) < COUNT:
        text = bytes(rng.choice(b"abc =&<>{}") for _ in range(rng.choice([3, 20, 100, 400])))
        data = gzip.compress(text, mtime=0) if rng.random() < 0.7 else zlib.compress(text)
        kind = rng.randrange(6)
        if kind == 1:
            data = data[: rng.randrange(len(data))]
        elif kind == 2:
            data = data[:-8] + bytes(rng.randrange(256) for _ in range(8))
        elif kind == 3:
            data += rng.choice([b"\0", b"x", b"\x1f\x8b", data, rng.choice(whole)])
        elif kind == 4:
            data = common.changed(rng, data, whole, [b"\0"])
        found[data] = None
    return list(found)


def inputs(rng, name):
    if name == "gzip":
        return packed(rng)
    # A document has at least a start tag and an end tag. Shorter inputs are only among the examples in docs/behaviour.
    shortest = 8 if name in ("xml", "html") else 0
    seeds = [b"", *SEEDS[name]]
    if name in GRAMMARS:
        seeds += [GRAMMARS[name](rng) for _ in range(800)]
    return LONG.get(name, []) + common.derived(rng, seeds, WORDS[name], COUNT, lambda data: len(data) >= shortest)


def write(oracle, name):
    rng = random.Random(name)
    whole = []
    for data in inputs(rng, name):
        case = {"parser": PARSERS.get(name, name)}
        if (args := arguments(rng, name)) is not None:
            case["args"] = args
        whole.append((case, data))
    answers = common.ask(
        oracle, "decoder", [{**case, "chunks": [common.b64(data)] if data else []} for case, data in whole]
    )
    cases, results = [], []
    for (case, data), answer in zip(whole, answers):
        if name == "content_type":
            # An empty boundary means that there is none.
            answer["fields"] = [field for field in answer["fields"] if field != [common.b64(b"boundary"), ""]]
        cuts = [[data] if data else []]
        if pieces := common.in_three_pieces(rng, data):
            cuts.append(pieces)
        for chunks in cuts:
            cases.append({**case, "chunks": [common.b64(chunk) for chunk in chunks]})
            results.append(answer)
    common.write_pair(name, cases, results)


def main():
    options = common.arguments(__doc__).parse_args()
    for name in [*WORDS, "gzip"]:
        write(options.oracle, name)


if __name__ == "__main__":
    main()
