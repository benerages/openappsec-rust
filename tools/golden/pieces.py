#!/usr/bin/env python3
"""Requests with long values, and with errors that only the decoders of Rust report: the golden files `request_pieces`.

C++ examines a long value in pieces whose borders depend on the escapes in it. Each request has one such value. The test
`golden_pieces.rs` has the same list with the values that Rust must find.
"""

import base64
import hashlib

from common import arguments, ask, b64, write_pair

FORM = ("Content-Type", "application/x-www-form-urlencoded")
MULTIPART = ("Content-Type", "multipart/form-data; boundary=bb")
JSON = ("Content-Type", "application/json")


def binary(length):
    """Always the same bytes without any order."""
    return hashlib.shake_128(b"pieces").digest(length)


def signs(length):
    """The same with only a few different bytes, so that it cannot be taken for a text."""
    return bytes(0x80 | byte & 15 for byte in binary(length))


def words(length):
    """Text with spaces."""
    text = b" ".join(b"word%d" % number for number in range(length // 5 + 1))
    return text[:length]


def plain(length):
    """Text without a character that has a meaning."""
    return words(length).replace(b" ", b"_")


def request(uri=b"/", header=None, body=()):
    chunks = [body] if isinstance(body, bytes) else body
    return {
        "method": b64(b"POST" if chunks else b"GET"),
        "uri": b64(uri),
        "headers": [[b64(text.encode()) for text in header]] if header else [],
        "chunks": [b64(chunk) for chunk in chunks],
    }


def part(value):
    return b'--bb\r\nContent-Disposition: form-data; name="f"\r\n\r\n' + value + b"\r\n--bb--\r\n"


def cut(data):
    """In chunks as they arrive."""
    return [data[at : at + 65536] for at in range(0, len(data), 65536)]


def make():
    code = base64.b64encode
    # The question marks give the only `/` in the Base64 text, and so the only escape.
    start = b'{"a":"first","b":{"c":"'
    middle = start + plain(12300 - len(start)) + b"???"
    document = middle + b"0" * 9000 + b'","d":2},"e":"end"}'
    return [
        # 1 to 4: an error that only Rust reports, and a text that has none.
        request(uri=b"/?v={c:one|two,d:{e:3}}"),
        request(uri=b"/", header=JSON, body=b'{"a":"one","b":2} /* c'),
        request(uri=b"/", header=JSON, body=b'{"a":"one","b":2} "c'),
        request(uri=b"/", header=JSON, body=b'{"a":"one"}\n{"b":"two"}\n'),
        # 5 to 8: a byte that has to be escaped, in a body that ends with a long piece, with a short one, and before the
        # last piece.
        request(header=FORM, body=b"a=1&b=" + plain(20000) + b"&c=one\xc3\xa4&d=2"),
        request(header=FORM, body=b"a=1&c=one\xc3\xa4&d=2"),
        request(header=FORM, body=cut(b"a=1&b=" + plain(70000) + b"&c=one\xc3\xa4&d=2")),
        request(header=FORM, body=cut(b"a=1&c=one\xc3\xa4&d=2&b=" + plain(70000))),
        # 9 to 12: a part of a form with Base64 of a text and of binary data, long and short.
        request(header=MULTIPART, body=part(code(words(15000)))),
        request(header=MULTIPART, body=part(code(signs(15000)))),
        request(header=MULTIPART, body=part(code(words(3000)))),
        request(header=MULTIPART, body=part(code(signs(3000)))),
        # 13 and 14: only the last part of a long value is Base64 for Rust, of binary data and of a text.
        request(header=JSON, body=cut(b'{"a":"' + code(binary(49968)) + b'","b":"end"}')),
        request(header=JSON, body=cut(b'{"a":"' + words(65535) + b"." + code(b"This text is the end.") + b'","b":"end"}')),
        # 15: Base64 of a document in one value. The escape gives C++ two pieces, and it decodes only the first one.
        request(header=FORM, body=b"data=" + code(document).replace(b"/", b"%2F").replace(b"=", b"%3D")),
        # 16: a control character in a string of JSON, after a field and before one.
        request(header=JSON, body=b'{"a":"one","b":"two\x01","c":"three"}'),
    ]


def main():
    options = arguments(__doc__).parse_args()
    cases = make()
    # `ask` leaves out an error that is null, but the answers of requests have it.
    answers = [{**answer, "error": None} for answer in ask(options.oracle, "request", cases)]
    write_pair("request_pieces", cases, answers)


if __name__ == "__main__":
    main()
