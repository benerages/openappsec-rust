#!/usr/bin/env python3
"""400 requests for the three services, each with the bytes as they are sent.

requests.py                   write the requests
requests.py ask REQUESTS OUT  send them to the released images of the services and write the answers

The README next to the golden files has the form. `ask` needs docker on x86_64.
"""
import base64
import hashlib
import json
import os
import re
import socket
import sys

T = [("X-Tenant-Id", "T")]
HOST = "storage.example.com"
requests = []


def packed(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def content(data):
    try:
        return {"text": data.decode()}
    except UnicodeDecodeError:
        return {"base64": base64.b64encode(data).decode()}


def add(service, raw):
    raw = raw if isinstance(raw, bytes) else raw.encode()
    requests.append({"id": len(requests) + 1, "service": service, **content(raw)})


def ask(service, method, path, body=None, headers=T):
    """A request as the agent sends it: the headers sorted by name, always with Content-Length"""
    path = path if isinstance(path, bytes) else path.encode()
    body = b"" if body is None else body if isinstance(body, bytes) else body.encode()
    fields = [("Accept-Encoding", "identity"), ("Connection", "keep-alive"), ("Content-Length", str(len(body))),
              ("Content-type", "application/json"), ("Host", HOST), *headers]
    head = "".join(f"{name}: {value}\r\n" for name, value in sorted(fields))
    add(service, method.encode() + b" " + path + b" HTTP/1.1\r\n" + head.encode() + b"\r\n" + body)


def put(path, body):
    ask("storage", "PUT", path, body)


def get(path, **more):
    ask("storage", "GET", path, **more)


def both(path, body=b"1"):
    put(path, body)
    get(path)


def frame(text, service="storage"):
    add(service, text)


# --- requests with a usual frame ---

def storage():
    get("/api/")
    get("/api", body=b"x")
    for path in ("/health/live", "/health/ready", "/health/live/", "/", "/other", "/configuration", "/api%2FT/A/x", "//api/T/A/x", "/API/T/A/x"):
        get(path)
    get("/health/live", headers=[])
    ask("storage", "HEAD", "/health/live")
    ask("storage", "PUT", "/health/live", "1")

    both("/api/T/A/x", "1")
    both("/api/T/A/x", '{"a":"<b>&"}')
    both("/api/T/A/empty", "")
    both("/api/T/A/bytes", bytes(range(256)))
    both("/api/T/A/packed", base64.b64decode("H4sIAAAAAAACA6uuBQBDv6ajAgAAAA=="))
    for size in (2048, 2049, 70_000):
        both(f"/api/T/A/size-{size}", b"a" * size)
    for path in (
            "/api/T/n/a%20b", "/api/T/n/a+b", "/api/T/n/a%2Bb", "/api/T/n/a%2Fb", "/api/T/n/a%2520b", "/api/T/n/a#b", "/api/T/n/a%23b",
            "/api/T/n/a&b", "/api/T/n/a%26b", "/api/T/n/a%3Fb", "/api/T/n/<a>", "/api/T/n/`a`", '/api/T/n/"a"', "/api/T/n/'a'",
            "/api/T/n/{a}|b^c", "/api/T/n/a\\b", "/api/T/n/grün", "/api/T/n/gr%C3%BCn", b"/api/T/n/\xff", "/api/T/n/%FE",
            "/api/T/n/%0A", "/api/T/n/a;b=1", "/api/T/n/[a]", "/api//T/n//double",
            "/api/T/n/./dot", "/api/T/n/c/../up", "/api/T/n/" + "l" * 200, "/api/T/n/" + "/".join("d" * 20), 
            "/api/T/n/a%2fb%2Fc", "/api/T/remote/x", "/api/T/A/Indicators/Confidence/window_20000_3/agent/data.data0"):
        both(path)
    get("/api/T/A/x?a=b")
    get("/api/T/A/x?")
    get("/api/T/A/x?a=%zz")
    put("/api/T/A/query?a=b#c", "1")
    get("/api/T/A/query")
    for path in ("/api/T/A/missing", "/api/T", "/api/T/A", "/api/T/A/", "/api/T/A/x/y", "/api/T/A/x/", "/api/T/n/%00",
                 "/api/T/A/Indicators/Confidence/internal/lastModified.data"):
        get(path)
    for path in ("/api/", "/api/T/A", "/api/T/A/", "/api/T/A/x/", "/api/T/A/x/y", "/api/T/new/", "/api/T/n/%00", "/api/T/n/" + "l" * 256):
        put(path, "1")
    for method in ("DELETE", "POST", "HEAD", "OPTIONS", "PATCH", "TRACE", "FOO"):
        ask("storage", method, "/api/T/A/x", "1" if method in ("POST", "PATCH") else None)
    for method in ("DELETE", "POST", "HEAD", "FOO"):
        ask("storage", method, "/api/T/A/x", headers=[])
    for method, path in (("POST", "/other"), ("HEAD", "/other"), ("FOO", "/other"), ("DELETE", "/health/live"), ("HEAD", "/api/T/A/missing")):
        ask("storage", method, path)
    for headers in ([], [("X-Tenant-Id", "")], [("X-Tenant-Id", "other")], [("x-tenant-id", "T")], [("X-Tenant-Id", "T"), ("X-Tenant-Id", "U")]):
        get("/api/T/A/x", headers=headers)
    ask("storage", "PUT", "/api/T/A/none", "1", headers=[])
    for headers in ([("X-Trace-Id", "t-1")], [("X-Correlation-Id", "c-1")], [("X-Request-Id", "r-1")], [("X-Trace-Id", ""), ("X-Correlation-Id", "c-2")],
                    [("X-Trace-Id", "t-3"), ("X-Correlation-Id", "c-3"), ("X-Request-Id", "r-3")], [("X-Trace-Id", "a<b>&\"c")]):
        get("/api/T/A", headers=T + headers)

    for query in ("prefix=T/A/", "list-type=2&prefix=T/A/Indicators/Confidence/remote", "list-type=2&prefix=T/A/Indicators", "prefix=T/n/", "prefix=T/A/size-2",
                  "prefix=T%2FA%2Fx", "prefix=T/n/a+b", "prefix=T/n/a%2Bb", "prefix=T/n/a&b", "prefix=T/n/a%26b", "prefix=T/A/x&prefix=T/n/",
                  "prefix=T/n/a#b", "prefix=T/n/a;b", "prefix=T/%zz", "a=%zz&prefix=T/A/x", "prefix", "PREFIX=T/A/x", "prefix=none/", "a;prefix=T/n/&prefix=T/A/e",
                  "prefix=T/A/x" + "&a" * 9_999, "prefix=T/A/none" + "&a" * 9_999, "prefix=/T/A/x", "prefix=T/n/%FE", "prefix=T/A/x&list-type=1&delimiter=/"):
        get("/api/?" + query)
        if query.startswith("list-type"):
            get("/api?" + query)
    put("/api", "2")
    get("/api/api")
    get("/api/?prefix=a")
    get("/api/T/A/x", headers=T + [("Authorization", "Bearer example"), ("Accept", "*/*"), ("User-Agent", "agent")])


def sync():
    for path in ("/health/live", "/health/ready", "/other", "/api/sync/", "/learning/other", "/configuration/other",
                 "/configuration/server.port", "/configuration/SERVER.PORT", "/configuration/log.level", "/configuration/flock.ttl", "/configuration/server",
                 "/configuration/", "/configuration"):
        ask("sync", "GET", path)
    window = {"assetId": "A", "type": "Indicators/Confidence", "windowId": "window_20000_3"}
    good = json.dumps(window)
    ask("sync", "POST", "/api/sync", good)
    ask("sync", "POST", "/api/sync", good)
    for body in ('{"ASSETID":"A","Type":"Other","windowid":"w"}', '{"assetId":"A","type":"Other","windowId":"w","more":[1,{"a":null}]}',
                 '{"assetId":"grün/<a>","type":"Other","windowId":"w"}', ' {"assetId":"A","type":"Other","windowId":"w"}\r\n',
                 '{"assetId":"","type":"Other","windowId":"w"}', '{"assetId":"A","type":"Other"}', '{"assetId":"A","type":null,"windowId":"w"}',
                 "{}", "null", "[]", "", "1", '"a"', "{", '{"assetId":1,"type":"Other","windowId":"w"}', '{"assetId":"A","type":"Other","windowId":"w"} x',
                 '{"assetId":"A","assetId":"","type":"Other","windowId":"w"}', b'{"assetId":"\xff","type":"Other","windowId":"w"}',
                 '{"assetId":"A","type":"Other","windowId":"\\ud800"}'):
        ask("sync", "POST", "/api/sync", body)
    ask("sync", "POST", "/api/sync?a=b", good.replace("Indicators/Confidence", "Other"))
    ask("sync", "POST", "/api/sync", good, headers=[])
    ask("sync", "POST", "/api/sync", good, headers=[("X-Tenant-Id", "")])
    for method in ("GET", "PUT", "HEAD", "FOO"):
        ask("sync", method, "/api/sync")
    for path in ("/api/other", "/learning/other", "/api", "/other"):
        ask("sync", "GET", path, headers=[])
    put("/api/T/B/Type/Trust/remote/data.data", '{"logger":[]}')
    put("/api/T/B/Type/Trust/window_20000_3/agent/data.data", '{"logger":[{"key":"<k>","value":[]}]}')
    for body in ('{"assetId":"B","type":"Type/Trust","windowId":"remote"}', '{"assetId":"B","type":"Type/Trust","windowId":"window_20000_3"}',
                 '{"assetId":"B","type":"Type/Trust"}', '{"assetId":"B"}', '{"assetId":"none"}', "{}", '{"assetId":"B","type":"Type/Trust/x"}',
                 '{"assetId":"B","type":"Type/Trust","windowId":"other"}', "", "["):
        ask("sync", "GET", "/learning/asset_data", body)
    ask("sync", "POST", "/learning/asset_data", '{"assetId":"B"}')
    ask("sync", "GET", "/learning/asset_data", '{"assetId":"B"}', headers=[])


def events(*logs, **more):
    return [{"id": number, "tenantId": "T", "log": {"eventTime": "2026-01-02T03:04:05.000", "eventName": "Web Request", "eventSeverity": "High",
             "eventSource": {"agentId": "agent-1", "assetId": "A"}, "eventData": {"logIndex": number, "assetName": "app", **log}}, **more}
            for number, log in enumerate(logs, 1)]


def tuning():
    for path in ("/health/live", "/health/ready", "/other", "/api/v2/assets/A", "/api/v2/assets/A/statistics/", "/api/v2/assets/a/b/statistics",
                 "/configuration/query.db.password", "/configuration/query.db.host", "/configuration/other", "/configuration/server.timeout"):
        ask("tuning", "GET", path)
    one, = events({"matchedParameter": "q"})
    for path in ("/api/v1/agents/events", "/api/v1/agents/events/"):
        ask("tuning", "POST", path, json.dumps(one))
    ask("tuning", "POST", "/api/v1/agents/events", json.dumps(one), headers=[])
    ask("tuning", "POST", "/api/v1/agents/events/bulk", json.dumps({"logs": events({}, {"matchedParameter": "<a>"})}))
    for path, body in (("", "{"), ("", ""), ("", "[]"), ("", '{"id":"1"}'), ("", '{"id":1,"log":{"eventTime":5}}'), ("/bulk", '{"logs":[]}'), ("/bulk", "{}"),
                       ("/bulk", "x"), ("/bulk", '{"logs":{}}')):
        ask("tuning", "POST", "/api/v1/agents/events" + path, body)
    for method, path in (("GET", "/api/v1/agents/events"), ("GET", "/api/v2/process-table"), ("PUT", "/api/v2/assets/A/tuning"), ("HEAD", "/api/v2/assets/A/statistics"),
                         ("FOO", "/api/v2/assets/A/statistics")):
        ask("tuning", method, path)
    for asset in ("A", "", "app%2Fshop", "a+b"):
        ask("tuning", "GET", f"/api/v2/assets/{asset}/statistics")
    ask("tuning", "GET", "/api/v2/assets/A/statistics", headers=[])
    ask("tuning", "GET", "/api/v2/assets/50%25/statistics")
    for path in ("tuning", "tuning/review", "logs?id=1", "logs", "logs?id="):
        ask("tuning", "GET", "/api/v2/assets/A/" + path)
    ask("tuning", "POST", "/api/v2/assets/A/tuning", '[{"id":"1","decision":"benign","eventType":"parameterName","eventTitle":"q"}]')
    suggestion = {"decision": "undecided", "eventType": "parameterName", "severity": "high", "logQuery": "", "metrics": [{"metric": "events", "count": 60}],
                  "attackTypes": ["Type A"], "enforced": False, "policyVersion": 0}
    put(f"/api/svc/{hashlib.sha1(b'A').hexdigest()}/attributes.data", json.dumps({"tuningEvents": [{"id": "1", "eventTitle": "q", **suggestion}, {"id": "2", "eventTitle": "<r>", **suggestion}]}))
    for path in ("statistics", "tuning", "tuning/review", "logs?id=1", "logs?id=9", "logs?id=1&id=2"):
        ask("tuning", "GET", "/api/v2/assets/A/" + path)
    for body in ("", "{", "{}", "[]", "null", '[{"id":1}]', '[{"id":"9","decision":"benign"}]', '[{"id":"1","decision":"benign"}]'):
        ask("tuning", "POST", "/api/v2/assets/A/tuning", body, headers=T + [("X-User-Id", "user")])
    ask("tuning", "GET", "/api/v2/assets/A/tuning")
    ask("tuning", "GET", "/api/v2/assets/A/tuning/review")
    get("/api/T/A/tuning/decisions.data")
    get("/api/T/A/tuning/decisions.data.plain")
    for body in ("", "{", "{}", "[]", "null", '[{"mgmtId":1}]', '[{"mgmtId":"none","intelligenceId":"x"}]'):
        ask("tuning", "POST", "/api/v2/process-table", body)
    ask("tuning", "POST", "/api/update-policy-crd", headers=[])
    ask("tuning", "GET", "/api/update-policy-crd", headers=[])
    ask("tuning", "POST", "/api/update-policy-crd")
    ask("tuning", "POST", "/api/update-policy-crd/")


# --- requests with another frame ---

def frames():
    end = f"Host: {HOST}\r\nX-Tenant-Id: T\r\n\r\n"
    line = "GET /api/T/A/x HTTP/1.1\r\n"
    upload = f"PUT /api/T/f/x HTTP/1.1\r\nHost: {HOST}\r\nX-Tenant-Id: T\r\n"
    look = "GET /api/T/f/x HTTP/1.1\r\n" + end

    # the request line
    for first in ("GET /api/T/A/a b HTTP/1.1", "GET  /api/T/A/x HTTP/1.1", "GET /api/T/A/x  HTTP/1.1", "GET /api/T/A/x", "GET", "", " GET /api/T/A/x HTTP/1.1",
                  "GET /api/T/A/x HTTP/1.1 ", "GET\t/api/T/A/x\tHTTP/1.1", "GET /api/T/A/\x01 HTTP/1.1", "GET /api/T/A/\x7f HTTP/1.1", "GET /api/T/A/\tx HTTP/1.1",
                  "GET /api/T/A/%zz HTTP/1.1", "GET /api/T/A/% HTTP/1.1", "GET /api/T/A/%4 HTTP/1.1", "GET api/T/A/x HTTP/1.1", "GET ?prefix=T HTTP/1.1",
                  "GET * HTTP/1.1", "OPTIONS * HTTP/1.1", "G@T /api/T/A/x HTTP/1.1", "GET /api/?prefix=T/A/x\x01 HTTP/1.1",
                  "GET /api/T/A/x http/1.1", "GET /api/T/A/x HTTP/2.0", "GET /api/T/A/x HTTP/0.9", "GET /api/T/A/x HTTP/1", "GET /api/T/A/x HTTP/1.2",
                  "GET /api/T/A/x HTTP/11.1", f"GET http://{HOST}/api/T/A/x HTTP/1.1", f"GET http://{HOST} HTTP/1.1",
                  "GET http://other.example.com/health/live HTTP/1.1", f"GET //{HOST}/api/T/A/x HTTP/1.1"):
        frame(first + "\r\n" + end)
    frame((line + end).replace("\r\n", "\n"))
    frame("\r\n" + line + end)

    # Host
    for host in ("", "Host: \r\n", f"Host: {HOST}\r\nHost: {HOST}\r\n", "Host: a b\r\n", "Host: a/b\r\n", "Host: storage.example.com:8080\r\n", "Host: [2001:db8::1]\r\n"):
        frame(line + host + "X-Tenant-Id: T\r\n\r\n")
    frame("GET /api/T/A/x HTTP/1.0\r\nX-Tenant-Id: T\r\n\r\n")
    frame("GET /api/T/A/x HTTP/1.0\r\nConnection: keep-alive\r\n" + end)
    frame(line + "Connection: close\r\n" + end)

    # headers
    for header in ("X-A", "X-A : 1", ": 1", "X A: 1", "X-A:1", "X-A: \t 1 \t", "X-A:", "X-A: 1\r\n 2", " X-A: 1", "X-A: \x01", "X-A: a\rb", "X-(A): 1", "X-Ä: 1"):
        frame(line + header + "\r\n" + end)
    frame(line + "X-Tenant-Id:  T \r\n" + f"Host: {HOST}\r\n\r\n")
    for count in (62, 63, 501):
        frame(line + "X-A: 1\r\n" * count + end)
    frame(line + "X-A: " + "a" * 60_000 + "\r\n" + end)
    frame(line + "X-A: " + "a" * 70_000 + "\r\n" + end)
    frame("GET /api/T/A/" + "a" * 70_000 + " HTTP/1.1\r\n" + end)

    # the length of a body
    for length in ("Content-Length: 1\r\nContent-Length: 1", "Content-Length: 1\r\nContent-Length: 2", "Content-Length: 1, 1", "Content-Length: x", "Content-Length: -1",
                   "Content-Length: +1", "Content-Length: 0x1", "Content-Length:", "Content-Length: 01", "Content-Length: 99999999999999999999"):
        frame(upload + length + "\r\n\r\n1")
    frame(look)
    chunked = "Transfer-Encoding: chunked\r\n"
    for header, body in (
            (chunked, "1\r\na\r\n0\r\n\r\n"), (chunked, "2\r\nab\r\n1\r\nc\r\n0\r\n\r\n"), (chunked, "1;a=b\r\nd\r\n0\r\n\r\n"), (chunked, "A\r\n0123456789\r\n0\r\nX-A: 1\r\n\r\n"),
            (chunked, "0\r\n\r\n"), (chunked, "001\r\ne\r\n0\r\n\r\n"), ("Transfer-Encoding: Chunked\r\n", "1\r\nf\r\n0\r\n\r\n"),
            (chunked, "1\na\n0\n\n"), (chunked, "x\r\na\r\n0\r\n\r\n"), (chunked, "1\r\nab\r\n0\r\n\r\n"), (chunked, "-1\r\na\r\n0\r\n\r\n"), (chunked, "\r\na\r\n0\r\n\r\n"),
            (chunked, "11111111111111111\r\na\r\n0\r\n\r\n"), (chunked + "Content-Length: 1\r\n", "1\r\ng\r\n0\r\n\r\n"), (chunked + chunked, "1\r\nh\r\n0\r\n\r\n"),
            ("Transfer-Encoding: chunked, chunked\r\n", "0\r\n\r\n"), ("Transfer-Encoding: gzip\r\n", "0\r\n\r\n"), ("Transfer-Encoding: gzip, chunked\r\n", "0\r\n\r\n"),
            ("Transfer-Encoding: identity\r\n", ""), ("Transfer-Encoding:\r\n", "")):
        frame(upload + header + "\r\n" + body)
    frame(look)
    frame(upload.replace("1.1", "1.0", 1) + chunked + "\r\n0\r\n\r\n")
    for expect in ("100-continue", "100-Continue", "other"):
        frame(upload + f"Expect: {expect}\r\nContent-Length: 1\r\n\r\ni")
    frame(look)


def write():
    storage()
    sync()
    tuning()
    usual = len(requests)
    frames()
    for request in requests:
        print(packed(request))
    print(f"{usual} with a usual frame, {len(requests) - usual} with another one", file=sys.stderr)


# --- asking the images ---

def head_of(answer):
    """The status and the headers"""
    status = int(answer.readline().split(b" ", 2)[1])
    fields = {}
    while line := answer.readline().strip(b"\r\n"):
        name, value = line.decode().split(": ", 1)
        fields[name] = value
    return status, fields


def receive(connection, method):
    with connection.makefile("rb") as answer:
        status, fields = head_of(answer)
        more = {}
        if status == 100:
            more["continue"] = True
            status, fields = head_of(answer)
        if method == b"HEAD":
            body = b""
        elif fields.get("Transfer-Encoding") == "chunked":
            body = b""
            while size := int(answer.readline(), 16):
                body += answer.read(size)
                answer.readline()
        elif "Content-Length" in fields:
            body = answer.read(int(fields["Content-Length"]))
        else:
            body = answer.read()
    # an answer of the frame itself, and not of the service, has no date
    if "Date" not in fields:
        more["refused"] = True
    if fields.get("Connection") == "close":
        more["close"] = True
    return {"status": status, "content_type": fields.get("Content-Type"), **content(steady(body)), **more}


def steady(body):
    """What is different each time gets the same text."""
    body = re.sub(rb'"(timestamp|Timestamp|uptime)":"[^"]*"', rb'"\1":"TIME"', body)
    return re.sub(rb"<LastModified>[^<]*<", rb"<LastModified>TIME<", body)


def play(path, out):
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    import services
    services.docker("network", "create", services.NETWORK)
    try:
        services.start_database()
        storage = "SHARED_STORAGE_HOST=learnd-golden-files"
        ports = {
            "storage": services.start("learnd-golden-files", services.STORAGE)[0],
            "sync": services.start("learnd-golden-sync", services.SYNC, environment=[storage], files="/tmp/cp:mode=1777")[0],
            "tuning": services.start("learnd-golden-tuning", services.TUNING, files="/unused",
                                     environment=[storage, "QUERY_DB_HOST=db", "QUERY_DB_PASSWORD=example"])[0]}
        with open(path, encoding="utf-8") as lines, open(out, "w", encoding="utf-8") as answers:
            for request in map(json.loads, lines):
                raw = request["text"].encode() if "text" in request else base64.b64decode(request["base64"])
                with socket.create_connection(("127.0.0.1", ports[request["service"]]), timeout=30) as connection:
                    connection.sendall(raw)
                    try:
                        answer = receive(connection, raw.split(b" ", 1)[0])
                    except (OSError, ValueError, IndexError) as error:
                        sys.exit(f"request {request['id']}: {error}")
                answers.write(packed({"id": request["id"], **answer}) + "\n")
    finally:
        services.remove()


if sys.argv[1:2] == ["ask"]:
    play(*sys.argv[2:])
else:
    write()
