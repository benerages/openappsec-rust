#!/usr/bin/env python3
"""Ask the released images of the three Go services and compare the answers with docs/learnd/behaviour.

services.py [DIRECTORY]

It needs docker on x86_64. Each line that it prints is one fact. With a directory, the answers are kept there.
"""
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.parse
from xml.etree import ElementTree

STORAGE = "ghcr.io/benerages/openappsec-smartsync-shared-files:1.1.38-4"
SYNC = "ghcr.io/benerages/openappsec-smartsync:1.1.38-5"
TUNING = "ghcr.io/benerages/openappsec-smartsync-tuning:1.1.38-3"
POSTGRES = "postgres:18-alpine"
DATABASE = "i2datatubeschemasecurityeventlogsv03"
NETWORK = "learnd-oracle"
JSON = "application/json; charset=UTF-8"
TEXT = "text/plain; charset=utf-8"
TENANT = "X-Tenant-Id: T"

started = []
facts = []


def docker(*arguments, check=True, **options):
    return subprocess.run(["docker", *arguments], check=check, capture_output=True, text=True, **options)


def start(name, image, *options, environment=(), ports=(80,), files="/db:mode=1777"):
    """Start a service and return the ports of this machine for its ports."""
    variables = [part for variable in environment for part in ("-e", variable)]
    published = [part for port in ports for part in ("-p", f"127.0.0.1::{port}")]
    started.append(name)
    docker("run", "-d", "--name", name, "--network", NETWORK, "--memory", "1g", "--tmpfs", files, *variables, *published, *options, image)
    return [port_of(name, port) for port in ports]


def port_of(name, port):
    here = int(docker("port", name, str(port)).stdout.split("\n")[0].rsplit(":", 1)[1])
    for _ in range(100):
        try:
            if request(here, "GET", "/health/live")["status"] == 200:
                return here
        except OSError:
            pass
        time.sleep(0.2)
    sys.exit(f"{name} does not answer: {docker('logs', name).stderr[-2000:]}")


def request(port, method, path, *headers, body=b"", slow=False, wait=90):
    """Send a request as it is written here. A slow one never sends the last byte of its body."""
    head = [f"{method} {path} HTTP/1.1", "Host: storage.example.com", "Connection: close", *headers]
    if body:
        head.append(f"Content-Length: {len(body)}")
    begin = time.monotonic()
    with socket.create_connection(("127.0.0.1", port), timeout=wait) as connection:
        connection.sendall("\r\n".join([*head, "", ""]).encode() + (body[:-1] if slow else body))
        data = b""
        while part := connection.recv(65536):
            data += part
    if not data:
        raise OSError("no answer")
    head, _, content = data.partition(b"\r\n\r\n")
    lines = head.decode().split("\r\n")
    fields = dict(line.split(": ", 1) for line in lines[1:])
    if fields.get("Transfer-Encoding") == "chunked":
        parts = b""
        while (size := int(content.split(b"\r\n", 1)[0], 16)) > 0:
            content = content.split(b"\r\n", 1)[1]
            parts, content = parts + content[:size], content[size + 2:]
        content = parts
    return {"status": int(lines[0].split()[1]), "headers": fields, "body": content.decode(), "seconds": time.monotonic() - begin}


def fact(name, got, want):
    same = got == want
    facts.append({"fact": name, "recorded": got, "expected": want, "same": same})
    print(("same      " if same else "DIFFERENT ") + name + " => " + json.dumps(got) + ("" if same else f", expected {json.dumps(want)}"), flush=True)


def short(answer):
    return [answer["status"], answer["headers"].get("Content-Type"), answer["body"]]


def error(number, text):
    return json.dumps({"messageId": number, "message": text, "referenceId": "", "severity": "High"}, separators=(",", ":"))


FAILED = [500, JSON, error("1111-001", "Internal Server Error")]
NO_TENANT = [400, JSON, error("1111-005", "Please add header X-Tenant-Id to your request")]
NOT_FOUND = [404, TEXT, "404 page not found\n"]


def files(name):
    """All files and directories below /db, directories with / at the end"""
    lines = docker("exec", name, "find", "/db", "-mindepth", "1", "-exec", "ls", "-1dp", "{}", ";").stdout.split()
    return sorted(line.removeprefix("/db/") for line in lines if not line.startswith("/db/.unfinished"))


def storage():
    name = "learnd-storage"
    first, second = start(name, STORAGE, ports=(80, 8080))

    def ask(method, path, body=b"", header=TENANT):
        return request(first, method, path, *([header] if header else []), body=body)

    put = [200, JSON, ""]
    fact("storage PUT /api/T/A/x", short(ask("PUT", "/api/T/A/x", b"1")), put)
    fact("storage GET /api/T/A/x", short(ask("GET", "/api/T/A/x")), [200, JSON, "1"])
    fact("storage GET /api/T/A/x on port 8080", short(request(second, "GET", "/api/T/A/x", TENANT)), [200, JSON, "1"])
    fact("storage GET /api/T/A/y", short(ask("GET", "/api/T/A/y")), [404, JSON, ""])
    fact("storage GET without tenant", short(ask("GET", "/api/T/A/x", header=None)), NO_TENANT)
    for method, path in (("DELETE", "/api/T/A/x"), ("POST", "/api/T/A/x"), ("HEAD", "/api/T/A/x"), ("PUT", "/health/live"), ("FOO", "/other")):
        answer = ask(method, path)
        fact(f"storage {method} {path}", [*short(answer), answer["headers"].get("Allow")], [405, None, "", None])
    fact("storage DELETE without tenant", short(ask("DELETE", "/api/T/A/x", header=None)), NO_TENANT)
    answer = ask("GET", "/other")
    fact("storage GET /other", [*short(answer), answer["headers"].get("X-Content-Type-Options")], [*NOT_FOUND, "nosniff"])
    for path in ("/api%2FT/A/x", "//api/T/A/x", "/health/live/", "/", "/configuration"):
        fact(f"storage GET {path}", short(ask("GET", path)), NOT_FOUND)
    fact("storage GET /api//T/A/x", short(ask("GET", "/api//T/A/x")), [200, JSON, "1"])
    fact("storage PUT /api/", short(ask("PUT", "/api/", b"1")), FAILED)
    fact("storage PUT /api", short(ask("PUT", "/api", b"2")), put)
    fact("storage files after PUT /api", files(name), ["T/", "T/A/", "T/A/x", "api"])
    fact("storage PUT below a file", short(ask("PUT", "/api/T/A/x/y", b"1")), FAILED)
    fact("storage PUT to a directory", short(ask("PUT", "/api/T/A", b"1")), FAILED)
    fact("storage PUT to a file with / at the end", short(ask("PUT", "/api/T/A/x/", b"1")), FAILED)
    fact("storage files after three errors", files(name), ["T/", "T/A/", "T/A/x", "api"])
    fact("storage PUT to a directory with / at the end", short(ask("PUT", "/api/T/A/", b"1")), FAILED)
    fact("storage PUT to a new path with / at the end", short(ask("PUT", "/api/T/B/c/", b"1")), FAILED)
    fact("storage files after that", files(name), ["T/", "T/A/", "T/A/x", "T/B/", "T/B/c/", "api"])
    fact("storage GET of a directory", short(ask("GET", "/api/T/A")), FAILED)
    fact("storage GET below a file", short(ask("GET", "/api/T/A/x/y")), FAILED)
    answer = ask("GET", "/api/?prefix=T/")
    fact("storage list", [answer["status"], answer["headers"].get("Content-Type"), re.sub(r"\d", "0", answer["body"])],
         [200, JSON, "<ListBucketResult><KeyCount>0</KeyCount><Contents><Key>T/A/x</Key>"
          "<LastModified>0000-00-00T00:00:00Z</LastModified></Contents></ListBucketResult>"])
    stop("storage", name, first)


def stop(service, name, port):
    """SIGTERM, while a request is on its way"""
    with socket.create_connection(("127.0.0.1", port)) as connection:
        connection.sendall(b"PUT /api/T/A/open HTTP/1.1\r\nHost: storage.example.com\r\nX-Tenant-Id: T\r\nContent-Length: 2\r\n\r\n1")
        time.sleep(0.5)
        begin = time.monotonic()
        docker("kill", "--signal", "TERM", name)
        code = int(docker("wait", name).stdout)
        fact(f"{service} SIGTERM: exit code, within 2 s", [code, time.monotonic() - begin < 2], [143, True])


def storage_settings():
    port, = start("learnd-codes", STORAGE, environment=["ERRORS_CODE=2222", "SERVER_TIMEOUT=2s"])
    fact("ERRORS_CODE=2222, 500", short(request(port, "PUT", "/api/", TENANT, body=b"1")), [500, JSON, FAILED[2].replace("1111", "2222")])
    fact("ERRORS_CODE=2222, 400", short(request(port, "GET", "/api/T/A/x")), NO_TENANT)
    fact("ERRORS_CODE=2222, 503 after the time limit", short(request(port, "PUT", "/api/T/A/x", TENANT, body=b"12", slow=True)),
         [503, TEXT, error("1111-002", "Service unavailable - request timeout")])
    port, = start("learnd-empty", STORAGE, environment=[
        "SERVER_PORT=", "SERVER_ALTERNATIVE_PORT=", "SERVER_TIMEOUT=", "FILESYSTEM_DB_ROOT=", "FILESYSTEM_DB_TTL=", "ERRORS_CODE=", "LOG_LEVEL="])
    fact("storage with empty variables, PUT", short(request(port, "PUT", "/api/T/A/x", TENANT, body=b"1")), [200, JSON, ""])
    fact("storage with empty variables, 500", short(request(port, "PUT", "/api/", TENANT, body=b"1")), FAILED)
    fact("storage with empty variables, files", files("learnd-empty"), ["T/", "T/A/", "T/A/x"])
    for number, zone in enumerate(("Asia/Tokyo", "UTC-9", "")):
        port, = start(f"learnd-zone-{number}", STORAGE, environment=[f"TZ={zone}", "SERVER_PORT=0"])
        request(port, "PUT", "/api/T/A/x", TENANT, body=b"1")
        written = re.search("<LastModified>(.*)</LastModified>", request(port, "GET", "/api/", TENANT)["body"])[1]
        fact(f"SERVER_PORT=0 is port 80, TZ={zone}: end of LastModified", written[19:], "Z")


def restart():
    """A first name such as remote/x"""
    name = "learnd-restart"
    docker("volume", "create", name)
    docker("run", "--rm", "--user", "0", "-v", name + ":/db", "--entrypoint", "chmod", STORAGE, "1777", "/db")
    port, = start(name, STORAGE, "-v", name + ":/db", environment=["FILESYSTEM_DB_TTL=5s"], files="/unused")
    for path in ("remote/x", "T/remote/x", "T/x"):
        fact(f"PUT /api/{path}", request(port, "PUT", "/api/" + path, TENANT, body=b"1")["status"], 200)
    time.sleep(9)
    fact("files after one life", files(name), ["T/", "T/remote/", "T/remote/x"])
    request(port, "PUT", "/api/remote/x", TENANT, body=b"1")
    request(port, "PUT", "/api/T/x", TENANT, body=b"1")
    docker("restart", name)
    port_of(name, 80)
    fact("files after a restart", files(name), ["T/", "T/remote/", "T/remote/x", "T/x", "remote/", "remote/x"])
    time.sleep(14)
    fact("files one life after the restart", files(name), ["T/", "T/remote/", "T/remote/x", "remote/", "remote/x"])


def meaning(value):
    """The order of a list does not count here."""
    if isinstance(value, dict):
        return {name: meaning(part) for name, part in value.items()}
    return sorted(map(meaning, value), key=json.dumps) if isinstance(value, list) else value


def names(storage_port, sync_port):
    """Play texts/09-names, each sequence with a tenant of its own, and compare the files with the same answers."""
    before, assets = {}, {}
    recorded = os.path.join(os.path.dirname(os.path.abspath(__file__)), "texts", "09-names.")
    with open(recorded + "steps.jsonl", encoding="utf-8") as lines:
        steps = [json.loads(line) for line in lines]
    with open(recorded + "answers.jsonl", encoding="utf-8") as lines:
        answers = [json.loads(line) for line in lines]
    own = lambda step, path: path.replace("T/", f"T{step['id']}/", 1)
    for step in steps:
        tenant = f"X-Tenant-Id: T{step['id']}"
        if "put" in step:
            path, text = own(step, step["put"]["path"]), step["put"]["text"]
            before.setdefault(step["id"], {})[path] = text
            request(storage_port, "PUT", "/api/" + urllib.parse.quote(path), tenant, body=text.encode())
        else:
            job = step["sync"]
            assets[step["id"]] = job["asset"]
            request(sync_port, "POST", "/api/sync", tenant, body=json.dumps(
                {"assetId": job["asset"], "type": job["type"], "windowId": job["window"]}).encode())
    time.sleep(3)
    for answer in answers:
        number, tenant = answer["id"], f"X-Tenant-Id: T{answer['id']}"
        want = {path: "as before" for path in before[number]}
        want.update({own(answer, path): meaning(value) for path, _, value in answer["answers"][0]["written"]})
        listed = ElementTree.fromstring(request(storage_port, "GET", f"/api/?prefix=T{number}/", tenant)["body"])
        after = {}
        for path in (key.text for key in listed.iter("Key")):
            text = request(storage_port, "GET", "/api/" + urllib.parse.quote(path), tenant)["body"]
            after[path] = "as before" if text == before[number].get(path) else meaning(json.loads(text))
        fact(f"sync of the asset {assets[number]}: files", after, want)


def sync():
    storage_port, = start("learnd-files", STORAGE)
    port, _ = start("learnd-sync", SYNC, environment=["SHARED_STORAGE_HOST=learnd-files"], ports=(80, 8080), files="/tmp/cp:mode=1777")
    error_of = lambda code, text: {"Path": "/api/sync", "Code": code, "Message": text}

    def ask(body, header=TENANT):
        answer = request(port, "POST", "/api/sync", *([header] if header else []), body=body)
        value = answer["body"]
        if value.startswith("{"):
            value = json.loads(value)
            del value["Timestamp"]
        return [answer["status"], answer["headers"].get("Content-Type"), value]

    body = b'{"assetId":"A","type":"Other","windowId":"window_1_1"}'
    fact("sync, unknown type", ask(body), [200, JSON, ""])
    fact("sync without tenant", ask(body, None), [400, JSON, "missing tenant id"])
    fact("sync, {}", ask(b"{}"), [400, JSON, error_of("400", "Bad Request")])
    fact("sync, null", ask(b"null"), [400, JSON, error_of("400", "Bad Request")])
    fact("sync, []", ask(b"[]"), [500, JSON, error_of("500", "Internal Server Error")])
    answer = request(port, "GET", "/api/sync", TENANT)
    fact("sync GET /api/sync", [*short(answer), answer["headers"].get("Allow")], [405, None, "", None])
    fact("sync GET /configuration/other", short(request(port, "GET", "/configuration/other")),
         [404, JSON, error("108-000", "Requested configuration key is not set")])
    names(storage_port, port)
    stop("sync", "learnd-sync", port)
    keys = ("server.port", "server.timeout", "flock.ttl", "log.level", "appsec.mode")
    settings = {}
    for number, value in enumerate((None, "")):
        variables = ["SHARED_STORAGE_HOST=learnd-files"]
        if value is not None:
            variables += [name + "=" + value for name in ("SERVER_PORT", "SERVER_ALTERNATIVE_PORT", "SERVER_TIMEOUT", "FLOCK_TTL", "LOG_LEVEL", "ERRORS_CODE")]
        port, = start(f"learnd-sync-{number}", SYNC, environment=variables, files="/tmp/cp:mode=1777")
        settings[value] = [short(request(port, "GET", "/configuration/" + key)) for key in keys]
    print("settings of sync:", json.dumps(settings[None]))
    fact("sync with empty variables has the same settings", settings[""], settings[None])
    start("learnd-sync-zero", SYNC, environment=["SHARED_STORAGE_HOST=learnd-files", "SERVER_PORT=0"], files="/tmp/cp:mode=1777")
    fact("sync, SERVER_PORT=0 is port 80", True, True)


def tuning():
    start_database()
    storage_port, = start("learnd-tuning-files", STORAGE)
    access = ["SHARED_STORAGE_HOST=learnd-tuning-files", "QUERY_DB_PASSWORD=example"]
    port, = start("learnd-tuning", TUNING, environment=[*access, "QUERY_DB_HOST=db"], files="/unused")

    def ask(method, path, body=b"", wait=90):
        answer = request(port, method, path, TENANT, body=body, wait=wait)
        value = answer["body"]
        if answer["status"] >= 400 and value.startswith("{"):
            value = json.loads(value)
            del value["timestamp"]
        return answer, [answer["status"], answer["headers"].get("Content-Type"), value]

    empty = ask("GET", "/api/v2/assets/A/statistics")[1]
    fact("tuning, statistics without data", [*empty[:2], json.loads(empty[2])["statistics"]["readinessDisplayName"]], [200, JSON, "No Data"])
    fact("tuning GET /api/v2/assets//statistics", ask("GET", "/api/v2/assets//statistics")[1], empty)
    answer, value = ask("GET", "/api/v2/process-table")
    fact("tuning GET /api/v2/process-table", [*value, answer["headers"].get("Allow")], [405, None, "", None])
    fact("tuning GET /other", ask("GET", "/other")[1], NOT_FOUND)
    event = {"id": 1, "tenantId": "T", "log": {
        "eventTime": time.strftime("%Y-%m-%dT%H:%M:%S.000", time.gmtime()), "eventName": "Web Request", "eventSeverity": "High",
        "eventSource": {"agentId": "agent-1", "assetId": "A"},
        "eventData": {"logIndex": 12, "assetName": "app", "httpSourceId": "192.0.2.1", "matchedParameter": "q"}}}
    fact("tuning, an event", ask("POST", "/api/v1/agents/events", json.dumps(event).encode())[1], [200, JSON, ""])
    suggestion = {"tuningEvents": [{"id": "1", "decision": "undecided", "eventType": "parameterName", "eventTitle": "q", "severity": "high"}]}
    path = "/api/svc/" + hashlib.sha1(b"A").hexdigest() + "/attributes.data"
    request(storage_port, "PUT", path, TENANT, body=json.dumps(suggestion).encode())
    answer, value = ask("GET", "/api/v2/assets/A/logs?id=1")
    fact("tuning, CSV: status, type, disposition, lines", [*value[:2], answer["headers"].get("Content-Disposition"), value[2].count("\n")],
         [200, "text/csv", None, 2])
    fact("tuning, CSV: first titles", value[2].split(",")[:2], ["Event Time", "Event Name"])
    fact("tuning, CSV of an unknown id", ask("GET", "/api/v2/assets/A/logs?id=2")[1],
         [404, JSON, {"path": "/api/v2/assets/A/logs", "code": "404", "message": "tuning id not found"}])
    lock = subprocess.Popen(["docker", "exec", "-i", "learnd-db", "psql", "-U", "postgres", "-d", DATABASE], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL)
    lock.stdin.write(b"BEGIN; LOCK TABLE appsec IN ACCESS EXCLUSIVE MODE;\n")
    lock.stdin.flush()
    time.sleep(2)
    answer, value = ask("POST", "/api/v2/process-table", b'[{"mgmtId":"*"}]', wait=120)
    lock.stdin.close()
    lock.wait()
    fact("tuning, a run that takes too long: answer, 60 s", [value, 59 < answer["seconds"] < 65],
         [[500, JSON, {"path": "/api/v2/process-table", "code": "500", "message": "unexpected error while process table in TuningTrigger"}], True])
    fact("tuning, the next run", ask("POST", "/api/v2/process-table", b'[{"mgmtId":"*"}]')[1], [200, JSON, ""])
    stop("tuning", "learnd-tuning", port)
    keys = ("server.port", "server.timeout", "scheduler.tuningInterval", "query.db.host", "query.db.port", "query.db.user", "query.db.sslmode",
            "query.tenant", "tuning.threshold.minEventsCount", "policy.path", "log.level")
    settings = {}
    for number, value in enumerate((None, "")):
        variables = list(access)
        if value is not None:
            variables += [name + "=" + value for name in (
                "SERVER_PORT", "SERVER_TIMEOUT", "SCHEDULER_TUNINGINTERVAL", "QUERY_DB_HOST", "QUERY_DB_PORT", "QUERY_DB_USER", "QUERY_DB_SSLMODE",
                "QUERY_TENANT", "TUNING_THRESHOLD_MINEVENTSCOUNT", "POLICY_PATH", "LOG_LEVEL", "ERRORS_CODE", "K8S_NAMESPACE")]
        port, = start(f"learnd-tuning-{number}", TUNING, environment=variables, files="/unused")
        settings[value] = [short(request(port, "GET", "/configuration/" + key)) for key in keys]
    print("settings of tuning:", json.dumps(settings[None]))
    fact("tuning with empty variables has the same settings", settings[""], settings[None])
    fact("tuning with empty variables, the default host of the database is db", request(port, "POST", "/api/v2/process-table", TENANT,
         body=b'[{"mgmtId":"*"}]')["status"], 200)
    start("learnd-tuning-zero", TUNING, environment=[*access, "SERVER_PORT=0"], files="/unused")
    fact("tuning, SERVER_PORT=0 is port 80", True, True)


def start_database():
    started.append("learnd-db")
    docker("run", "-d", "--name", "learnd-db", "--network", NETWORK, "--network-alias", "db", "--memory", "1g",
           "--tmpfs", "/var/lib/postgresql", "-e", "POSTGRES_PASSWORD=example", POSTGRES)
    for _ in range(150):
        # by the network address, as the server only listens there after its first start
        if docker("exec", "learnd-db", "pg_isready", "-h", "db", "-U", "postgres", check=False).returncode == 0:
            return
        time.sleep(0.4)
    sys.exit("the database does not answer")


def remove():
    """Remove all containers and the network."""
    for container in started:
        docker("rm", "-f", container, check=False)
    docker("network", "rm", NETWORK, check=False)


if __name__ == "__main__":
    docker("network", "create", NETWORK)
    try:
        for part in (storage, storage_settings, restart, sync, tuning):
            part()
    except subprocess.CalledProcessError as problem:
        sys.exit(f"{problem}: {problem.stderr}")
    finally:
        remove()
        docker("volume", "rm", "learnd-restart", check=False)
        if len(sys.argv) > 1:
            with open(os.path.join(sys.argv[1], "services.json"), "w", encoding="utf-8") as out:
                json.dump(facts, out, indent=1)
    different = sum(not entry["same"] for entry in facts)
    print(f"{len(facts)} facts, {different} different")
    sys.exit(1 if different else 0)
