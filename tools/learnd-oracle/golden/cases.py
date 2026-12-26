#!/usr/bin/env python3
"""500 cases for tuning-oracle, always the same ones. docs/learnd/behaviour/steps.md has their form."""
import hashlib
import json
import math

MASK = (1 << 64) - 1
ASSET = "app.example.com"
KINDS = ["parameterValue", "url", "source", "parameterName"]
TITLES = ["q", "id", "/a", "/shop/cart", "192.0.2.1", "2001:db8::1", "it's", "a\\b", "grün", "two words", "x=1"]
TYPES = ["Type A", "Type B", "SQL Injection", "Path Traversal"]
HOURS = [6, 18, 24, 48, 72, 96, 120, 168, 216]
STEPS = [1000, 10_000, 25_000, 50_000, 1_000_000, 10_000_000]
SOURCES = ["192.0.2.1", "198.51.100.7", "192.0.2.0/30", "192.0.2.0/33", "198.51.100.*", "*.example.com", "app.example.com", "2001:db8::1"]


class Random:
    """SplitMix64, so that the numbers do not depend on the version of Python"""

    def __init__(self, seed):
        self.state = seed

    def next(self):
        self.state = (self.state + 0x9E3779B97F4A7C15) & MASK
        n = self.state
        n = ((n ^ (n >> 30)) * 0xBF58476D1CE4E5B9) & MASK
        n = ((n ^ (n >> 27)) * 0x94D049BB133111EB) & MASK
        return n ^ (n >> 31)

    def below(self, end):
        return self.next() % end

    def between(self, first, last):
        return first + self.below(last - first + 1)

    def pick(self, values):
        return values[self.below(len(values))]

    def chance(self, percent):
        return self.below(100) < percent

    def some(self, values, count):
        """Different ones, in a random order"""
        rest = list(values)
        return [rest.pop(self.below(len(rest))) for _ in range(min(count, len(rest)))]


random = Random(1)
cases = []


def add(kind, value, runs=None):
    cases.append({"id": len(cases) + 1, kind: value, **({"runs": runs} if runs else {})})


def finding(kind, title, logs, count=None, severity="High", name=""):
    return {"kind": kind, "title": title, "severity": severity, "count": len(logs) if count is None else count,
            "sources": random.between(0, 9), "urls": random.between(0, 9),
            "attack_types": random.pick([None, random.some(TYPES, random.between(1, 3))]), "logs": logs, "asset_name": name}


def runs_for(findings):
    """Findings with the same count and kind can have any order, and each one has to occur in Go."""
    orders, groups = 1, {}
    for one in findings:
        place = one["count"], one["kind"]
        groups[place] = groups.get(place, 0) + 1
        orders *= groups[place]
    return None if orders == 1 else math.ceil(14 * orders)


def collapse():
    """Findings that share about 90 % of their logs with others"""
    while True:
        findings, everything = [], list(range(1, random.pick([12, 30, 60])))
        for title in random.some(TITLES, random.between(1, 7)):
            size = random.pick([1, 2, 5, 9, 10, 11, 19, 20, 21, 30])
            own = random.pick([0, 0, 1, 1, 2, 3])
            logs = random.some(everything, max(0, size - own)) + [1000 * (len(findings) + 1) + i for i in range(own)]
            if random.chance(5):
                logs = []
            elif random.chance(5):
                logs.append(logs[0])
            count = random.pick([None, None, None, 5, 50])
            findings.append(finding(random.pick(KINDS), title, logs, count, random.pick(["High", "High", "Critical"])))
        runs = runs_for(findings)
        if (runs or 0) <= 14 * 24:
            return add("collapse", findings, runs)


def enough():
    count = random.pick([1, 3, 5, 9, 10, 49, 49, 50, 51])
    case = {"severity": random.pick(["High", "Critical", "critical", ""]), "count": count}
    if random.chance(85):
        near = [0, 10 * count - 1, 10 * count, 10 * count + 1, 7]
        case["requests"] = {"total": random.pick([0, 1000]), "high": random.pick(near), "critical": random.pick(near)}
    add("enough", case)


def near(values):
    return random.pick(values) + random.pick([-1, 0, 0, 0, 1])


def trusted_sources():
    return [random.pick(SOURCES) for _ in range(random.pick([0, 0, 1, 2, 3, 5, 7]))]


def level():
    now = random.pick([0, 0, 0, 1, 2, 2, 3, 3, 4, 4, 4, 5, 5, 5, 6, -1, -2, 7])
    requests = near(STEPS) if random.chance(50) else random.pick([0, 1, *STEPS, 25_000_000])
    previous = random.pick([0, 1, requests // 2, requests // 2 + 1, max(requests // 2 - 1, 0), requests])
    if 1 <= now <= 5 and random.chance(60):  # everything but one thing fits this step
        requests = [1000, 10_000, 50_000, 1_000_000, 10_000_000][now - 1] + random.pick([-1, 0, 0, 0])
        previous = random.pick([1, requests // 2, requests // 2, requests // 2 + 1])
    add("level", {
        "level": now, "hours": random.pick(HOURS) + random.pick([-0.1, 0.0, 0.0, 0.1]), "requests": requests, "previous": previous,
        "web": random.between(0, 5000), "ratio": random.pick([0, 0.09, 0.1, 0.29, 0.3, 0.5, 0.51, 1]),
        "suggestions": random.pick([[], [], ["critical"], ["high"], ["Critical", "high"], ["critical", "critical"], ["high", "high"]]),
        "decisions": random.pick([0, 0, 1, 2]), "trusted": trusted_sources() + random.pick([[], ["*"]]), "wanted": random.pick([0, 0, 1, 3])}, 1)


def tooltip():
    requests = max(near(STEPS), 0)
    add("tooltip", {
        "level": random.between(0, 6), "hours": random.pick([0.5, 2.5, *HOURS]) + random.pick([0, 0.5]), "requests": requests,
        "previous": random.pick([0, 1, requests // 2, requests]), "trusted": trusted_sources(), "wanted": random.pick([0, 1, 3])}, 1)


def policy(*entries, lists=("WebApplicationSecurity",)):
    found = {"WebApplicationSecurity": [], "WebAPISecurity": []}
    for number, entry in enumerate(entries):
        found[lists[number % len(lists)]].append(entry)
    return packed({"waap": {"WAAP": found}})


def practice(asset, mode="Prevent", severity="High", sources=None):
    entry = {"assetId": asset, "assetName": "app", "applicationUrls": "http://app.example.com",
             "webAttackMitigationMode": mode, "webAttackMitigationSeverity": severity}
    if sources is not None:
        entry["trustedSources"] = [{"minNumOfSources": sources[0], "sourcesIdentifiers": [{"value": value} for value in sources[1]]}]
    return entry


def recommendation():
    known = random.chance(60)
    case = {"level": random.pick([0, 1, 2, 3, 4, 4, 5, 5, 6, 6, 6, 7, -1]), "suggestions": random.pick([[], ["high"], ["critical"], ["high", "Critical"]]),
            "missing_requests": random.chance(50), "missing_hours": random.chance(50),
            "mode": random.pick(["Detect", "Prevent"]) if known else "", "mitigation": random.pick(["Critical", "High", "Medium"]) if known else ""}
    if random.chance(60):
        mode, severity = random.pick(["Detect", "Prevent"]), random.pick(["Critical", "High", "Medium"])
        case["policy"] = random.pick([
            policy(practice("A", mode, severity)), policy(practice("A", mode, severity)),
            policy(practice("B"), practice("A", mode, severity), lists=("WebApplicationSecurity", "WebAPISecurity")),
            policy(practice("B")), "waap: yaml"])
    add("recommendation", case, 1)


# --- files ---

def packed(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def attributes_of(asset):
    return f"svc/{hashlib.sha1(asset.encode()).hexdigest()}/attributes.data"


def attributes(suggested=None, decided=None, statistics=None, trusted=(0, None), **other):
    stored = {"status": "", "elapsedTime": "", "totalRequests": 0, "criticalRequests": 0, "highRequests": 0, "uniqueUrls": 0,
              "uniqueSources": 0, "startupTime": 0, "legitimateRequests": 0, "maliciousRequests": 0, "readiness": 0,
              "readinessDisplayName": "", "readinessToolTip": "", "preLvlReqCount": 0, "recommendation": 0,
              "recommendationDisplayName": "", "recommendationToolTip": "", "mitigationMode": "", "mitigationLevel": "", "requestsFromStart": 0}
    return packed({
        "statistics": {**stored, **(statistics or {})}, "tuningEvents": suggested, "tuningEventsDecided": decided,
        "trustedSourcesPolicy": {"minNumOfSources": trusted[0], "sourcesIdentifiers": trusted[1] and [{"value": value} for value in trusted[1]]},
        "assetExceptions": {}, "certInstallStatus": None, "upstreamStatus": None, "version": 0, "mgmtId": "", "applicationUrls": "",
        "name": "", "type": "", "family": "", **other})


def event(number, title, kind="parameterName", decision="undecided", severity="high"):
    return {"id": str(number), "decision": decision, "eventType": kind, "eventTitle": title, "severity": severity,
            "logQuery": random.pick(["", "select 1"]), "metrics": random.pick([None, [], [{"metric": "events", "count": 60}]]),
            "attackTypes": random.pick([None, [], random.some(TYPES, 2)]), "enforced": random.chance(20),
            "policyVersion": random.pick([0, 0, 3])}


def decisions_of(asset):
    return f"T/{asset}/tuning/decisions.data"


def decide(what="known"):
    """A request about some of the suggestions and decisions of an asset"""
    asset = random.pick([ASSET, "Any", "app.example.com/shop", "a b", "grün"])
    titles = random.some(TITLES, random.between(1, 4))
    subjects = [(random.pick(["parameterName", "parameterName", "url", "source", "parameterValue", "other"]), title) for title in titles]
    known, open_list, for_agent = [], [], []
    for kind, title in subjects:
        for severity in random.some(["high", "critical"], random.pick([0, 1, 1, 2])):
            open_list.append(event(len(known) + 1, title, kind, severity=severity))
            known.append(open_list[-1])
        if random.chance(40):
            decision = random.pick(["benign", "malicious", "dismiss", "override", "undecided"])
            for_agent.append(event(len(known) + 1, title, kind, decision, random.pick(["high", "critical"])))
            known.append(for_agent[-1])
    decided = random.pick([None, [], for_agent, for_agent, for_agent[:1], [event(90, "z", "url", "benign"), *for_agent]])
    request = []
    for _ in range(random.pick([0, 1, 1, 1, 2, 2, 3])):
        kind, title = random.pick(subjects)
        one = {"id": random.pick(known)["id"] if known and random.chance(70) else random.pick(["", "999"]),
               "decision": random.pick(["benign", "benign", "malicious", "undecided", "undecided", "dismiss", "other"]),
               "eventType": random.pick([kind, kind, kind.lower()]), "eventTitle": title}
        request.append(one if random.chance(80) else {name: value for name, value in one.items() if name != "id"})
    decisions = packed({"decisions": for_agent})
    case = {"asset": asset, "request": request, "files": {attributes_of(asset): attributes(open_list, decided)}}
    if for_agent or random.chance(30):
        case["files"][decisions_of(asset) + ".plain"] = decisions
        if random.chance(50):
            case["files"][decisions_of(asset)] = decisions
    files, name = case["files"], decisions_of(asset)
    if what != "known":  # what has to do with files
        case["request"] = [{"id": "1", "eventType": subjects[0][0], "eventTitle": subjects[0][1], "decision": "benign"}]
    if what == "nothing":
        files.pop(attributes_of(asset))
    elif what == "few fields":
        files[attributes_of(asset)] = packed({"tuningEvents": open_list})
    elif what == "one name":
        files.pop(name + ".plain", None)
        files[name] = decisions
    elif what == "damaged decisions":
        files[name + ".plain"] = files[name] = "{"
    elif what == "damaged attributes":
        files[attributes_of(asset)] = "["
    elif what == "wrong kind":
        case["request"] = random.pick([[{"id": 1}], {"id": "1"}, [{"id": "1", "enforced": "no"}]])
    elif what != "known":
        case[what[0]] = [attributes_of(asset) if what[1] == "attributes" else name + what[1]]
    add("decide", case)


def show(what, case):
    files = {}
    name, decisions = attributes_of(ASSET), decisions_of(ASSET)
    events = [event(1, "q"), event(2, "/a", "url", severity="critical")]
    decided = [event(3, "id", decision="benign"), event(4, "x", decision="malicious")]
    fail = {}
    if case != "missing":
        files[name] = attributes(events, decided, {"status": "ready", "readiness": 4, "totalRequests": 51, "readinessDisplayName": "Graduate"})
    if case == "empty":
        files[name] = attributes([], [])
    elif case == "null":
        files[name] = attributes()
    elif case == "damaged":
        files[name] = "{"
    elif case == "few fields":
        files[name] = "{}"
    elif case == "fails":
        fail = {"fail_get": [name]}
    elif case == "decisions":
        files[decisions + ".plain"] = packed({"decisions": [event(3, "id", decision="malicious"), event(5, "y", decision="benign")]})
    elif case == "decisions fail":
        fail = {"fail_get": [decisions + ".plain"]}
    add("show", {"what": what, "asset": ASSET, "files": files, **fail}, 1)


def confidence(learned, high, low):
    return packed({"confidence_set": [{"key": "q", "value": {"first": [str(n) for n in range(learned)], "second": 0}}], "confidence_levels": [
        {"key": "q", "value": [{"key": str(n), "value": 100} for n in range(high)] + [{"key": f"l{n}", "value": 20} for n in range(low)]}]})


def run(special=None):
    """A run over one to three assets. The findings of an asset have different counts, so no order matters."""
    now = 1_798_552_800 + random.between(0, 86_400)
    assets = random.some([ASSET, "Any", "app.example.com/shop"], random.pick([1, 1, 2, 3]))
    case = {"now": now, "assets": random.pick([assets, assets, ["*"], assets[:1]]), "findings": {}, "general": {}, "severity": {}, "files": {}}
    for asset in assets:
        if random.chance(75):
            counts = random.some([3, 9, 20, 49, 50, 51, 60, 120], random.between(1, 5))
            first = 1
            rows = []
            for title, count in zip(random.some(TITLES, len(counts)), counts):
                logs = list(range(first, first + min(count, 12)))
                first += random.pick([1, 6, 12])
                rows.append(finding(random.pick(KINDS), title, logs, count, random.pick(["High", "Critical"]), "app"))
            case["findings"][asset] = rows
        if random.chance(90):
            hours = random.pick([1, 7, 23, 24, 30, 72, 100, 168, 200, 300])
            requests = random.pick([1, 999, 1001, 10_000, 60_000, 1_000_000, 12_000_000])
            case["general"][asset] = {"count": requests // 3, "urls": random.between(1, 90), "sources": random.between(1, 50),
                                      "elapsed": hours, "begin": now - 3600 * hours, "requests": requests}
        if random.chance(85):
            total = random.pick([10, 50, 51, 5000])
            case["severity"][asset] = {"total": total, "high": random.pick([0, 1, total // 2, total]), "critical": random.pick([0, 0, 3, 90])}
        if random.chance(70):
            stored = {"readiness": random.between(0, 6), "preLvlReqCount": random.pick([0, 500, 5000, 500_000]),
                      "startupTime": random.pick([0, now - 900_000]), **random.pick([{}, {"mitigationMode": "Prevent", "mitigationLevel": "Critical"}])}
            decided = [event(1, random.pick(TITLES), random.pick(KINDS), "benign")]
            suggested = random.pick([None, [event(2, "old")]])
            sources = random.pick([(0, None), (3, trusted_sources()), (1, ["*", "*"])])
            case["files"][attributes_of(asset)] = attributes(suggested, random.pick([None, decided]), stored, sources)
            if random.chance(40):
                case["files"][decisions_of(asset) + ".plain"] = packed({"decisions": decided})
        if random.chance(40):
            case["files"][f"T/{asset}/Indicators/Confidence/processed/confidence.data"] = confidence(*random.pick([(1, 2, 3), (5, 3, 0), (0, 0, 0)]))
    if random.chance(50):
        case["policy"] = random.pick([policy(*(practice(asset, sources=(3, trusted_sources())) for asset in assets)), policy(practice(assets[0], "Detect", "Critical"))])
    if random.chance(40):
        case["exceptions"] = [{"id": f"exception-{n}", "asset": random.pick([*assets, "other"]), "last": "2026-12-25T10:00:00.000",
                               "hits": random.between(1, 9), "shared": random.between(9, 20)} for n in range(1, random.between(2, 4))]
    if special in ("tuning", "general", "severity", "exceptions"):
        case["fail_query"] = special
    elif special:
        files = [attributes_of(asset) for asset in assets]
        case[special] = files[:1] if special == "fail_put" else [*files[:1], decisions_of(assets[-1]) + ".plain"]
    add("run", case)


for _ in range(100):
    collapse()
for _ in range(50):
    enough()
for _ in range(100):
    level()
for _ in range(30):
    add("trusted", trusted_sources() + random.some(["192.0.2.0/24", "x 192.0.2.9 y", "192.0.2.0/32", "192.0.2.0/99999999999999999999", "", "1.2.3"], 2), 1)
for _ in range(40):
    tooltip()
for _ in range(40):
    recommendation()
for _ in range(47):
    decide()
for special in ("nothing", "few fields", "one name", "damaged decisions", "damaged attributes", "wrong kind", "wrong kind", "wrong kind",
                ("fail_get", "attributes"), ("fail_get", ".plain"), ("fail_put", "attributes"), ("fail_put", ".plain"), ("fail_put", "")):
    decide(special)
for what in ("statistics", "tuning", "review"):
    for case in ("full", "missing", "empty", "null", "damaged", "few fields", "fails", "decisions"):
        show(what, case)
show("review", "decisions fail")
for _ in range(45):
    run()
for special in ("tuning", "general", "severity", "exceptions", "exceptions", "fail_get", "fail_get", "fail_get", "fail_put", "fail_put"):
    run(special)

for case in cases:
    print(packed(case))
