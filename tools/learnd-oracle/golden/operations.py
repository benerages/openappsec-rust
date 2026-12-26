#!/usr/bin/env python3
"""The 28 tests of internal/app/learning/operations_test.go of the learning service as sequences of steps.

operations.py                write the steps
operations.py check ANSWERS  see if the answers have the levels that the tests ask for

docs/learnd/behaviour/learning.md lists the tests, docs/learnd/behaviour/steps.md has the form of the steps.
"""
import json
import sys

INDICATORS, TYPES = "Indicators/Confidence", "Type/Confidence"
STATE = f"T/A/{INDICATORS}/remote/confidence.data"
SCANNERS = "T/A/ScannersDetector/remote/state.data"
DECISIONS = "T/A/tuning/decisions.data"
NOTHING = '{"version":1,"confidence_set":[],"confidence_levels":[]}'
THREE = ["1", "2", "3"]

sequences = []  # name of the test, steps, wanted level of x, file with the state


def packed(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


class Sequence:
    """One storage. `want` is the level of x at the end, or "above 0", "none" or a function for the last state."""

    def __init__(self, test, want=None, state=NOTHING, kind=INDICATORS, start=None):
        self.steps, self.kind = [], kind
        if start:
            self.steps.append({"start": start})
        path = f"T/A/{kind}/remote/confidence.data"
        sequences.append((test, self.steps, want, path))
        if state is not None:
            self.put(path, state)

    def put(self, path, text):
        self.steps.append({"put": {"path": path, "text": text}})
        return self

    def fault(self, path, kind):
        self.steps.append({"fault": {"on": "get", "path": path, "kind": kind}})
        return self

    def sync(self, window, kind=None):
        self.steps.append({"sync": {"tenant": "T", "asset": "A", "type": kind or self.kind, "window": window}})
        return self

    def window(self, name, *sources):
        """A window in which these sources, and no others, have sent x."""
        return self.data(name, logger(sources, sources)).sync(name)

    def data(self, name, text, agent="agent"):
        return self.put(f"T/A/{self.kind}/{name}/{agent}/data.data", text)

    def scanners(self, name, text):
        return self.put(f"T/A/ScannersDetector/{name}/agent/data.data", text)

    def decide(self, *decisions):
        return self.put(DECISIONS, packed({"decisions": [
            {"decision": "benign", "eventType": kind, "eventTitle": title} for kind, title in decisions]}))


def logger(everyone, seen, key="url_param#q", null=""):
    return packed({"window_logger": [{"key": key, "value": [
        {"key": null, "value": list(everyone)}, {"key": "x", "value": list(seen)}]}]})


def scanner(*sources):
    """Sources that have sent the same to three parameters."""
    return packed({"monitor": [
        {"key": source, "value": [{"key": key, "value": ["x"]} for key in "abc"]} for source in sources]})


def central(*sources):
    return packed({"unifiedIndicators": {"trustedSources": [], "logger": {"url_param#q": {
        "totalSources": sources, "indicators": {"x": sources}, "types": {}}}}})


def state(key="url_param#q", **levels):
    return packed({"version": 1, "confidence_set": [], "confidence_levels": [
        {"key": key, "value": [{"key": name, "value": level} for name, level in levels.items()]}]})


def names(*wanted):
    """Exactly these of the names are in the state at the end."""
    def check(text):
        found = [name for name in ("x", "set1", "set2", "level1", "level2") if packed(name) in text]
        return found == list(wanted), found
    return check


def tests():
    own = f"T/A/{INDICATORS}/window_1_1/agent/data.data"

    s = Sequence("TestMissingFileDoesNotLoseTheWindow", "above 0").data("window_1_1", logger(THREE, THREE))
    s.fault(f"T/A/{INDICATORS}/window_1_1/agent2/data.data", "missing").sync("window_1_1")

    for kind in ("parameterName", "parametername", "url", ""):
        want = "above 0" if kind.lower() == "parametername" else 0
        Sequence("TestBenignParameter", want).data("window_1_1", logger(THREE, ["1"])).decide((kind, "q")).sync("window_1_1")

    Sequence("TestScannerIsNoSource", 0).data("window_1_1", logger(THREE, THREE)).scanners("window_1_1", scanner("1")).sync("window_1_1")

    for path in ("remote/state.data", "window_1_1/agent/data.data"):
        s = Sequence("TestBrokenScannerDataDoesNotStopLearning", "above 0").data("window_1_1", logger(THREE, THREE))
        s.put("T/A/ScannersDetector/" + path, "").sync("window_1_1")

    s = Sequence("TestStateStaysWhenAllFilesAreGone", "error", state="{}").put(SCANNERS, "{}")
    s.fault(own, "missing").fault("T/A/ScannersDetector/window_1_1/agent/data.data", "missing").sync("window_1_1")

    s = Sequence("TestScannerWindowsStayApart")
    for number, key in enumerate("ab"):
        s.data(f"window_1_{number}", logger(["1"], ["1"]))
        s.scanners(f"window_1_{number}", packed({"monitor": [{"key": "1", "value": [{"key": key, "value": ["x"]}]}]}))
        s.sync(f"window_1_{number}")

    parameter = ("parameterName", "q")
    for sources, scanning, decisions, want in (
            (THREE, THREE, [], 0), (THREE, THREE, [parameter], "above 0"), (["1"], ["1"], [parameter], 0),
            (THREE, THREE, [("source", source) for source in THREE], "above 0"), (["1"], ["1"], [("source", "1")], "above 0"),
            (["1", "2"], ["1", "2"], [("source", "1")], "above 0"), (["1", "2"], ["1"], [("source", "3")], 0),
            (["1"], ["2"], [("source", "1")], 25), (["1", "2"], ["2"], [("source", "1")], 25)):
        s = Sequence("TestDecisionsGoBeforeScannerDetection", want).data("window_1_1", logger(sources, sources))
        s.scanners("window_1_1", scanner(*scanning)).decide(*decisions).sync("window_1_1")

    for windows, want in (
            ("100_1 100_2 100_3", 25), ("100_1 100_2 100_4", 25), ("100_1 100_3 100_5", 25), ("100_9 100_11 101_1", 25),
            ("100_2 100_3 101_3", 25), ("100_1 100_3 101_3", 0), ("100_1 100_2 101_4", 0), ("100_1 100_2 100_4 100_6 100_8 100_10", 50)):
        s = Sequence("TestWindowsWithoutTraffic", want)
        for number, window in enumerate(windows.split()):
            s.window("window_" + window, str(number))

    def learn(test, want, windows, waiting=None):
        s = Sequence(test, want)
        if waiting:
            s.put(f"T/A/{INDICATORS}/{waiting}/msrv/carry-on.data", logger(["1", "2"], ["1", "2"]))
        for part in windows.split():
            window, sources = part.split(":")
            s.window("window_" + window, *sources.split(","))

    counted = "TestCarriedDataCountsOnce"
    for windows in ("1_1:1,2 1_2:3 1_4:4", "1_1:1,2 1_3:3 1_2:4", "1_3:1 1_1:2 1_4:3", "1_3:1,2 1_1:3 1_4:4", "1_1:1,2 other:4 1_3:3"):
        learn(counted, 25, windows)
    learn(counted, 0, "1_3:3", waiting="window_1_2")
    learn(counted, 25, "1_3:3", waiting="window_1_3")

    s = Sequence("TestWaitingDoesNotLowerTheLevel", 25).window("window_1_1", *THREE)
    for number in (2, 3, 4):
        s.data(f"window_1_{number}", logger(["1"], ["1"]).replace('"x"', '"y"')).sync(f"window_1_{number}")

    Sequence("TestSyncWithoutDataChangesNothing", 25).window("window_1_1", "1", "2").sync("window_1_2").window("window_1_3", "3")

    s = Sequence("TestScannersOnBenignParameterWait", "above 0").decide(parameter)
    for source in THREE:
        s.scanners("window_1_" + source, scanner(source))
    for source in THREE:
        s.window("window_1_" + source, source)

    s = Sequence("TestTypesAlsoSkipEmptyWindows", 25, kind=TYPES)
    for number, window in enumerate(("window_1_10", "window_2_0")):
        sources = [str(5 * number + i) for i in range(5)]
        s.data(window, logger(sources, sources, null="unknown")).sync(window)

    for kind in (INDICATORS, TYPES):
        s = Sequence("TestCarryOnGoesToTheNextWindowOfTheAgent", kind=kind)
        s.data("window_1_11", packed({"window_logger": [{"key": "url_param#q", "value": [
            {"key": key, "value": ["1"]} for key in ("", "unknown", "x")]}]})).sync("window_1_11")

    never = ("url#/.env", "url#/.env.production", "url#/.git/config", "url#/.git/logs/HEAD", "url#/.ssh/id_rsa", "url#/.svn",
             "body#/.env", "url#/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", "url#//.env", "url#/%2eenv", "url#/.%65nv",
             "url#/.ENV", "url#/a/../.git/config", "url#/%252eenv", "url#/%2essh/100%", "url#/.git\\config", "url#/..;/.env",
             "url#/.env;a=1", "body#/.env.#base64", "url#/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php/x")
    learned = ("url#/", "url#/.environment", "url#/.env.example", "url#/.git/HEAD", "url#/.git/info/refs", "url#/.sshkeys",
               "url#/.ssh/../login", "url#/login;/.env/x", "url#/.well-known/openid", "url#/user/project/src/branch/x/.env",
               "url#/user/project.git/config", "url#/wp-config.php", "url#/wp-login.php", "url#/%zz", "url_param#/.env", "url_param#.env",
               "header#x")
    before = packed({"version": 1, "confidence_set": [
        {"key": "url#/.env", "value": {"first": ["set1"], "second": 0}}, {"key": "url#/a", "value": {"first": ["set2"], "second": 0}}],
        "confidence_levels": [{"key": "url#/.git/config", "value": [{"key": "level1", "value": 81}]},
                              {"key": "url#/a", "value": [{"key": "level2", "value": 81}]}]})

    def path(key, want, state=NOTHING, decisions=(), start=None):
        s = Sequence("TestNeverLearnedPaths", want, state=state, start=start)
        s.data("window_1_1", logger(THREE, THREE, key=key)).decide(*decisions).sync("window_1_1")

    for key in never:
        path(key, "none")
    for key in learned:
        path(key, "above 0")
    path("url_param#q", names("x", "set2", "level2"), before)
    path("url#/.env", names("set2", "level2"), before)
    path("url#/.env", names("x", "set1", "set2", "level2"), before, [("parameterName", "/.env")])
    path("url#/.env", names("x", "set1", "set2", "level1", "level2"), before, start={"learn_all_paths": True})

    for kind in (INDICATORS, TYPES):
        one = logger(["1"], ["1"], key="body#/.env")
        s = Sequence("TestNeverLearnedPathsDoNotWait", "none", state='{"version":1,"last_window":13}', kind=kind)
        s.data("window_1_2", one).put(f"T/A/{kind}/window_1_2/msrv/carry-on.data", one).sync("window_1_2")

    other = packed({"window_logger": [{"key": "other", "value": [{"key": "", "value": ["z"]}, {"key": "y", "value": ["z"]}]}]})
    for sources, want in (({1200: "1", 1220: "2", 1240: "3"}, 0), ({1200: "1", 1212: "2", 1214: "3"}, 0),
                          ({1200: "1", 1206: "2", 1213: "3"}, 25), ({1200: "1", 1210: "1", 1211: "2", 1222: "3"}, 25)):
        s = Sequence("TestCarriedDataGetsTooOld", want)
        for number in range(1200, 1241):
            window = f"window_{number // 12}_{number % 12}"
            if number in sources:
                s.window(window, sources[number])
            else:
                s.data(window, other).sync(window)

    for damaged in ("", "{", '{"LastMonitors":[{"Monitor":{"9":{"a":{"x":true}}}},7]}'):
        s = Sequence("TestDamagedScannerStateIsReplaced", 0).put(SCANNERS, damaged)
        s.scanners("window_1_1", scanner("1")).window("window_1_1", *THREE)

    Sequence("TestUnreadableScannerStateIsKept").put(SCANNERS, "kept").fault(SCANNERS, "error").window("window_1_1", *THREE)

    second = "T/A/ScannersDetector/window_1_2/agent/data.data"
    for unreadable in (False, True):
        s = Sequence("TestKnownScannersStayOut", 0).scanners("window_1_1", scanner("1")).put(second, "").window("window_1_1", "1")
        if unreadable:
            s.fault(second, "error")
        s.window("window_1_2", *THREE)

    waiting = f"T/A/{INDICATORS}/window_1_2/msrv/carry-on.data"
    s = Sequence("TestUnreadableCarriedDataIsNotLost", 25).window("window_1_1", "1")
    s.fault(waiting, "error").window("window_1_2", "2").window("window_1_2", "2").window("window_1_3", "3")

    for damaged in ("", packed({"window_logger": [{"key": "url_param#q", "value": [{"key": "x", "value": ["8"]}, 7]}]})):
        s = Sequence("TestDamagedCarriedDataDoesNotStopLearning", 25).window("window_1_1", "1").put(waiting, damaged)
        s.window("window_1_2", "2", "3").window("window_1_3", "4")

    for text in (NOTHING, state(x=-1680)):
        s = Sequence("TestLevelIsNeverNegative", 25, state=text)
        for number in (1, 2, 3):
            window = f"window_1_{number}"
            s.data(window, logger(["1", "2", "3", "4"], ["1"])).scanners(window, scanner("1")).sync(window)
        s.window("window_1_4", "5", "6", "7")

    for sources, scanning, want in ((["1"], [], 75), (["1", "2"], [], 75), (THREE, [], 60), (THREE, ["1"], 75)):
        s = Sequence("TestOnlyEnoughSourcesLowerTheLevel", want, state=state(x=75))
        s.data("window_1_1", packed({"window_logger": [{"key": "url_param#q", "value": [{"key": "", "value": sources}]}]}))
        if scanning:
            s.scanners("window_1_1", scanner(*scanning))
        s.sync("window_1_1")

    everything = "CentralizedData"
    for empty in ("{}", '{"unifiedIndicators":null}'):
        s = Sequence("TestCentralDataWithoutContent", 25).put(f"T/A/{everything}/window_1_1/agent1/data.data", empty)
        s.put(f"T/A/{everything}/window_1_1/agent2/data.data", central(*THREE)).sync("window_1_1", everything)

    s = Sequence("TestCentralDataIsCarriedOn", 25)
    for source in THREE:
        s.put(f"T/A/{everything}/window_1_{source}/agent/data.data", central(source)).sync("window_1_" + source, everything)

    for unreadable in (False, True):
        s = Sequence("TestCentralDataWithoutScannerState", 25).put(SCANNERS, "")
        s.put(f"T/A/{everything}/window_1_1/agent/data.data", central(*THREE))
        if unreadable:
            s.fault(SCANNERS, "error")
        s.sync("window_1_1", everything)

    Sequence("TestVeryLateWindowStaysAlone", 25).window("window_101_8", "1", "2").window("window_100_0", "3").window("window_101_9", "4")


def level(value):
    """The first level of x, and None without one"""
    levels = [part["value"] for key in value["confidence_levels"] or [] for part in key["value"] or [] if part["key"] == "x"]
    return levels[0] if levels else None


def check(path):
    """Every order of Go has to give the wanted level."""
    states, errors, wrong = {}, {}, 0
    with open(path, encoding="utf-8") as lines:
        for line in map(json.loads, lines):
            for answer in line["answers"]:
                errors[line["id"]] = answer["error"] != ""
                for name, _, value in answer["written"]:
                    if name == sequences[line["id"] - 1][3]:
                        states.setdefault(line["id"], {})[line["step"]] = value
    for number, (test, _, want, _) in enumerate(sequences, 1):
        value = max(states.get(number, {0: None}).items())[1]
        found = level(value) if value else None
        if want is None:
            good = True
        elif want == "error":
            good = errors[number] and value is None
        elif want == "none":
            good = found is None
        elif callable(want):
            good, found = want(json.dumps(value))
        elif want == "above 0":
            good = found is not None and found > 0
        else:
            good = (found or 0) == want
        if not good:
            wrong += 1
            print(f"sequence {number}, {test}: {found}")
    print(f"{len({test for test, *_ in sequences})} tests of Go, {len(sequences)} sequences, {wrong} with another result")
    return wrong == 0


tests()
if sys.argv[1:2] == ["check"]:
    sys.exit(0 if check(sys.argv[2]) else 1)
for number, (_, steps, *_) in enumerate(sequences, 1):
    for place, step in enumerate(steps):
        print(packed({"id": number, "step": place, **step}))
