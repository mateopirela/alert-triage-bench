#!/usr/bin/env python3
"""Compare this run with the published results. Prints one line per check, all should read PASS.

    python tests/check_results.py
    python tests/check_results.py --accept    # after adding a model: store the new numbers as expected
"""

import csv
import hashlib
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXPECTED = ROOT / "tests/expected.json"
results = []


def load(p):
    return json.loads((ROOT / p).read_text())


def lines(p):
    return [json.loads(x) for x in (ROOT / p).open()]


def check(step, what, value, ok, expect):
    results.append((bool(ok), step, what, str(value), str(expect)))


def sha(p):
    return hashlib.sha256((ROOT / p).read_bytes()).hexdigest()[:16]


def current():
    s, b = load("results/summary.json"), load("results/baselines.json")
    keep = ("f1", "attacks_missed", "false_alarms", "usd_per_1000", "no_verdict", "cut_off", "refused")
    return {"test_set": {p: sha(f"data/bench/{p}.jsonl") for p in ("dev", "test")},
            "models": {f"{r['model']} {r['mode']}": {k: round(r[k], 6) for k in keep} for r in s["results"]},
            "baselines": {k: round(v["f1"], 6) for k, v in b["test_set"].items()},
            "natural_mix": {k: round(v["f1"], 6) for k, v in b["natural_mix"].items()}}


def main():
    now = current()
    if "--accept" in sys.argv:
        EXPECTED.write_text(json.dumps(now, indent=1) + "\n")
        print("stored", EXPECTED.relative_to(ROOT))
        return 0
    want, test, s = load("tests/expected.json"), lines("data/bench/test.jsonl"), load("results/summary.json")

    # the test set
    for p in ("dev", "test"):
        check("test set", f"{p}.jsonl is the published file", now["test_set"][p], now["test_set"][p] == want["test_set"][p], want["test_set"][p])
    labels = [r["label"] for r in test]
    check("test set", "attacks and benign alerts", f"{labels.count('attack')} and {labels.count('benign')}",
          (labels.count("attack"), labels.count("benign")) == (101, 203), "101 and 203")
    with (ROOT / "data/bench/label_check.csv").open() as f:
        lc, by = list(csv.DictReader(f)), {r["id"]: r["label"] for r in test}
    agree = sum(r["second_reading"] == by[r["id"]] for r in lc)
    check("test set", "labels confirmed by a second reading", f"{agree} of {len(lc)}", agree >= 95 and len(lc) == 100, ">= 95 of 100")

    # no model
    for k, v in want["natural_mix"].items():
        check("no model", f"rule lookup on every alert, {k.replace('_', ' ')}, F1", now["natural_mix"][k], abs(now["natural_mix"][k] - v) < 1e-5, v)
    for k, v in want["baselines"].items():
        check("no model", f"{k.replace('_', ' ')}, F1 on the test set", now["baselines"][k], abs(now["baselines"][k] - v) < 1e-5, v)

    # the models
    check("models", "same models and modes", len(now["models"]), set(now["models"]) == set(want["models"]), len(want["models"]))
    ids = {r["id"] for r in test}
    for name, v in want["models"].items():
        m = now["models"].get(name)
        if not m:
            check("models", name, "missing", False, "present")
            continue
        key, mode = name.split()
        ans = lines(f"results/answers/test/{mode}/{key}.jsonl")
        check("models", f"{name}: every alert answered once", len(ans), len(ans) == len(ids) and {a["id"] for a in ans} == ids, len(ids))
        check("models", f"{name}: F1", f"{m['f1']:.4f}", abs(m["f1"] - v["f1"]) < 1e-5, f"{v['f1']:.4f}")
        check("models", f"{name}: USD per 1,000 alerts", f"{m['usd_per_1000']:.4f}", abs(m["usd_per_1000"] - v["usd_per_1000"]) < 1e-5, f"{v['usd_per_1000']:.4f}")
    look = now["baselines"]["rule_lookup"]
    worst = min(s["results"], key=lambda r: r["f1"])
    check("models", "the weakest model beats the rule lookup", f"{worst['f1']:.3f} vs {look:.3f}", worst["f1"] > look, "yes")

    # README and figures
    readme = (ROOT / "README.md").read_text()
    for r in s["results"]:
        if r["mode"] == "single":
            row = next((x for x in readme.splitlines() if x.startswith(f"| {r['name']} |")), "")
            check("README", f"{r['name']}: table shows F1 and cost", f"{r['f1']:.2f}, ${r['usd_per_1000']:.2f}",
                  f"{r['f1']:.2f}" in row and f"${r['usd_per_1000']:.2f}" in row, "in the table")
    for f in ("scores", "one_question_or_search", "by_kind"):
        p = ROOT / f"figures/{f}.png"
        size = struct.unpack(">II", p.read_bytes()[16:24]) if p.exists() else (0, 0)
        check("figures", f"{f}.png", f"{size[0]} x {size[1]}", min(size) > 500, "drawn")

    for ok, step, what, value, expect in results:
        print(f"{'PASS' if ok else 'FAIL'}  {step:9} {what:72} {value:>18}   expected {expect}")
    bad = sum(not r[0] for r in results)
    print(f"\n{len(results) - bad} of {len(results)} checks passed")
    return bad > 0


if __name__ == "__main__":
    sys.exit(main())
