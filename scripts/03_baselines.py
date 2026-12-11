"""Step 3. How far do simple rules get, with no model at all?

On the test set: always "benign", the alert's own severity, a lookup by rule number, and a keyword
list. On the whole data set: the same rule lookup on the natural mix of alerts, to show why this
test does not use it. Writes results/baselines.json and results/answers/test/baseline/*.jsonl.
"""

import collections
import csv
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from alertbench.score import confusion, intervals, rates  # noqa: E402

DEV = "russellmitchell"
# All of them show up in the development network: scanner names, the web shell, DNS tunnel names.
KEYWORDS = re.compile(r"nmap|wpscan|MSIE 6\.0|wp_meta=|/uploads/\S+\.php|3x\d-\.|/etc/shadow", re.I)


def load(split):
    return [json.loads(x) for x in (ROOT / f"data/bench/{split}.jsonl").open()]


def majority(counts):
    return {k: ("attack" if c["attack"] > c["benign"] else "benign") for k, c in counts.items()}


def natural(label_of):
    """Rule lookup learned on one network, scored on every alert of the other seven."""
    learn, score = collections.defaultdict(collections.Counter), collections.Counter()
    rows = list(csv.DictReader((ROOT / "data/derived/census.csv").open()))
    for r in rows:
        if r["network"] == DEV and (y := label_of(r)):
            learn[r["rule"]][y] += int(r["alerts"])
    look = majority(learn)
    for r in rows:
        if r["network"] != DEV and (y := label_of(r)):
            v = look.get(r["rule"], "benign")
            score[{("attack", "attack"): "tp", ("benign", "attack"): "fp", ("attack", "benign"): "fn",
                   ("benign", "benign"): "tn"}[y, v]] += int(r["alerts"])
    return look, {**score, **rates(score), "alerts": sum(score.values())}


def main():
    dev, test = load("dev"), load("test")
    labels = [r["label"] for r in test]
    look, by_content = natural(lambda r: r["label"] if r["label"] != "unclear" else None)
    _, by_time = natural(lambda r: "attack" if r["time"] == "inside" else "benign")

    def f1(rows, verdicts):
        return rates(confusion([r["label"] for r in rows], verdicts))["f1"]

    level = lambda r: r["alert"].get("severity_level") or 0  # noqa: E731  (AMiner gives no severity)
    cut = max(range(1, 16), key=lambda c: f1(dev, ["attack" if level(r) >= c else "benign" for r in dev]))
    best = collections.defaultdict(collections.Counter)
    for r in test:
        best[r["rule"]][r["label"]] += 1
    best = majority(best)
    methods = {
        "always_benign": ("Always say benign", lambda r: "benign"),
        "severity": (f"Severity level {cut} or higher is an attack", lambda r: "attack" if level(r) >= cut else "benign"),
        "rule_lookup": (f"Rule lookup learned on the {DEV} network", lambda r: look.get(r["rule"], "benign")),
        "best_rule_lookup": ("Best rule lookup possible, fitted on the test answers", lambda r: best[r["rule"]]),
        "keywords": ("Seven keywords seen in the development network",
                     lambda r: "attack" if KEYWORDS.search(r["alert"]["log"]) else "benign"),
    }
    out = {"test_set": {}, "natural_mix": {"labels_by_content": by_content, "labels_by_time_window": by_time}}
    (ROOT / "results/answers/test/baseline").mkdir(parents=True, exist_ok=True)
    for k, (name, f) in methods.items():
        v = [f(r) for r in test]
        c = confusion(labels, v)
        out["test_set"][k] = {"name": name, **c, **rates(c), "ci95": intervals(labels, v)}
        (ROOT / f"results/answers/test/baseline/{k}.jsonl").write_text(
            "".join(json.dumps({"id": r["id"], "verdict": x}) + "\n" for r, x in zip(test, v)))
        print(f"{name:58} F1 {rates(c)['f1']:.3f}  missed {rates(c)['attacks_missed']:.0%}  false alarms {rates(c)['false_alarms']:.0%}")
    for k, v in out["natural_mix"].items():
        print(f"rule lookup on all {v['alerts']:,} alerts, {k}: F1 {v['f1']:.4f}")
    (ROOT / "results/baselines.json").write_text(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
