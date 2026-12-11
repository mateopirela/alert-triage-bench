"""Step 5. Turn the saved answers into results/summary.json and results/tables.md."""

import collections
import json
import statistics
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from alertbench.score import confusion, intervals, mcnemar, rates, usd  # noqa: E402

KINDS = {  # attack kinds in plain words, in the order the attack happened
    "web_scan": "Scan seen in the web server log", "web_scan_error_log": "Scan seen in the web error log",
    "service_probe": "Port and service probe", "dns_scan": "DNS name guessing", "webshell_command": "Command through a web shell",
    "password_cracking_cpu": "CPU spike from password cracking", "privilege_escalation": "Attacker becomes another user or root",
    "dns_theft": "Files stolen through DNS", "theft_service_stopped": "Theft program stopped"}
# Two known weaknesses of the test set, measured by leaving those alerts out.
SUBSETS = {
    "all": ("All alerts", lambda r: True),
    "no_headless": ("Without ordinary traffic from HeadlessChrome (the simulated staff use it, real staff do not)",
                    lambda r: not (r["label"] == "benign" and "HeadlessChrome" in r["alert"]["log"])),
    "no_hidden": ("Without CPU spikes and the stopped theft program (one alert says almost nothing)",
                  lambda r: r["reason"] not in ("password_cracking_cpu", "theft_service_stopped")),
}
BENIGN = {"outside_attack_steps": "Ordinary, away from the attack steps", "during": "Ordinary, during an attack step"}


def pct(x):
    return "<1%" if 0 < x < 0.01 else f"{x:.0%}"


def load(path):
    return [json.loads(x) for x in path.open()]


def main():
    models = json.loads((ROOT / "models.json").read_text())
    base = json.loads((ROOT / "results/baselines.json").read_text())
    test = load(ROOT / "data/bench/test.jsonl")
    labels, out, verdicts = [r["label"] for r in test], [], {}
    for mode in ("single", "agent"):
        for key, m in models.items():
            p = ROOT / f"results/answers/test/{mode}/{key}.jsonl"
            if not p.exists():
                continue
            by = {a["id"]: a for a in load(p)}
            if set(by) != {r["id"] for r in test}:
                print(f"skipped, incomplete: {mode}/{key} ({len(by)} of {len(test)})")
                continue
            ans = [by[r["id"]] for r in test]
            v = verdicts[mode, key] = [a["verdict"] for a in ans]
            c, groups = confusion(labels, v), collections.defaultdict(list)
            nets = collections.defaultdict(lambda: ([], []))
            for r, x in zip(test, v):
                groups["during" if r["reason"].startswith("during") else r["reason"]].append(x == r["label"])
                nets[r["network"]][0].append(r["label"])
                nets[r["network"]][1].append(x)
            n = len(ans)
            subsets = {}
            for k, (_, keep) in SUBSETS.items():
                idx = [i for i, r in enumerate(test) if keep(r)]
                subsets[k] = {"alerts": len(idx), "f1": rates(confusion([labels[i] for i in idx], [v[i] for i in idx]))["f1"]}
            out.append({"model": key, "name": m["name"], "open": m["open"], "size": m["size"], "mode": mode, **c, **rates(c),
                        "ci95": intervals(labels, v), "usd_per_1000": sum(usd(a, m["price"]) for a in ans) / n * 1000,
                        "tokens_in": sum(a["input"] + a["cache_write"] + a["cache_read"] for a in ans) / n,
                        "tokens_out": sum(a["output"] for a in ans) / n,
                        "seconds_median": statistics.median(a["model_s"] for a in ans),
                        "searches": sum(len(a.get("searches", [])) for a in ans) / n,
                        "cut_off": sum(a["stop"] in ("max_tokens", "length") for a in ans),
                        "refused": sum(a["stop"] in ("refusal", "content_filtered", "guardrail_intervened") for a in ans),
                        "repaired": sum(a["repaired"] for a in ans),
                        "f1_without_refused": rates(confusion(*zip(*[(y, x) for y, x, a in zip(labels, v, ans) if x is not None])))["f1"],
                        "right_by_kind": {k: sum(x) / len(x) for k, x in sorted(groups.items())},
                        "f1_by_subset": subsets,
                        "f1_by_network": {k: rates(confusion(*x))["f1"] for k, x in sorted(nets.items())}})
    out.sort(key=lambda r: -r["f1"])
    best = out[0]
    for r in out:
        r["p_vs_best"] = mcnemar(labels, verdicts[r["mode"], r["model"]], verdicts[best["mode"], best["model"]])
    kinds = dict(collections.Counter("during" if r["reason"].startswith("during") else r["reason"] for r in test))
    (ROOT / "results/summary.json").write_text(json.dumps(
        {"alerts": len(test), "attacks": labels.count("attack"), "benign": labels.count("benign"), "kinds": kinds,
         "networks": dict(sorted(collections.Counter(r["network"] for r in test).items())), "results": out}, indent=1))

    def row(r):
        ci = r["ci95"]["f1"]
        return (f"| {r['name']} | {r['size'] or 'not published'} | {'search' if r['mode'] == 'agent' else 'one question'} "
                f"| **{r['f1']:.2f}** ({ci[0]:.2f} to {ci[1]:.2f}) | {pct(r['attacks_missed'])} | {pct(r['false_alarms'])} "
                f"| ${r['usd_per_1000']:.2f} | {r['seconds_median']:.1f} |")

    t = ["# Result tables", "", "Made by `scripts/05_score.py` from the saved answers. Do not edit by hand.", "",
         "## All models", "", "| Model | Size | Mode | F1 (95% interval) | Attacks missed | False alarms | Cost per 1,000 alerts | Seconds per alert |",
         "|---|---|---|---|---|---|---|---|", *map(row, out), "", "## No model at all", "",
         "| Method | F1 | Attacks missed | False alarms |", "|---|---|---|---|"]
    t += [f"| {b['name']} | {b['f1']:.2f} | {b['attacks_missed']:.0%} | {b['false_alarms']:.0%} |" for b in base["test_set"].values()]
    t += ["", "## Share of alerts judged right, by kind", "",
          "| Kind of alert | Alerts | " + " | ".join(f"{r['name']}, {'search' if r['mode'] == 'agent' else 'one question'}" for r in out) + " |",
          "|---|---|" + "---|" * len(out)]
    for k, name in {**KINDS, **BENIGN}.items():
        t.append(f"| {name} | {kinds[k]} | " + " | ".join(f"{r['right_by_kind'][k]:.0%}" for r in out) + " |")
    t += ["", "## F1 on each test network", "", "| Model | Mode | " + " | ".join(out[0]["f1_by_network"]) + " |",
          "|---|---|" + "---|" * len(out[0]["f1_by_network"])]
    t += [f"| {r['name']} | {'search' if r['mode'] == 'agent' else 'one question'} | "
          + " | ".join(f"{x:.2f}" for x in r["f1_by_network"].values()) + " |" for r in out]
    t += ["", "## F1 when the two known weak spots are left out", "",
          "| Model | Mode | " + " | ".join(f"{n} ({out[0]['f1_by_subset'][k]['alerts']})" for k, (n, _) in SUBSETS.items()) + " |",
          "|---|---|" + "---|" * len(SUBSETS)]
    t += [f"| {r['name']} | {'search' if r['mode'] == 'agent' else 'one question'} | "
          + " | ".join(f"{x['f1']:.2f}" for x in r["f1_by_subset"].values()) + " |" for r in out]
    t += ["", "## Tokens, searches and failed answers", "",
          "| Model | Mode | Tokens in | Tokens out | Searches per alert | No verdict (counted as wrong) | of these, refused | F1 over alerts with a verdict | Cut off | Asked to repeat the JSON | p against the best |",
          "|---|---|---|---|---|---|---|---|---|---|---|"]
    t += [f"| {r['name']} | {'search' if r['mode'] == 'agent' else 'one question'} | {r['tokens_in']:,.0f} | {r['tokens_out']:,.0f} "
          f"| {r['searches']:.1f} | {r['no_verdict']} | {r['refused']} | {r['f1_without_refused']:.2f} | {r['cut_off']} | {r['repaired']} | {r['p_vs_best']:.3f} |" for r in out]
    (ROOT / "results/tables.md").write_text("\n".join(t) + "\n")
    write_readme(out, base)
    print("\n".join(t[6:6 + 2 + len(out)]))


def write_readme(out, base):
    """The table in the README, between its two markers."""
    get = {(r["model"], r["mode"]): r for r in out}
    t = ["| Model | Open weights | F1, one question | Attacks missed | False alarms | Cost per 1,000 alerts | F1 if it can search first | Cost with search |",
         "|---|---|---|---|---|---|---|---|"]
    for r in (r for r in out if r["mode"] == "single"):
        a, ci = get.get((r["model"], "agent")), r["ci95"]["f1"]
        t.append(f"| {r['name']} | {'yes, ' + r['size'] if r['open'] else 'no'} | **{r['f1']:.2f}** ({ci[0]:.2f} to {ci[1]:.2f}) "
                 f"| {pct(r['attacks_missed'])} | {pct(r['false_alarms'])} | ${r['usd_per_1000']:.2f} | "
                 + (f"{a['f1']:.2f} | ${a['usd_per_1000']:.2f} |" if a else "not run | |"))
    for k, name in (("keywords", "*No model: seven keywords*"), ("rule_lookup", "*No model: rule number lookup*")):
        b = base["test_set"][k]
        t.append(f"| {name} | | {b['f1']:.2f} | {b['attacks_missed']:.0%} | {b['false_alarms']:.0%} | | | |")
    p = ROOT / "README.md"
    start, end = "<!-- results table, written by scripts/05_score.py -->", "<!-- end of results table -->"
    s = p.read_text() if p.exists() else ""
    if start in s and end in s:
        p.write_text(s[: s.index(start) + len(start)] + "\n" + "\n".join(t) + "\n" + s[s.index(end):])


if __name__ == "__main__":
    main()
