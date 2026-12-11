"""Write docs/REVIEW.md: 20 test alerts with their evidence and no label, for a person to judge.

The answers are in data/bench/test.jsonl, so a reviewer should not look there first.
"""

import json
import random
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
rows = {r["id"]: r for r in map(json.loads, (ROOT / "data/bench/test.jsonl").open())}
checked = [x.split(",")[0] for x in (ROOT / "data/bench/label_check.csv").read_text().splitlines()[1:]]
rng = random.Random(5)
attacks = [i for i in checked if rows[i]["label"] == "attack"]
benign = [i for i in checked if rows[i]["label"] == "benign"]
pick = rng.sample(attacks, rng.randint(7, 12))
pick += rng.sample(benign, 20 - len(pick))
rng.shuffle(pick)


def cell(s, n):
    s = str(s).replace("\n", " ").replace("|", "\\|")
    return s if len(s) <= n else s[:n] + "..."


out = ["# Twenty alerts for a person to judge", "",
       "The labels of this benchmark were written and checked by an AI, and no security analyst has reviewed them.",
       "This page is for one to start. For each alert decide whether an attacker caused it (**attack**) or",
       "ordinary activity did (**benign**), and write down anything that makes you unsure.", "",
       "Please judge before looking at `data/bench/test.jsonl`, which has the labels. Then open an issue with your",
       "20 answers, for example `test-041: benign, not sure`. Disagreements are the useful part.", "",
       "The companies are simulated. In each one the attacker came in through the company VPN, whose address",
       "normal staff also use.", ""]
for n, i in enumerate(pick, 1):
    r = rows[i]
    a = r["alert"]
    out += [f"## {n}. {i}", "", f"- **Time:** {a['time']} UTC", f"- **Detector and rule:** {a['detector']}, {a['rule']}: {a['description']}"]
    if a.get("signature"):
        out.append(f"- **Signature:** {a['signature']}")
    if a.get("severity_level"):
        out.append(f"- **Severity level:** {a['severity_level']} (Wazuh scale, 0 to 15)")
    where = " ".join(x for x in (a.get("host_ip"), f"({a['hostname']})" if a.get("hostname") else None) if x)
    out += [f"- **Host:** {where}, file `{a.get('log_file', '')}`", "", "```", a["log"], "```", "",
            "Other alerts from 10 minutes before to 5 minutes after:", "",
            "| Times | Rule | Host | First to last | Example |", "|---|---|---|---|---|"]
    for g in r["nearby"][:10]:
        out.append(f"| {g['count']} | {cell(g['description'] + (': ' + g['signature'] if g.get('signature') else ''), 90)} | {g['host_ip']} "
                   f"| {g['first'][11:]} to {g['last'][11:]} | `{cell(g['example_log'].replace('`', ' '), 150)}` |")
    out += ["", "Your verdict: ______  Why: ______", ""]
(ROOT / "docs/REVIEW.md").write_text("\n".join(out))
print("docs/REVIEW.md:", len(pick), "alerts")
