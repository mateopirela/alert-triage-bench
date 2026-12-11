"""Step 2. Label every alert, draw the development and test sets, and write the search index.

Writes data/bench/{dev,test}.jsonl, data/derived/census.csv (how often each rule fired, by label and
by time) and data/raw/index.sqlite (for agent mode, not in git). The draw is seeded: a second run
gives the same files.
"""

import collections
import csv
import json
import multiprocessing as mp
import random
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from alertbench.context import add_to_index, create_index, nearby, view  # noqa: E402
from alertbench.labels import Labeler  # noqa: E402
from alertbench.normalize import NETWORKS, read_network  # noqa: E402

RAW, BENCH, DERIVED = ROOT / "data/raw", ROOT / "data/bench", ROOT / "data/derived"
DEV = "russellmitchell"
SEED = 20261210
N_BENIGN = {"dev": 67, "test": 203}
# attacks wanted from each network, by kind
QUOTA = {"web_scan": 3, "web_scan_error_log": 2, "service_probe": 2, "dns_scan": 1, "webshell_command": 1,
         "privilege_escalation": 3, "dns_theft": 2, "theft_service_stopped": 1, "password_cracking_cpu": 1}
DEV_FACTOR = 2.4
# Rules that sound alarming but fired on harmless traffic: they test for false alarms.
ALARMING = {"wazuh:9751", "wazuh:5551", "suricata:2001569", "suricata:2016778", "suricata:2025109", "suricata:2025105",
            "suricata:2029706", "suricata:2029707", "suricata:2029709", "suricata:2027757", "suricata:2027758",
            "suricata:2014169", "suricata:2016149", "suricata:2016150", "aminer:8", "aminer:9", "aminer:10"}


def template(a: dict) -> str:
    """The log line without its variable parts, so that copies of one event count once."""
    s = re.sub(r"\d+", "#", a["log"])
    s = re.sub(r"[A-Za-z0-9+/*=_-]{20,}", "~", s)
    s = re.sub(r"(GET|HEAD|POST|PROPFIND|PUT) \S+", r"\1 ~", s)
    return re.sub(r"/var/www/\S+", "~", s)[:160]


def steps_of(network: str) -> list[tuple[str, float, float]]:
    with (RAW / "labels.csv").open() as f:
        return [(r["attack"], float(r["start"]), float(r["end"])) for r in csv.DictReader(f) if r["scenario"] == network]


def candidates(network: str):
    """Label one network and keep a small, varied pool per rule, each with its nearby alerts."""
    rng = random.Random(f"{SEED}:{network}")
    alerts = read_network(RAW / "ait_ads.zip", network)
    lab = Labeler(alerts, steps_of(network))
    census, pool, seen = collections.Counter(), collections.defaultdict(list), set()
    labels = [lab.label(a) for a in alerts]
    for a, l in zip(alerts, labels):
        census[(network, a["rule"], a["description"] if a["detector"] == "aminer" else a["signature"] or a["description"],
                l[0] if l else "unclear", l[1] if l else "", "inside" if lab.step(a["ts"]) else "outside")] += 1
    order = [i for i, l in enumerate(labels) if l]
    rng.shuffle(order)
    times = [a["ts"] for a in alerts]
    for i in order:
        a, (label, reason) = alerts[i], labels[i]
        k = (label, reason, a["rule"])
        if len(pool[k]) >= 12 or a["log"] in seen or (k, template(a)) in seen:
            continue
        seen |= {a["log"], (k, template(a))}
        pool[k].append({"network": network, "label": label, "reason": reason, "rule": a["rule"], "ref": a["ref"],
                        "alert": view(a), "nearby": nearby(alerts, times, a)})
    add_to_index(RAW / "index.sqlite", network, alerts)
    return network, census, [r for rows in pool.values() for r in rows]


def draw(rows: list[dict], split: str, rng: random.Random) -> list[dict]:
    """Attacks by quota, then benign alerts so that no rule has more attacks than benign alerts."""
    rows = sorted(rows, key=lambda r: r["ref"])
    rng.shuffle(rows)
    benign = collections.defaultdict(list)
    for r in rows:
        if r["label"] == "benign":
            benign[r["rule"]].append(r)
    nets, used, attacks, logs = sorted({r["network"] for r in rows}), collections.Counter(), [], set()
    factor = DEV_FACTOR if split == "dev" else 1
    for reason, q in QUOTA.items():
        for n in nets:
            pool = [r for r in rows if r["label"] == "attack" and r["reason"] == reason and r["network"] == n]
            got, per_rule = 0, collections.Counter()
            while got < round(q * factor):
                ok = [r for r in pool if used[r["rule"]] < len(benign[r["rule"]]) and r["alert"]["log"] not in logs]
                if not ok:
                    break
                r = min(ok, key=lambda x: per_rule[x["rule"]])  # spread over rules
                attacks.append(r)
                logs.add(r["alert"]["log"])
                used[r["rule"]] += 1
                per_rule[r["rule"]] += 1
                got += 1
    chosen, want = [], N_BENIGN[split]

    def take(pool, n):
        for r in pool:
            if n <= 0 or len(chosen) >= want:
                return
            if r not in chosen:
                chosen.append(r)
                n -= 1

    for rule, n in sorted(used.items()):
        take(sorted(benign[rule], key=lambda r: r["reason"] != "outside_attack_steps"), n)
    every = [r for rs in benign.values() for r in rs]
    rng.shuffle(every)
    during = [r for r in every if r["reason"] != "outside_attack_steps"]
    take([r for r in during if r["rule"] == "wazuh:52507"], 4)  # antivirus updates are too easy to take many
    take([r for r in during if r["rule"] != "wazuh:52507"], round(want * 0.25))
    take([r for r in every if r["rule"] in ALARMING], round(want * 0.15))
    take([r for r in every if r["rule"] in used], want)
    take([r for r in every if r["rule"] != "wazuh:52507"], want)
    out = attacks + chosen
    rng.shuffle(out)
    return [{"id": f"{split}-{i:03d}", **r} for i, r in enumerate(out, 1)]


def main() -> None:
    for d in (BENCH, DERIVED):
        d.mkdir(parents=True, exist_ok=True)
    create_index(RAW / "index.sqlite")
    census, rows = collections.Counter(), []
    with mp.Pool(min(3, mp.cpu_count())) as pool:
        for network, c, r in pool.imap_unordered(candidates, NETWORKS, chunksize=1):
            print(f"{network}: {sum(c.values()):,} alerts, {len(r)} candidates", flush=True)
            census += c
            rows += r
    with (DERIVED / "census.csv").open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["network", "rule", "name", "label", "reason", "time", "alerts"])
        w.writerows([*k, n] for k, n in sorted(census.items()))
    rng = random.Random(SEED)
    for split in ("dev", "test"):
        out = draw([r for r in rows if (r["network"] == DEV) == (split == "dev")], split, rng)
        with (BENCH / f"{split}.jsonl").open("w") as f:
            f.writelines(json.dumps(r, ensure_ascii=False) + "\n" for r in out)
        print(split, len(out), collections.Counter(r["label"] for r in out))
        print("  attacks:", dict(collections.Counter(r["reason"] for r in out if r["label"] == "attack")))
        print("  benign: ", dict(collections.Counter(r["reason"] for r in out if r["label"] == "benign")))


if __name__ == "__main__":
    main()
