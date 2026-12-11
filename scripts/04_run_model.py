"""Step 4. Ask one model about every alert. Costs money. Saves results/answers/<split>/<mode>/<model>.jsonl

    python scripts/04_run_model.py --model gpt-oss-20b --mode single
    python scripts/04_run_model.py --model claude-haiku-5-5 --mode agent

Models are listed in models.json. Agent mode needs data/raw/index.sqlite (scripts 01 and 02).
"""

import argparse
import json
import os
import sqlite3
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from alertbench import models  # noqa: E402
from alertbench.context import search  # noqa: E402
from alertbench.run import run  # noqa: E402
from alertbench.score import confusion, rates, usd  # noqa: E402


def searcher():
    """Local index, or ALERTBENCH_SEARCH_URL (and ALERTBENCH_SEARCH_TOKEN) if the index is served by scripts/search_server.py elsewhere."""
    url = os.environ.get("ALERTBENCH_SEARCH_URL")
    if url:
        def remote(row, q):
            body = json.dumps({"network": row["network"], "ref": row["ref"], "query": q}).encode()
            token = os.environ.get("ALERTBENCH_SEARCH_TOKEN", "")
            req = urllib.request.Request(url, body, {"Content-Type": "application/json", "Authorization": f"Bearer {token}",
                                                     "User-Agent": "alertbench"})
            return models.with_backoff(lambda: json.load(urllib.request.urlopen(req, timeout=120)))
        return remote
    path = ROOT / "data/raw/index.sqlite"
    if not path.exists():
        sys.exit("agent mode needs the search index: run scripts/01_download.py and scripts/02_build_test_set.py")

    def local(row, q):
        con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        try:
            return search(con, row["network"], row["ref"], **q)
        finally:
            con.close()
    return local


def build(name: str, mode: str):
    m = json.loads((ROOT / "models.json").read_text())[name]
    if m["backend"] == "bedrock":
        return models.Bedrock(m["id"]), m
    if m["backend"] == "anthropic":
        return models.Anthropic(m["id"], cache=mode == "agent"), m
    return models.OpenAI(m["id"], m.get("base_url")), m


def main(build=build):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--model", required=True)
    p.add_argument("--mode", choices=["single", "agent"], default="single")
    p.add_argument("--split", choices=["dev", "test"], default="test")
    p.add_argument("--limit", type=int, default=0)
    p.add_argument("--workers", type=int, default=8)
    p.add_argument("--out", default="results/answers")
    a = p.parse_args()
    rows = [json.loads(x) for x in (ROOT / f"data/bench/{a.split}.jsonl").open()]
    rows = rows[: a.limit] if a.limit else rows
    model, info = build(a.model, a.mode)
    answers = run(model, rows, a.mode, ROOT / a.out / a.split / a.mode / f"{a.model}.jsonl", a.workers,
                  searcher() if a.mode == "agent" else None)
    by = {r["id"]: r["label"] for r in rows}
    c = confusion([by[x["id"]] for x in answers], [x["verdict"] for x in answers])
    cost = sum(usd(x, info["price"]) for x in answers)
    n = max(1, len(answers))
    print(json.dumps({"model": a.model, "mode": a.mode, "split": a.split, "answered": len(answers), "of": len(rows), **c,
                      **{k: round(v, 3) for k, v in rates(c).items()}, "usd": round(cost, 4),
                      "usd_per_1000": round(cost / n * 1000, 3), "repaired": sum(x["repaired"] for x in answers),
                      "cut_off": sum(x["stop"] in ("max_tokens", "length") for x in answers),
                      "in": sum(x["input"] + x["cache_read"] + x["cache_write"] for x in answers) // n,
                      "out": sum(x["output"] for x in answers) // n,
                      "searches": round(sum(len(x.get("searches", [])) for x in answers) / n, 1),
                      "sec": round(sum(x["model_s"] for x in answers) / n, 1)}))


if __name__ == "__main__":
    main()
