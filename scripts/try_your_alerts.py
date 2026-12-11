"""Run the same test on your own labeled alerts. Nothing leaves your machine except the calls to the
endpoint you choose, and with a local server there are none.

One JSON object per line:

    {"alert": {"rule": "...", "description": "...", "log": "..."}, "label": "attack"}
    {"alert": {...}, "label": "benign", "nearby": [{"description": "...", "count": 4}, ...]}

`alert` can have any fields, they are shown to the model as they are. `label` is "attack" or "benign".
`nearby` (other alerts around that time) and `id` are optional.

    # a model on your own computer, for example with Ollama, vLLM or llama.cpp
    python scripts/try_your_alerts.py my_alerts.jsonl --base-url http://localhost:11434/v1 --model qwen3.5:9b

    # any OpenAI-compatible service (the key is read from OPENAI_API_KEY, or the variable in --key-env)
    python scripts/try_your_alerts.py my_alerts.jsonl --base-url https://... --model ... --price-in 0.15 --price-out 0.60

    # Claude (ANTHROPIC_API_KEY, or `ant auth login`)
    python scripts/try_your_alerts.py my_alerts.jsonl --claude claude-haiku-5-5

Answers go to results/mine/, which git ignores. Run it again to continue after a stop.
"""

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from alertbench import models  # noqa: E402
from alertbench.run import run  # noqa: E402
from alertbench.score import confusion, intervals, rates, usd  # noqa: E402


def read(path: Path) -> list[dict]:
    rows = []
    for i, line in enumerate(path.open(), 1):
        if not line.strip():
            continue
        try:
            r = json.loads(line)
        except ValueError as e:
            sys.exit(f"{path}, line {i}: not valid JSON ({e})")
        if not isinstance(r, dict) or not isinstance(r.get("alert"), dict) or r.get("label") not in ("attack", "benign"):
            sys.exit(f'{path}, line {i}: needs "alert" (an object) and "label" ("attack" or "benign")')
        rows.append({"id": str(r.get("id") or f"line-{i}"), "alert": r["alert"], "label": r["label"], "nearby": r.get("nearby")})
    if len({r["id"] for r in rows}) != len(rows):
        sys.exit("two alerts have the same id")
    return rows


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("file", type=Path)
    p.add_argument("--model", help="model name on the OpenAI-compatible server")
    p.add_argument("--base-url", help="address of the OpenAI-compatible server")
    p.add_argument("--key-env", default="OPENAI_API_KEY")
    p.add_argument("--claude", help="a Claude model id, instead of --model")
    p.add_argument("--price-in", type=float, help="USD per million input tokens")
    p.add_argument("--price-out", type=float, help="USD per million output tokens")
    p.add_argument("--workers", type=int, default=4)
    p.add_argument("--limit", type=int, default=0)
    a = p.parse_args()
    if bool(a.model) == bool(a.claude):
        p.error("give either --model (with --base-url) or --claude")
    rows = read(a.file)
    rows = rows[: a.limit] if a.limit else rows
    name = a.claude or a.model
    model = models.Anthropic(a.claude) if a.claude else models.OpenAI(a.model, a.base_url, a.key_env)
    price = None
    if a.price_in is not None and a.price_out is not None:
        price = {"input": a.price_in, "output": a.price_out}
    elif a.claude:
        price = json.loads((ROOT / "models.json").read_text()).get(a.claude, {}).get("price")
    tag = hashlib.sha256(a.file.read_bytes()).hexdigest()[:8]
    out = ROOT / "results/mine" / f"{a.file.stem}-{tag}-{re.sub(r'[^A-Za-z0-9.-]+', '_', name)}.jsonl"
    answers = run(model, rows, "single", out, a.workers)
    by = {r["id"]: r["label"] for r in rows}
    labels, verdicts = [by[x["id"]] for x in answers], [x["verdict"] for x in answers]
    c = confusion(labels, verdicts)
    r, ci = rates(c), intervals(labels, verdicts)
    print(f"\n{name} on {a.file.name}: {len(answers)} of {len(rows)} alerts answered")
    print(f"  F1 {r['f1']:.2f} (95% interval {ci['f1'][0]:.2f} to {ci['f1'][1]:.2f})")
    print(f"  attacks missed {c['fn']} of {c['tp'] + c['fn']}, false alarms {c['fp']} of {c['fp'] + c['tn']}, no verdict {c['no_verdict']}")
    if price:
        print(f"  cost ${sum(usd(x, price) for x in answers) / len(answers) * 1000:.2f} per 1,000 alerts")
    wrong = [x for x, y in zip(answers, labels) if x["verdict"] != y]
    for x in wrong[:10]:
        print(f"  wrong: {x['id']} said {x['verdict']}: {str(x['reason'])[:160]}")
    print(f"  every answer: {out.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
