"""Ask a model about every alert and save each answer as one JSON line."""

from __future__ import annotations

import concurrent.futures as cf
import json
import threading
import time
from pathlib import Path

from .models import Planted, with_backoff
from .prompts import AGENT, NO_MORE, REPAIR, SEARCH_TOOL, SINGLE, last_verdict, user_message

MAX_TOKENS = 8000
MAX_SEARCHES = 8
TOKENS = ("input", "cache_write", "cache_read", "output")


def triage(model, row: dict, mode: str, search=None, max_searches: int = MAX_SEARCHES) -> dict:
    """One alert, one verdict. The model gets one chance to repair a reply that has no JSON."""
    out = {"id": row["id"], "verdict": None, "confidence": None, "reason": None}
    if isinstance(model, Planted):
        return {**out, "verdict": model.answer(row), "calls": 0, "model_s": 0.0, "wall_s": 0.0, **dict.fromkeys(TOKENS, 0)}
    agent = mode == "agent"
    system, tool = (AGENT.format(max_searches=max_searches), SEARCH_TOOL) if agent else (SINGLE, None)
    messages = [{"role": "user", "content": user_message(row)}]
    used, searches, repaired, calls, model_s, t0 = dict.fromkeys(TOKENS, 0), [], False, 0, 0.0, time.monotonic()
    while True:
        r = with_backoff(lambda: model.chat(system, messages, MAX_TOKENS, tool))
        calls += 1
        model_s += r["seconds"]
        for k in TOKENS:
            used[k] += r[k]
        if r["calls"] and agent:
            if len(searches) >= max_searches and repaired:
                break  # it was told twice that there are no searches left
            repaired = repaired or len(searches) >= max_searches
            results = []
            for c in r["calls"]:
                if len(searches) >= max_searches:
                    results.append({"id": c["id"], "content": NO_MORE})
                    continue
                q = {k: v for k, v in (c["input"] or {}).items() if k in SEARCH_TOOL["parameters"]["properties"] and v}
                res = search(row, q)
                searches.append({"query": q, "total": res.get("total"), **({"error": res["error"]} if "error" in res else {})})
                left = max_searches - len(searches)
                results.append({"id": c["id"], "content": json.dumps(res, ensure_ascii=False)
                                + (f"\n\nSearches left: {left}" if left else f"\n\n{NO_MORE}")})
            messages += [{"role": "assistant", "content": r["text"], "raw": r["raw"]}, {"role": "tool", "results": results}]
            continue
        v = last_verdict(r["text"])
        if v:
            out.update(verdict=v["verdict"], confidence=v.get("confidence"), reason=v.get("reason"))
            break
        if repaired or r["stop"] in ("refusal", "content_filtered", "guardrail_intervened"):
            break
        repaired = True
        messages += [{"role": "assistant", "content": r["text"] or "(no text)", "raw": r["raw"] if r["text"] else None},
                     {"role": "user", "content": REPAIR}]
    out.update(used, calls=calls, model_s=round(model_s, 2), wall_s=round(time.monotonic() - t0, 2), stop=r["stop"], repaired=repaired)
    if agent:
        out["searches"] = searches
    if out["verdict"] is None:
        out["last_text"] = r["text"][-600:]
    return out


def run(model, rows: list[dict], mode: str, path: Path, workers: int = 8, search=None, log=print) -> list[dict]:
    """Answers already in the file are kept, so a stopped run continues where it was."""
    path.parent.mkdir(parents=True, exist_ok=True)
    done = {a["id"]: a for a in map(json.loads, path.open())} if path.exists() else {}
    todo, lock = [r for r in rows if r["id"] not in done], threading.Lock()
    errors = []

    def one(row):
        try:
            a = triage(model, row, mode, search)
        except Exception as e:  # noqa: BLE001
            errors.append(f"{row['id']}: {type(e).__name__}: {str(e)[:300]}")
            return
        with lock, path.open("a") as f:
            f.write(json.dumps(a, ensure_ascii=False) + "\n")
            done[a["id"]] = a

    if todo:
        one(todo[0])  # a wrong key or model name fails here, once
        if errors:
            raise RuntimeError(errors[0])
        with cf.ThreadPoolExecutor(workers) as pool:
            list(pool.map(one, todo[1:]))
    if errors:
        log(f"{len(errors)} alerts failed and were not saved; run again to retry them. First: {errors[0]}")
    answers = [done[r["id"]] for r in rows if r["id"] in done]
    path.write_text("".join(json.dumps(a, ensure_ascii=False) + "\n" for a in answers))
    return answers
