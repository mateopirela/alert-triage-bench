"""Scores. "attack" is the positive class; an alert without a verdict counts as wrong."""

from __future__ import annotations

import random


def confusion(labels: list[str], verdicts: list[str | None]) -> dict:
    c = dict(tp=0, fp=0, fn=0, tn=0, no_verdict=0)
    for y, v in zip(labels, verdicts, strict=True):
        if v is None:
            c["no_verdict"] += 1
            v = "benign" if y == "attack" else "attack"
        c[{("attack", "attack"): "tp", ("benign", "attack"): "fp", ("attack", "benign"): "fn", ("benign", "benign"): "tn"}[y, v]] += 1
    return c


def rates(c: dict) -> dict:
    tp, fp, fn, tn = c["tp"], c["fp"], c["fn"], c["tn"]
    return {"f1": 2 * tp / (2 * tp + fp + fn) if tp + fp + fn else 0.0,
            "precision": tp / (tp + fp) if tp + fp else 0.0,
            "attacks_missed": fn / (tp + fn) if tp + fn else 0.0,
            "false_alarms": fp / (fp + tn) if fp + tn else 0.0,
            "accuracy": (tp + tn) / max(1, tp + fp + fn + tn)}


def intervals(labels, verdicts, draws: int = 2000, seed: int = 1) -> dict:
    """95% bootstrap intervals over alerts, keeping the number of attacks and benign alerts fixed."""
    rng = random.Random(seed)
    groups = [[i for i, y in enumerate(labels) if y == k] for k in ("attack", "benign")]
    samples = []
    for _ in range(draws):
        idx = [rng.choice(g) for g in groups for _ in g]
        samples.append(rates(confusion([labels[i] for i in idx], [verdicts[i] for i in idx])))
    out = {}
    for k in ("f1", "attacks_missed", "false_alarms"):
        s = sorted(x[k] for x in samples)
        out[k] = [s[int(0.025 * draws)], s[int(0.975 * draws) - 1]]
    return out


def mcnemar(labels, a, b) -> float:
    """Two-sided exact test: do two sets of verdicts differ in how many alerts they get right?"""
    from math import comb

    n01 = sum(x == y != z for y, x, z in zip(labels, a, b, strict=True))
    n10 = sum(z == y != x for y, x, z in zip(labels, a, b, strict=True))
    n = n01 + n10
    return 1.0 if n == 0 else min(1.0, 2 * sum(comb(n, i) for i in range(min(n01, n10) + 1)) / 2**n)


def usd(answer: dict, price: dict) -> float:
    """price: USD per million tokens, with keys input, output and optionally cache_write, cache_read."""
    return (answer["input"] * price["input"] + answer["cache_write"] * price.get("cache_write", price["input"])
            + answer["cache_read"] * price.get("cache_read", price["input"]) + answer["output"] * price["output"]) / 1e6
