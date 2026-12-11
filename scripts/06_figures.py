"""Step 6. Draw figures/*.png from results/summary.json and results/baselines.json."""

import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.colors import LinearSegmentedColormap  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
FIG = ROOT / "figures"
INK, MUTED, GRID, OPEN, CLOSED = "#191919", "#666666", "#e6e6e6", "#257de0", "#f47230"
BEFORE, AFTER = "#8f8f8f", "#6a4ce2"
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 9, "text.color": INK, "axes.labelcolor": MUTED,
                     "xtick.color": MUTED, "ytick.color": INK, "axes.edgecolor": GRID, "svg.hashsalt": "1"})
SHORT = {"one question": "single", "with search": "agent"}


def clean(ax):
    for s in ("top", "right", "left"):
        ax.spines[s].set_visible(False)
    ax.tick_params(length=0)


def save(fig, name):
    fig.savefig(FIG / name, dpi=200, facecolor="white", metadata={"Software": None})
    plt.close(fig)


def scores(s, b):
    """F1 and cost per model, one question. Bars are F1, the text column is the price."""
    rows = sorted((r for r in s["results"] if r["mode"] == "single"), key=lambda r: r["f1"])
    base = [("Seven keywords", b["test_set"]["keywords"]), ("Rule number lookup", b["test_set"]["rule_lookup"])]
    base.sort(key=lambda x: x[1]["f1"])
    fig, ax = plt.subplots(figsize=(7.2, 0.42 * (len(rows) + len(base)) + 1.75))
    y = 0
    for name, r in base:
        ax.barh(y, r["f1"], height=0.58, color="#bdbdbd")
        ax.text(-0.012, y, name, ha="right", va="center", color=MUTED)
        ax.text(r["f1"] + 0.012, y, f"{r['f1']:.2f}", va="center", fontsize=9)
        ax.text(1.27, y, "no model", ha="right", va="center", color=MUTED)
        y += 1
    y += 0.25
    for r in rows:
        lo, hi = r["ci95"]["f1"]
        ax.barh(y, r["f1"], height=0.58, color=OPEN if r["open"] else CLOSED)
        ax.plot([lo, hi], [y, y], color=INK, lw=1, solid_capstyle="butt")
        ax.text(-0.012, y, r["name"], ha="right", va="center")
        ax.text(max(hi, r["f1"]) + 0.012, y, f"{r['f1']:.2f}", va="center", fontweight="bold")
        ax.text(1.27, y, f"${r['usd_per_1000']:.2f}", ha="right", va="center")
        y += 1
    ax.text(1.27, y - 0.2, "cost per\n1,000 alerts", ha="right", va="bottom", color=MUTED, fontsize=8)
    ax.set(xlim=(0, 1.28), ylim=(-0.6, y + 0.5), yticks=[], xticks=[0, 0.2, 0.4, 0.6, 0.8, 1.0])
    ax.set_xlabel("F1 score (1.0 is perfect). Black line: 95% interval", loc="left")
    ax.xaxis.grid(True, color=GRID, lw=0.7)
    ax.set_axisbelow(True)
    clean(ax)
    fig.text(0.02, 0.975, "Can a model tell a real attack from a false alarm?", fontsize=12, fontweight="bold", va="top")
    fig.text(0.02, 0.918, f"{s['alerts']} security alerts, {s['attacks']} caused by attacks, seven simulated company networks", color=MUTED, va="top")
    handles = [plt.Rectangle((0, 0), 1, 1, color=c) for c in (OPEN, CLOSED) if any((c == OPEN) == r["open"] for r in rows)]
    names = [n for n, o in (("open weights", True), ("closed", False)) if any(r["open"] == o for r in rows)]
    if len(names) > 1:
        fig.legend(handles, names, loc="lower right", frameon=False, ncol=2, fontsize=8, bbox_to_anchor=(0.99, 0.0))
    fig.subplots_adjust(left=0.235, right=0.985, top=0.885, bottom=0.115)
    save(fig, "scores.png")


def misses(s):
    """Two kinds of error per model: attacks missed and false alarms, one question against search."""
    names = {r["model"]: r["name"] for r in s["results"]}
    get = {(r["model"], r["mode"]): r for r in s["results"]}
    order = sorted((m for m in names if (m, "single") in get), key=lambda m: get[m, "single"]["f1"])
    fig, axes = plt.subplots(1, 2, figsize=(7.2, 0.42 * len(order) + 1.6), sharey=True)
    for ax, k, title in ((axes[0], "attacks_missed", "Attacks missed"), (axes[1], "false_alarms", "False alarms")):
        for y, m in enumerate(order):
            a, c = get[m, "single"], get.get((m, "agent"))
            if c:
                ax.plot([a[k], c[k]], [y, y], color="#bdbdbd", lw=2, zorder=1)
                ax.scatter(c[k], y, s=52, color=AFTER, zorder=3, edgecolor="white", lw=1)
            ax.scatter(a[k], y, s=52, color=BEFORE, zorder=2, edgecolor="white", lw=1)
        top = max(x[k] for x in s["results"])
        ax.set_xlim(-0.02, top * 1.1 + 0.02)
        ax.xaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1, decimals=0))
        ax.xaxis.grid(True, color=GRID, lw=0.7)
        ax.set_axisbelow(True)
        ax.set_title(title, loc="left", fontsize=10, color=INK)
        ax.set_yticks(range(len(order)), [names[m] for m in order])
        ax.set_ylim(-0.6, len(order) - 0.4)
        clean(ax)
    h = [plt.Line2D([], [], marker="o", ls="", color=c, ms=7) for c in (BEFORE, AFTER)]
    fig.legend(h, ["one question", "can search other alerts first"], loc="lower right", frameon=False, ncol=2, fontsize=8)
    fig.text(0.02, 0.975, "What searching first changes", fontsize=12, fontweight="bold", va="top")
    fig.subplots_adjust(left=0.215, right=0.98, top=0.83, bottom=0.14, wspace=0.12)
    save(fig, "one_question_or_search.png")


def kinds(s):
    """Share judged right, by kind of alert, one question."""
    import importlib.util

    spec = importlib.util.spec_from_file_location("score05", ROOT / "scripts/05_score.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    rows = sorted((r for r in s["results"] if r["mode"] == "single"), key=lambda r: -r["f1"])
    labels = {**mod.KINDS, **mod.BENIGN}
    keys = [k for k in labels if s["kinds"][k] >= 5]
    grid = [[r["right_by_kind"][k] for r in rows] for k in keys]
    cmap = LinearSegmentedColormap.from_list("b", ["#ffffff", "#cfe2f9", "#257de0"])
    fig, ax = plt.subplots(figsize=(7.2, 0.4 * len(keys) + 1.75))
    ax.imshow(grid, cmap=cmap, vmin=0, vmax=1, aspect="auto")
    for i, g in enumerate(grid):
        for j, v in enumerate(g):
            ax.text(j, i, f"{v:.0%}", ha="center", va="center", fontsize=8, color="white" if v > 0.8 else INK)
    ax.set_xticks(range(len(rows)), [r["name"] for r in rows], rotation=40, ha="left", rotation_mode="anchor")
    ax.xaxis.tick_top()
    ax.set_yticks(range(len(keys)), [f"{labels[k]} ({s['kinds'][k]})" for k in keys])
    ax.set_xticks([x - 0.5 for x in range(1, len(rows))], minor=True)
    ax.set_yticks([y - 0.5 for y in range(1, len(keys))], minor=True)
    ax.grid(which="minor", color="white", lw=2)
    ax.tick_params(which="both", length=0)
    for sp in ax.spines.values():
        sp.set_visible(False)
    fig.text(0.02, 0.98, "Share of alerts judged right, by kind (number of alerts)", fontsize=12, fontweight="bold", va="top")
    fig.subplots_adjust(left=0.42, right=0.87, top=0.755, bottom=0.03)
    save(fig, "by_kind.png")


def main():
    FIG.mkdir(exist_ok=True)
    s = json.loads((ROOT / "results/summary.json").read_text())
    b = json.loads((ROOT / "results/baselines.json").read_text())
    scores(s, b)
    misses(s)
    kinds(s)
    print("figures:", ", ".join(sorted(p.name for p in FIG.glob("*.png"))))


if __name__ == "__main__":
    main()
