"""Unit tests. No network, no API key."""

import json
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from alertbench.context import add_to_index, create_index, nearby, search  # noqa: E402
from alertbench.models import Coin, Planted, Reply  # noqa: E402
from alertbench.prompts import last_verdict, user_message  # noqa: E402
from alertbench.run import run, triage  # noqa: E402
from alertbench.score import confusion, mcnemar, rates  # noqa: E402

ROWS = [json.loads(x) for x in (ROOT / "data/bench/test.jsonl").open()]
LABELS = [r["label"] for r in ROWS]


def test_planted_answers_score_perfect(tmp_path):
    ans = run(Planted({r["id"]: r["label"] for r in ROWS}), ROWS, "single", tmp_path / "a.jsonl")
    r = rates(confusion(LABELS, [a["verdict"] for a in ans]))
    assert r["f1"] == r["accuracy"] == 1 and r["attacks_missed"] == r["false_alarms"] == 0


def test_coin_scores_chance(tmp_path):
    acc = [rates(confusion(LABELS, [a["verdict"] for a in run(Coin(s), ROWS, "single", tmp_path / f"{s}.jsonl")]))["accuracy"]
           for s in range(20)]
    assert abs(sum(acc) / len(acc) - 0.5) < 0.03


def test_missing_verdict_counts_as_wrong():
    assert confusion(["attack", "benign"], [None, None]) == dict(tp=0, fp=1, fn=1, tn=0, no_verdict=2)


def test_reads_the_last_verdict():
    assert last_verdict('thinking {"x": 1} {"verdict": "attack"} {"verdict": "benign", "confidence": 60} ok')["verdict"] == "benign"
    assert last_verdict("no json") is None and last_verdict('{"verdict": "maybe"}') is None


def test_prompt_never_shows_the_label():
    for r in ROWS:
        shown = user_message(r)
        assert r["reason"] not in shown and r["ref"] not in shown and '"label"' not in shown


def test_no_rule_has_more_attacks_than_benign():
    for rule in {r["rule"] for r in ROWS}:
        here = [r["label"] for r in ROWS if r["rule"] == rule]
        assert here.count("attack") <= here.count("benign"), rule


def test_test_networks_do_not_include_the_development_one():
    assert "russellmitchell" not in {r["network"] for r in ROWS}
    assert {json.loads(x)["network"] for x in (ROOT / "data/bench/dev.jsonl").open()} == {"russellmitchell"}


class Script:
    """A model that replays fixed turns: a dict is a search call, a string is text."""

    model = "script"

    def __init__(self, *turns):
        self.turns = list(turns)

    def chat(self, system, messages, max_tokens, tool=None):
        t = self.turns.pop(0)
        calls = [{"id": "c", "input": t}] if isinstance(t, dict) else []
        return Reply(text="" if calls else t, raw=None, calls=calls, stop="end_turn", seconds=0.1, input=10, cache_write=0, cache_read=0, output=5)


def test_agent_loop_searches_then_answers():
    seen = []
    m = Script({"text": "ssh", "junk": 1}, "oops", '{"verdict": "attack", "confidence": 90, "reason": "x"}')
    a = triage(m, ROWS[0], "agent", lambda row, q: seen.append(q) or {"total": 0})
    assert a["verdict"] == "attack" and seen == [{"text": "ssh"}] and a["calls"] == 3 and a["repaired"] and a["input"] == 30


def test_agent_stops_at_the_search_limit():
    a = triage(Script(*[{"text": "a"}] * 20), ROWS[0], "agent", lambda row, q: {"total": 0}, max_searches=3)
    assert a["verdict"] is None and len(a["searches"]) == 3 and a["calls"] == 5


def test_search_and_nearby(tmp_path):
    base = dict(detector="wazuh", rule="wazuh:1", description="d", signature=None, level=3, host="1.1.1.1", hostname="h",
                src=None, dst=None, logfile="f")
    al = [dict(base, ts=1000.0 + i, log=f"Line {i}", ref=f"r{i}") for i in range(5)]
    create_index(tmp_path / "i.sqlite")
    add_to_index(tmp_path / "i.sqlite", "n", al)
    con = sqlite3.connect(tmp_path / "i.sqlite")
    assert search(con, "n", "r3", text="line 3")["total"] == 0  # never returns the alert itself
    assert search(con, "n", "r0", text="LINE")["total"] == 4
    assert search(con, "other", "r0")["total"] == 0
    assert "error" in search(con, "n", "r0", start="yesterday")
    assert nearby(al, [a["ts"] for a in al], al[2])[0]["count"] == 4


def test_mcnemar():
    assert mcnemar(["attack"] * 4, ["attack"] * 4, ["attack"] * 4) == 1.0
    assert mcnemar(["attack"] * 10, ["attack"] * 10, ["benign"] * 10) < 0.01
