"""What a model gets to see: the alert itself, nearby alerts, and (in agent mode) a search tool.

File references, label reasons and attack step names never leave this repository's label files.
"""

from __future__ import annotations

import bisect
import datetime as dt
import sqlite3

BEFORE_S, AFTER_S, MAX_GROUPS, SAMPLE_CHARS, LOG_CHARS = 600, 300, 20, 240, 1500


def stamp(ts: float) -> str:
    return dt.datetime.fromtimestamp(ts, dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def clip(s: str, n: int) -> str:
    return s if len(s) <= n else s[:n] + f"... [{len(s) - n} more characters]"


def view(a: dict) -> dict:
    """The alert as shown to a model."""
    v = {"time": stamp(a["ts"]), "detector": a["detector"], "rule": a["rule"], "description": a["description"],
         "signature": a["signature"], "severity_level": a["level"], "host_ip": a["host"], "hostname": a["hostname"],
         "source_ip": a["src"], "destination_ip": a["dst"], "log_file": a["logfile"], "log": clip(a["log"], LOG_CHARS)}
    return {k: x for k, x in v.items() if x not in (None, "")}


def nearby(alerts: list[dict], times: list[float], a: dict) -> list[dict]:
    """Other alerts in the same network, 10 minutes before to 5 minutes after, grouped by rule and host."""
    lo, hi = bisect.bisect_left(times, a["ts"] - BEFORE_S), bisect.bisect_right(times, a["ts"] + AFTER_S)
    groups: dict[tuple, dict] = {}
    for b in alerts[lo:hi]:
        if b["ref"] == a["ref"]:
            continue
        k = (b["rule"], b["description"], b["signature"], b["host"])
        g = groups.get(k)
        if g is None:
            g = groups[k] = {"rule": b["rule"], "description": b["description"], "signature": b["signature"],
                             "host_ip": b["host"], "count": 0, "first": stamp(b["ts"]), "last": "", "example_log": "",
                             "_d": 1e18, "_same": b["host"] != a["host"]}
        g["count"] += 1
        g["last"] = stamp(b["ts"])
        d = abs(b["ts"] - a["ts"])
        if d < g["_d"]:
            g["_d"], g["example_log"] = d, clip(b["log"], SAMPLE_CHARS)
    rows = sorted(groups.values(), key=lambda g: (g["_same"], g["_d"], -g["count"], g["rule"], g["description"]))
    return [{k: v for k, v in g.items() if not k.startswith("_") and v is not None} for g in rows[:MAX_GROUPS]]


# --- agent mode ------------------------------------------------------------------------------

def create_index(path) -> None:
    con = sqlite3.connect(path)
    con.execute("DROP TABLE IF EXISTS alerts")
    con.execute("CREATE TABLE alerts (network, ts REAL, detector, rule, description, signature, host, hostname, "
                "src, dst, logfile, log, ref)")
    con.execute("CREATE INDEX i ON alerts (network, ts)")
    con.commit()
    con.close()


def add_to_index(path, network: str, alerts: list[dict]) -> None:
    con = sqlite3.connect(path, timeout=600)
    with con:
        con.executemany("INSERT INTO alerts VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        ((network, a["ts"], a["detector"], a["rule"], a["description"], a["signature"], a["host"],
                          a["hostname"], a["src"], a["dst"], a["logfile"], a["log"], a["ref"]) for a in alerts))
    con.close()


def search(con: sqlite3.Connection, network: str, ref: str, text=None, host_ip=None, rule=None, start=None,
           end=None, limit: int = 10) -> dict:
    """Search the other alerts of the same network. Returns the total, the rules involved and the first rows."""
    where, args = ["network = ?", "ref != ?"], [network, ref]
    for value, clause in ((text, "instr(lower(log || ' ' || description || ' ' || ifnull(signature,'')), lower(?)) > 0"),
                          (host_ip, "host = ?"), (rule, "rule = ?")):
        if value not in (None, ""):
            where.append(clause)
            args.append(str(value))
    for value, op in ((start, ">="), (end, "<=")):
        if value not in (None, ""):
            try:
                t = dt.datetime.fromisoformat(str(value).replace("Z", "").strip()).replace(tzinfo=dt.timezone.utc)
            except ValueError:
                return {"error": f"cannot read the time {value!r}, use YYYY-MM-DD HH:MM:SS"}
            where.append(f"ts {op} ?")
            args.append(t.timestamp())
    w = " AND ".join(where)
    total = con.execute(f"SELECT count(*) FROM alerts WHERE {w}", args).fetchone()[0]
    rules = con.execute(f"SELECT rule, description, host, count(*) c, min(ts), max(ts) FROM alerts WHERE {w} "
                        "GROUP BY 1,2,3 ORDER BY c DESC, 1, 2, 3 LIMIT 12", args).fetchall()
    rows = con.execute(f"SELECT ts, rule, description, host, log FROM alerts WHERE {w} ORDER BY ts, ref LIMIT ?",
                       [*args, max(1, min(int(limit or 10), 20))]).fetchall()
    return {"total": total,
            "by_rule": [{"rule": r, "description": d, "host_ip": h, "count": c, "first": stamp(a), "last": stamp(b)}
                        for r, d, h, c, a, b in rules],
            "first_rows": [{"time": stamp(t), "rule": r, "description": d, "host_ip": h, "log": clip(l, 300)}
                           for t, r, d, h, l in rows]}
