"""The instructions every model gets. They were tried on the development network only,
and frozen before any test alert was sent to a model."""

from __future__ import annotations

import json

TASK = """You are a security analyst in a company. Monitoring tools raised an alert. Decide whether it comes from a real attack.

"attack" means the event behind the alert was caused by an attacker: scanning, breaking in, running commands, stealing data, hiding traces, or a direct effect of one of these.
"benign" means ordinary activity: staff at work, software updates, scheduled jobs, mistyped passwords, misconfiguration. A rule with an alarming name can fire on ordinary activity, and a harmless-looking rule can fire on an attack. An ordinary event that happens at the same time as an attack is still benign.

The detectors are Wazuh (rules on log lines), Suricata (network signatures) and AMiner (reports things it has not seen before, so it also fires on many ordinary events)."""

VERDICT = """{"verdict": "attack" or "benign", "confidence": a number from 50 to 100, "reason": "one or two sentences"}"""

CONTEXT = """

You get the alert and other alerts from the same network around that time, grouped by rule and host."""

SINGLE = TASK + CONTEXT + """
Answer with one JSON object and nothing after it:
""" + VERDICT

AGENT = TASK + CONTEXT + """
Before you decide you can call the tool search_alerts, which looks through all alerts of this network, four to six days. You can call it up to {max_searches} times. Use it when the alert and its surroundings do not settle the question.
When you have enough evidence, answer with one JSON object and nothing after it:
""" + VERDICT.replace("{", "{{").replace("}", "}}")

SEARCH_TOOL = {
    "name": "search_alerts",
    "description": "Search all alerts of this network. All fields are optional and combine with AND. Returns the total "
                   "number of matches, the rules involved with counts and times, and the first ten alerts in time order.",
    "parameters": {"type": "object", "properties": {
        "text": {"type": "string", "description": "Literal words to find in the log line, description or signature. Case does not matter. No wildcards."},
        "host_ip": {"type": "string", "description": "IP address of the host that raised the alert"},
        "rule": {"type": "string", "description": "Exact rule, for example wazuh:5501"},
        "start": {"type": "string", "description": "Earliest time, YYYY-MM-DD HH:MM:SS"},
        "end": {"type": "string", "description": "Latest time, YYYY-MM-DD HH:MM:SS"}}},
}

NO_MORE = "You have used all your searches. Give the verdict JSON now."
REPAIR = "Your reply had no valid verdict JSON at the end. Reply with only the JSON object."


def user_message(row: dict) -> str:
    return ("ALERT\n" + json.dumps(row["alert"], ensure_ascii=False, indent=1) + "\n\nOTHER ALERTS AROUND THAT TIME\n"
            + ("\n".join(json.dumps(g, ensure_ascii=False) for g in row.get("nearby") or []) or "none"))


def last_verdict(text: str) -> dict | None:
    """The last JSON object in a reply that holds a verdict."""
    dec, found, i = json.JSONDecoder(strict=False), None, 0
    while (i := text.find("{", i)) != -1:
        try:
            obj, end = dec.raw_decode(text, i)
        except ValueError:
            i += 1
            continue
        if isinstance(obj, dict) and obj.get("verdict") in ("attack", "benign"):
            found = obj
        i = end
    return found
