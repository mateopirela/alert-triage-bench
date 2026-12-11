"""Decide which alerts are attacks.

`labels.csv` in the AIT Alert Data Set gives only the start and end of each attack step. Two things
make the time alone a bad label:

1. Ordinary traffic continues during an attack. A mail login at that moment is not an attack.
2. Data was being stolen over DNS for days before the step called `dnsteal`, which marks the hour
   after the stealing stopped. Those alerts sit outside every listed window.

So an alert is ATTACK only if its own content ties it to the attacker, and BENIGN only if it is far
from every attack step or is positively ordinary traffic. Everything else is left out (None).
"""

from __future__ import annotations

import collections
import json
import re

MARGIN_S = 1800  # benign alerts must be at least this far from any attack step

EXFIL = re.compile(r"3x\d-\.")                              # DNSteal query names
TOOL = re.compile(r"WPScan|Nmap|MSIE 6\.0; Windows NT 5\.1")  # scanner user agents (the last is dirb's)
WEBSHELL = re.compile(r"/wp-content/uploads/\S+\.php\?wp_meta=")
UPLOADS_CWD = re.compile(r"/wp-content/uploads/\d{4}/\d\d")
SU_SUDO = re.compile(r'\bsu\[\d+\]|\bsudo:|exe="/bin/su"|exe="/usr/bin/sudo"|terminal=/dev/pts')
PROBE = re.compile(r"TLS error on connection from|no host name found for IP address"
                   r"|Disconnected \(no auth attempts|Did not receive identification")
RANDOM_NAME = re.compile(r"\b[A-Z]{24}\.")
UNIT = re.compile(r"msg='unit=(\S+)")
WP_CLIENT = re.compile(r"^(\S+) - - \[.*WPScan")
PROBE_IP = re.compile(r"no host name found for IP address (\S+)")
MAIL_LOGIN = re.compile(r"user=<([^>]*)>.*?rip=([^,]+)")
FAILED_USER = re.compile(r"FAILED LOGIN for (\S+)|\bruser=(\S+)|user=<([^>]*)>")
# These detectors fire on how OFTEN something happens. The log line attached to them can be an
# innocent one while the cause is the attack, so they are never used as benign.
FREQUENCY_RULES = {"aminer:31", "aminer:32", "aminer:33", "aminer:34"}


class Labeler:
    def __init__(self, alerts: list[dict], steps: list[tuple[str, float, float]]):
        self.steps = steps
        clients = collections.Counter(m.group(1) for a in alerts if (m := WP_CLIENT.match(a["log"])))
        self.attacker = clients.most_common(1)[0][0]  # the VPN gateway, shared with normal users
        self.web_host = collections.Counter(a["host"] for a in alerts if "WPScan" in a["log"]).most_common(1)[0][0]
        self.attacker_lan = {m.group(1) for a in alerts if self.step(a["ts"]) == "service_scans"
                             and (m := PROBE_IP.search(a["log"]))}
        self.units = {m.group(1) for a in alerts if self.step(a["ts"]) == "service_stop"
                      and a["rule"] == "aminer:15" and (m := UNIT.search(a["log"]))}
        self.logins, self.pairs, self.failures = (collections.Counter() for _ in range(3))
        for a in alerts:
            if self.gap(a["ts"]) > MARGIN_S:
                if a["rule"] == "wazuh:9701" and (m := MAIL_LOGIN.search(a["log"])):
                    self.logins[(a["host"], *m.groups())] += 1
                elif a["detector"] == "suricata":
                    self.pairs[(a["rule"], *self._pair(a))] += 1
                elif a["rule"] in ("wazuh:2501", "wazuh:5503", "wazuh:9705"):
                    self.failures[self._failed_user(a)] += 1

    def step(self, ts: float) -> str | None:
        return next((n for n, s, e in self.steps if s <= ts <= e), None)

    def gap(self, ts: float) -> float:
        """Seconds to the nearest attack step, 0 inside one."""
        return min(max(s - ts, ts - e, 0) for _, s, e in self.steps)

    @staticmethod
    def _pair(a):
        return tuple((x or "").rsplit(":", 1)[0] if (x or "").count(":") == 1 else x for x in (a["src"], a["dst"]))

    @staticmethod
    def _failed_user(a):
        m = FAILED_USER.search(a["log"])
        return next((g for g in m.groups() if g), None) if m else None

    def label(self, a: dict) -> tuple[str, str] | None:
        """("attack" | "benign", reason) or None when the evidence is not clear."""
        log, rule, step = a["log"], a["rule"], self.step(a["ts"])
        if EXFIL.search(log):
            return "attack", "dns_theft"
        if TOOL.search(log):
            return "attack", "web_scan"
        if WEBSHELL.search(log):
            return "attack", "webshell_command"
        if step in ("dirb", "wpscan", "service_scans") and a["logfile"].endswith("error.log") \
                and f"[client {self.attacker}:" in log:
            return "attack", "web_scan_error_log"
        if step == "service_scans" and PROBE.search(log) \
                and (self.attacker in log or any(ip in log for ip in self.attacker_lan)):
            return "attack", "service_probe"
        if step == "network_scans" and RANDOM_NAME.search(log):
            return "attack", "dns_scan"
        if step == "privilege_escalation" and a["host"] == self.web_host \
                and (SU_SUDO.search(log) or UPLOADS_CWD.search(log)):
            return "attack", "privilege_escalation"
        if step == "service_stop" and rule == "aminer:15" and UNIT.search(log):
            return "attack", "theft_service_stopped"
        if step == "cracking" and rule in ("aminer:35", "aminer:36") and self._cpu(log) >= 0.9:
            return "attack", "password_cracking_cpu"

        unit = UNIT.search(log)
        if rule in FREQUENCY_RULES or (unit and unit.group(1) in self.units):
            return None
        if self.gap(a["ts"]) > MARGIN_S:
            return "benign", "outside_attack_steps"
        if any(ip in log for ip in self.attacker_lan | {self.attacker}):
            return None
        if rule == "wazuh:52507":
            return "benign", "during_attack_antivirus_update"
        if rule == "wazuh:9701" and (m := MAIL_LOGIN.search(log)) and self.logins[(a["host"], *m.groups())] >= 20:
            return "benign", "during_attack_usual_mail_login"
        if a["detector"] == "suricata" and self.pairs[(rule, *self._pair(a))] >= 50:
            return "benign", "during_attack_usual_traffic"
        if rule in ("wazuh:2501", "wazuh:5503", "wazuh:9705") and self.failures[self._failed_user(a)] >= 3:
            return "benign", "during_attack_user_mistypes_password"
        return None

    @staticmethod
    def _cpu(log: str) -> float:
        try:
            d = json.loads(log)
            return float(d["host"]["cpu"]["pct"])
        except (ValueError, KeyError, TypeError):
            return 0.0
