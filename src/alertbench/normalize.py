"""Read the AIT Alert Data Set and bring the three detectors to one flat record.

Wazuh, Suricata (arrives inside the Wazuh file) and AMiner use different JSON. Every alert becomes
a dict with the fields in FIELDS. Nothing here looks at the attack labels.
"""

from __future__ import annotations

import datetime as dt
import json
import re
import zipfile
from pathlib import Path

NETWORKS = ["fox", "harrison", "russellmitchell", "santos", "shaw", "wardbeck", "wheeler", "wilson"]
FIELDS = ["ts", "detector", "rule", "description", "signature", "level", "host", "hostname",
          "src", "dst", "logfile", "log", "ref"]

_SID = re.compile(r"\[\d+:(\d+):\d+\]\s*(.*?)\s*\[\*\*\]")


def _epoch(s: str) -> float:
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


def _wazuh(d: dict) -> dict:
    rule, data = d["rule"], d.get("data", {})
    logfile, log = d.get("location", ""), d.get("full_log", "")
    detector, key, signature = "wazuh", "wazuh:" + rule["id"], None
    if "suricata" in logfile:
        detector, alert = "suricata", data.get("alert")
        if isinstance(alert, dict):
            sid, signature = str(alert.get("signature_id")), alert.get("signature")
        else:
            m = _SID.search(log)
            sid, signature = (m.group(1), m.group(2)) if m else ("unknown", None)
        key = "suricata:" + sid

    def ip(*names):
        for n in names:
            v = (data.get(n) or "").strip()
            if v:
                return v
        return None

    return dict(ts=_epoch(d["@timestamp"]), detector=detector, rule=key, description=rule["description"],
                signature=signature, level=rule["level"], host=d["agent"].get("ip"),
                hostname=(d.get("predecoder") or {}).get("hostname"), src=ip("srcip", "src_ip"),
                dst=ip("dstip", "dest_ip"), logfile=logfile, log=log)


def _aminer(d: dict) -> dict:
    comp, log = d["AnalysisComponent"], d["LogData"]
    ts = log.get("DetectionTimestamp") or log["Timestamps"]
    raw = (log["RawLogData"] or [""])[0]
    return dict(ts=float(ts[-1]), detector="aminer", rule=f"aminer:{comp['AnalysisComponentIdentifier']}",
                description=comp["AnalysisComponentName"], signature=None, level=None,
                host=d["AMiner"]["ID"], hostname=None, src=None, dst=None,
                logfile=(log.get("LogResources") or [""])[0],
                log=raw if isinstance(raw, str) else json.dumps(raw))


def read_network(zip_path: Path, network: str) -> list[dict]:
    """All alerts of one network, in time order."""
    out = []
    with zipfile.ZipFile(zip_path) as z:
        for name, parse in ((f"{network}_wazuh.json", _wazuh), (f"{network}_aminer.json", _aminer)):
            with z.open(name) as f:
                for i, line in enumerate(f, 1):
                    r = parse(json.loads(line))
                    r["ref"] = f"{name}:{i}"  # file and line in the original data set
                    out.append(r)
    out.sort(key=lambda r: r["ts"])
    return out
