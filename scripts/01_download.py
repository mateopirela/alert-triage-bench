"""Step 1. Download the AIT Alert Data Set (96 MB) from Zenodo and check it."""

import csv
import hashlib
import sys
import time
import urllib.request
import zipfile
from pathlib import Path

RAW = Path(__file__).resolve().parents[1] / "data" / "raw"
URL = "https://zenodo.org/api/records/8263181/files/{}/content"
MD5 = {"ait_ads.zip": "43db6b1f0996e0024befd617706c50e9", "labels.csv": "60ff33796c77fd2136c4d1a4bc841bd9"}
EXPECTED_ALERTS = 2_655_821  # the count published on Zenodo



def fetch(url: str, path: Path, tries: int = 12) -> None:
    """Download with a timeout. After a stall it goes on from where it stopped.

    Gives up after `tries` attempts in a row that bring nothing new.
    """
    part, i, before = path.with_name(path.name + ".part"), 0, -1
    while i < tries:
        have = part.stat().st_size if part.exists() else 0
        i = i + 1 if have == before else 0
        before = have
        req = urllib.request.Request(url, headers={"User-Agent": "alert-triage-bench", "Range": f"bytes={have}-"})
        try:
            with urllib.request.urlopen(req, timeout=30) as r, part.open("ab" if r.status == 206 else "wb") as f:
                while chunk := r.read(1 << 18):
                    f.write(chunk)
                size = r.headers.get("Content-Range", "").rpartition("/")[2] or r.headers.get("Content-Length")
            if size and size.isdigit() and part.stat().st_size < int(size):
                raise OSError("connection closed early")
            part.rename(path)
            return
        except OSError as e:
            if getattr(e, "code", None) == 416:  # already complete
                part.rename(path)
                return
            print(f"  {path.name}: {e}; going on from {have / 1e6:.0f} MB", flush=True)
            time.sleep(min(30, 2 * 2**i))
    sys.exit(f"could not download {url}")


RAW.mkdir(parents=True, exist_ok=True)
for name, md5 in MD5.items():
    p = RAW / name
    if not p.exists():
        print("downloading", name, flush=True)
        fetch(URL.format(name), p)
    if hashlib.md5(p.read_bytes()).hexdigest() != md5:
        sys.exit(f"{name}: checksum does not match Zenodo, delete it and try again")
with zipfile.ZipFile(RAW / "ait_ads.zip") as z:
    total = 0
    for n in z.namelist():
        with z.open(n) as f:
            total += sum(1 for _ in f)
steps = len(list(csv.DictReader((RAW / "labels.csv").open())))
print(f"checksums match; {total:,} alerts (expected {EXPECTED_ALERTS:,}); {steps} attack steps")
sys.exit(total != EXPECTED_ALERTS)
