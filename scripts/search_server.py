"""Optional: serve the agent-mode search over HTTP, when the index sits on another machine.

    python scripts/search_server.py 9000
"""

import json
import sqlite3
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from alertbench.context import search  # noqa: E402


class H(BaseHTTPRequestHandler):
    def do_POST(self):
        q = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        con = sqlite3.connect(f"file:{ROOT / 'data/raw/index.sqlite'}?mode=ro", uri=True)
        body = json.dumps(search(con, q["network"], q["ref"], **q["query"])).encode()
        con.close()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


ThreadingHTTPServer(("0.0.0.0", int(sys.argv[1]) if len(sys.argv) > 1 else 9000), H).serve_forever()
