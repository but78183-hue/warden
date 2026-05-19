#!/usr/bin/env python3
"""
Warden Dashboard — HTTP Server
Serves real-time security status page.
Run: python3 server.py
Open: http://localhost:8765
"""
import json
import time
from datetime import datetime
from http.server import HTTPServer, BaseHTTPRequestHandler
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).parent.parent / "guardian"))
from db import recent_events, recent_devices

PORT = 8765
REFRESH_INTERVAL = 5  # seconds

# ── API Handler ─────────────────────────────────────────────────────────────

class DashboardHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass  # quiet

    def send_json(self, data):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(json.dumps(data).encode())

    def do_GET(self):
        if self.path == "/api/status":
            self.send_json(self._get_status())
        elif self.path == "/api/events":
            limit = int(self._query.get("limit", 50))
            self.send_json({"events": recent_events(limit)})
        elif self.path == "/api/devices":
            self.send_json({"devices": recent_devices(50)})
        elif self.path == "/" or self.path == "/index.html":
            self._serve_file("index.html")
        else:
            self.send_error(404)

    def _serve_file(self, filename):
        path = Path(__file__).parent / filename
        if path.exists():
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(path.read_bytes())
        else:
            self.send_error(404)

    @property
    def _query(self):
        if "?" not in self.path:
            return {}
        qs = self.path.split("?", 1)[1]
        return dict(kv.split("=") for kv in qs.split("&") if "=" in kv)

    def _get_status(self):
        events = recent_events(10)
        devices = recent_devices(50)
        last_alert = events[0] if events else None

        return {
            "ts": datetime.now().isoformat(),
            "device_count": len(devices),
            "event_count": len(recent_events(999)),
            "last_alert": last_alert,
            "uptime": self._uptime(),
        }

    def _uptime(self):
        import os
        try:
            with open(Path(__file__).parent.parent / "guardian" / "guardian.log") as f:
                lines = f.readlines()
                if lines:
                    first = lines[0]
                    return first.strip()
        except:
            pass
        return "unknown"


# ── Main ────────────────────────────────────────────────────────────────────

def main():
    print(f"Warden Dashboard → http://localhost:{PORT}")
    server = HTTPServer(("0.0.0.0", PORT), DashboardHandler)
    server.serve_forever()


if __name__ == "__main__":
    main()
