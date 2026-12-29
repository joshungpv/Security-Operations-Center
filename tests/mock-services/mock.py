#!/usr/bin/env python3
"""Mock VirusTotal / OTX / LLM / Shuffle / Jira để kiểm thử soc-enricher mà không cần API key thật.
GET /_requests trả về toàn bộ request đã nhận (dùng trong tests/verify.sh)."""
import json, re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOG = []


class H(BaseHTTPRequestHandler):
    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b""
        try:
            return json.loads(raw)
        except ValueError:
            return raw.decode(errors="replace")

    def log_message(self, *a):
        pass

    def do_GET(self):
        LOG.append({"method": "GET", "path": self.path})
        if self.path == "/_requests":
            return self._send(200, LOG)
        m = re.match(r"^/vt/files/([0-9a-f]{64})$", self.path)
        if m:
            return self._send(200, {"data": {"attributes": {
                "meaningful_name": "mock-sample", "last_analysis_stats":
                {"malicious": 61, "suspicious": 0, "undetected": 8}}}})
        m = re.match(r"^/otx/indicators/IPv4/([0-9.]+)/general$", self.path)
        if m:
            return self._send(200, {"pulse_info": {"count": 3}, "reputation": 0, "country_name": "Mockland"})
        self._send(404, {"error": "not found"})

    def do_POST(self):
        body = self._body()
        LOG.append({"method": "POST", "path": self.path, "body": body})
        if self.path.endswith("/chat/completions"):
            return self._send(200, {"choices": [{"message": {"content":
                "- Phát hiện mô phỏng (mock LLM).\n- Mức độ: cao.\n- Cô lập máy, đổi mật khẩu."}}]})
        if self.path.startswith("/shuffle/"):
            return self._send(200, {"success": True, "execution_id": "mock-exec"})
        if self.path == "/jira/rest/api/3/issue":
            return self._send(201, {"id": "10001", "key": f"SOC-{len(LOG)}"})
        self._send(404, {"error": "not found"})


ThreadingHTTPServer(("0.0.0.0", 8000), H).serve_forever()
