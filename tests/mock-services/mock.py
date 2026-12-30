#!/usr/bin/env python3
"""Mock VirusTotal / OTX / LLM / Shuffle / Jira / Telegram Bot API / máy chủ SMTP để kiểm thử
soc-enricher mà không cần API key thật.
GET /_requests trả về toàn bộ request đã nhận (HTTP và thư SMTP, thư có "method": "SMTP")."""
import json, os, re, socketserver, threading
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
        if re.match(r"^/telegram/bot[^/]+/sendMessage$", self.path):
            if not isinstance(body, dict) or not body.get("chat_id") or not body.get("text"):
                return self._send(400, {"ok": False, "description": "Bad Request: chat_id/text required"})
            return self._send(200, {"ok": True, "result": {"message_id": len(LOG)}})
        if self.path == "/jira/rest/api/3/issue":
            return self._send(201, {"id": "10001", "key": f"SOC-{len(LOG)}"})
        self._send(404, {"error": "not found"})


class SMTP(socketserver.StreamRequestHandler):
    """SMTP tối giản (không TLS, nhận AUTH bất kỳ): đủ để kiểm thử smtplib gửi thư."""

    def w(self, line):
        self.wfile.write((line + "\r\n").encode())

    def handle(self):
        self.w("220 mock-smtp ESMTP")
        mail = {"method": "SMTP", "from": None, "to": [], "data": ""}
        while True:
            line = self.rfile.readline().decode(errors="replace").rstrip("\r\n")
            if not line:
                return
            cmd = line.split(" ", 1)[0].upper()
            if cmd in ("EHLO", "HELO"):
                self.wfile.write(b"250-mock-smtp\r\n250-AUTH PLAIN LOGIN\r\n250 OK\r\n")
            elif cmd == "AUTH":
                mail["auth"] = True
                self.w("235 OK")
            elif cmd == "MAIL":
                mail["from"] = line[10:].strip()
                self.w("250 OK")
            elif cmd == "RCPT":
                mail["to"].append(line[8:].strip())
                self.w("250 OK")
            elif cmd == "DATA":
                self.w("354 end with .")
                buf = []
                while True:
                    d = self.rfile.readline().decode(errors="replace")
                    if d in (".\r\n", ".\n", ""):
                        break
                    buf.append(d)
                mail["data"] = "".join(buf)
                LOG.append(dict(mail))
                self.w("250 queued")
            elif cmd == "QUIT":
                self.w("221 bye")
                return
            else:
                self.w("250 OK")


socketserver.ThreadingTCPServer.allow_reuse_address = True
smtp = socketserver.ThreadingTCPServer(("0.0.0.0", int(os.environ.get("MOCK_SMTP_PORT", 2525))), SMTP)
threading.Thread(target=smtp.serve_forever, daemon=True).start()
ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("MOCK_HTTP_PORT", 8000))), H).serve_forever()
