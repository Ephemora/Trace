#!/usr/bin/env python3
"""Fake OpenAI-compatible /chat/completions server for local AI-flow testing.
Logs the last received request body to /tmp/ephemora-fake-ai/last-request.json
so the test can prove the AI pack was sent as the system prompt."""
import json, os, sys
from http.server import BaseHTTPRequestHandler, HTTPServer

LOG = "/tmp/ephemora-fake-ai/last-request.json"
PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 47961

class H(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(n).decode("utf-8", "replace")
        os.makedirs(os.path.dirname(LOG), exist_ok=True)
        auth = self.headers.get("Authorization", "")
        with open(LOG, "w") as f:
            json.dump({"path": self.path, "auth": auth, "body": json.loads(body) if body else None}, f)
        try:
            b = json.loads(body)
            model = b.get("model", "fake-model")
        except Exception:
            model = "fake-model"
        resp = {
            "id": "chatcmpl-fake", "object": "chat.completion", "model": model,
            "choices": [{"index": 0, "message": {"role": "assistant",
                        "content": "FAKE-ADVICE-OK: impact is contained; plan: upgrade the component."},
                        "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
        }
        data = json.dumps(resp).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    def log_message(self, *a): pass

if __name__ == "__main__":
    HTTPServer(("127.0.0.1", PORT), H).serve_forever()
