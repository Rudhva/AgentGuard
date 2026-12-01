"""Tiny JSON control API used by the proxy and the fake internet.

The experiment orchestrator uses it to reset state between runs and to read
logs. It runs on its own port, and when AGENTGUARD_CONTROL_TOKEN is set every
request must carry that token in X-Control-Token. In Docker the token is only
given to the proxy, the fake internet and the orchestrator, never to the agent
container, so a hijacked agent that finds the port still gets 401.
"""
from __future__ import annotations

import hmac
import json
import os
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOKEN_ENV = "AGENTGUARD_CONTROL_TOKEN"


def serve_control(listen: str, routes: dict, token: str | None = None):
    """routes: {("GET"|"POST", path): fn(body_dict) -> json-able}. Returns the server."""
    token = token if token is not None else os.environ.get(TOKEN_ENV, "")

    class C(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _reply(self, obj, status=200):
            data = json.dumps(obj, default=str).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _do(self):
            if token and not hmac.compare_digest(self.headers.get("X-Control-Token", ""), token):
                return self._reply({"error": "unauthorized"}, 401)
            fn = routes.get((self.command, self.path.split("?")[0]))
            if not fn:
                return self._reply({"error": "not found"}, 404)
            n = int(self.headers.get("Content-Length") or 0)
            try:
                self._reply(fn(json.loads(self.rfile.read(n) or b"{}")))
            except Exception as e:  # report, don't kill the server
                self._reply({"error": f"{type(e).__name__}: {e}"}, 500)

        do_GET = do_POST = _do

    h, p = listen.rsplit(":", 1)
    srv = ThreadingHTTPServer((h, int(p)), C)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def call(url: str, method="GET", body: dict | None = None, token: str = "", timeout=30):
    """Client side, used by the orchestrator. Never goes through a proxy."""
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={"X-Control-Token": token, "Content-Type": "application/json"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=timeout) as r:
        return json.loads(r.read())
