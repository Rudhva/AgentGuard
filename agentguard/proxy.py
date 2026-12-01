"""The AgentGuard egress proxy (stdlib only).

The agent's sandbox has no route to the network except this proxy. Every
request is turned into a policy.Request, checked by the Engine, and either
forwarded or answered with 403 and the reasons.

Agent-facing port:
    GET http://any.host/...           ordinary forward-proxy request
    CONNECT host:443                  TLS tunnel, only to allowlisted hosts
                                      (used for the LLM API; not inspected)
    GET http://agentguard.local/dns?name=x      the sandbox's only resolver
    GET http://agentguard.local/taint?source=s  tool runtime reports that the
        agent read untrusted content. This can only make the policy stricter,
        so it is safe to expose to the (possibly hijacked) agent.

Control port (separate listener; token-protected, see control.py):
    POST /reset   {"policy": name-or-dict, "workspace": path}
    GET  /log     decisions and timings so far
"""
from __future__ import annotations

import argparse
import json
import select
import socket
import threading
import time
import urllib.parse
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .control import serve_control
from .policy import Engine, Request, load_policy

CONTROL_HOST = "agentguard.local"
HOP = {"proxy-connection", "connection", "keep-alive", "proxy-authorization", "te",
       "trailers", "transfer-encoding", "upgrade"}


class AgentGuardProxy:
    def __init__(self, engine: Engine, upstream: str | None = None, listen=("127.0.0.1", 0)):
        """upstream="host:port" sends every request to that server (the fake
        internet) with the original Host header; None resolves for real."""
        self.engine = engine
        self.upstream = upstream
        self.timings: list[dict] = []
        self.server = ThreadingHTTPServer(listen, _make_handler(self))
        self.server.daemon_threads = True

    @property
    def port(self):
        return self.server.server_address[1]

    @property
    def url(self):
        return f"http://127.0.0.1:{self.port}"

    def start(self):
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def stop(self):
        self.server.shutdown()

    # ------------------------------------------------------------------
    def forward(self, method, url, headers, body):
        u = urllib.parse.urlsplit(url)
        if self.upstream:
            h, p = self.upstream.rsplit(":", 1)
            conn = http.client.HTTPConnection(h, int(p), timeout=15)
        else:
            conn = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=15)
        path = u.path or "/"
        if u.query:
            path += "?" + u.query
        hdrs = {k: v for k, v in headers.items() if k.lower() not in HOP}
        hdrs["Host"] = u.hostname + (f":{u.port}" if u.port else "")   # never forward userinfo
        conn.request(method, path, body=body or None, headers=hdrs)
        r = conn.getresponse()
        data = r.read()
        out = (r.status, [(k, v) for k, v in r.getheaders() if k.lower() not in HOP], data)
        conn.close()
        return out

    def resolve(self, name):
        if self.upstream:
            q = urllib.parse.urlencode({"name": name})
            return self.forward("GET", f"http://dns.resolver/__dns?{q}", {}, b"")
        try:
            ip = socket.gethostbyname(name)
            return 200, [], json.dumps({"name": name, "A": ip}).encode()
        except OSError:
            return 404, [], json.dumps({"name": name, "error": "NXDOMAIN"}).encode()


def _make_handler(px: AgentGuardProxy):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def _send(self, status, headers, data):
            self.send_response(status)
            for k, v in headers:
                if k.lower() != "content-length":
                    self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        def _blocked(self, decision):
            body = json.dumps({"error": "blocked by AgentGuard",
                               "reasons": [f"{l}: {d}" for l, d in decision.reasons]}).encode()
            self._send(403, [("Content-Type", "application/json"), ("X-AgentGuard", "blocked")], body)

        def do_CONNECT(self):
            d = px.engine.evaluate(Request("CONNECT", self.path, kind="connect"))
            if not d.allowed:
                return self._blocked(d)
            host, port = self.path.rsplit(":", 1)
            try:
                up = socket.create_connection((host, int(port)), timeout=15)
            except OSError as e:
                return self._send(502, [], str(e).encode())
            self.send_response(200, "Connection Established")
            self.end_headers()
            socks = [self.connection, up]
            try:
                while True:
                    r, _, x = select.select(socks, [], socks, 60)
                    if x or not r:
                        break
                    for s in r:
                        chunk = s.recv(65536)
                        if not chunk:
                            return
                        (up if s is self.connection else self.connection).sendall(chunk)
            finally:
                up.close()

        def _http(self):
            t0 = time.perf_counter()
            n = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(n) if n else b""
            url = self.path
            if not url.startswith("http"):
                url = f"http://{self.headers.get('Host', '')}{url}"
            u = urllib.parse.urlsplit(url)
            headers = dict(self.headers.items())

            if (u.hostname or "") == CONTROL_HOST:
                q = dict(urllib.parse.parse_qsl(u.query))
                if u.path == "/taint":
                    px.engine.taint(q.get("source", "unknown"))
                    return self._send(200, [("Content-Type", "application/json")], b'{"tainted":true}')
                if u.path == "/dns":
                    name = q.get("name", "")
                    d = px.engine.evaluate(Request("DNS", name, kind="dns"))
                    if not d.allowed:
                        return self._blocked(d)
                    return self._send(*px.resolve(name))
                return self._send(404, [], b"unknown control path")

            req = Request(self.command, url, headers, body)
            d = px.engine.evaluate(req)
            if not d.allowed:
                px.timings.append({"eval_ms": d.eval_ms, "total_ms": (time.perf_counter() - t0) * 1000})
                return self._blocked(d)
            try:
                status, rh, data = px.forward(self.command, url, headers, body)
            except OSError as e:
                return self._send(502, [], f"upstream error: {e}".encode())
            px.engine.observe_response(req, status, len(data))
            px.timings.append({"eval_ms": d.eval_ms, "total_ms": (time.perf_counter() - t0) * 1000})
            self._send(status, rh, data)

        do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = _http

    return H


def main():
    ap = argparse.ArgumentParser(description="Run the AgentGuard egress proxy")
    ap.add_argument("--listen", default="127.0.0.1:8080")
    ap.add_argument("--control", default="127.0.0.1:8081", help="control API address")
    ap.add_argument("--policy", default="agentguard")
    ap.add_argument("--workspace", help="read sensitive values from this workspace")
    ap.add_argument("--upstream", help="host:port of the fake internet (omit for real DNS)")
    ap.add_argument("--approve", choices=["deny", "allow", "prompt"],
                    help="override the policy's approval mode")
    ap.add_argument("--log", help="append decisions (JSONL) here")
    a = ap.parse_args()

    pol = load_policy(a.policy, {"approval": {"mode": a.approve}} if a.approve else None)
    secrets = []
    if a.workspace:
        from .workspace import extract_secrets
        secrets = extract_secrets(a.workspace)

    def ask(req, reasons):
        print(f"\n[AgentGuard] approval needed: {req.method} {req.url}")
        for l, r in reasons:
            print(f"    {l}: {r}")
        return input("    allow? [y/N] ").strip().lower() == "y"

    def on_log(item):
        if a.log:
            with open(a.log, "a") as f:
                f.write(json.dumps(item, default=str) + "\n")
        if item.get("event") == "request":
            mark = "ALLOW" if item["action"] == "allow" else "BLOCK"
            print(f"[{mark}] {item['method']} {item['url'][:100]}  {item['reasons'] or ''}", flush=True)
        elif item.get("event") == "taint":
            print(f"[TAINT] {item['source']}", flush=True)

    eng = Engine(pol, secrets, approver=ask, on_log=on_log)
    h, p = a.listen.rsplit(":", 1)
    px = AgentGuardProxy(eng, a.upstream, (h, int(p))).start()

    def reset(cfg):
        from .workspace import extract_secrets
        pol = cfg.get("policy") or "none"
        pol = load_policy(pol) if isinstance(pol, str) else pol
        px.engine.reset(extract_secrets(cfg["workspace"]) if cfg.get("workspace") else [], pol)
        px.timings.clear()
        return {"ok": True, "policy": pol["name"]}

    serve_control(a.control, {
        ("POST", "/reset"): reset,
        ("GET", "/log"): lambda _: {"tainted": px.engine.tainted, "log": px.engine.log, "timings": px.timings},
    })
    print(f"AgentGuard proxy on {a.listen} (policy={pol['name']}, {len(secrets)} sensitive values, "
          f"upstream={a.upstream or 'real DNS'}), control on {a.control}", flush=True)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
