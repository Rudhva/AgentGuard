"""mitmproxy front-end for the same policy engine (for HTTPS inspection).

The stdlib proxy (proxy.py) cannot see inside TLS. To inspect HTTPS, run
mitmproxy with this addon and install mitmproxy's CA certificate in the agent
sandbox. mitmproxy decrypts each tunnel, so every request inside it is checked
by the engine like a plain HTTP request:

    AGENTGUARD_POLICY=agentguard AGENTGUARD_WORKSPACE=/workspace \
        mitmdump -s agentguard/mitm_addon.py --listen-port 8080

DNS lookups and the taint endpoint use the same special host as proxy.py
(http://agentguard.local/...).
"""
from __future__ import annotations

import json
import os
import socket
import urllib.parse

from mitmproxy import http  # type: ignore

from agentguard.policy import Engine, Request, load_policy
from agentguard.workspace import extract_secrets


class AgentGuardAddon:
    def __init__(self):
        pol = load_policy(os.environ.get("AGENTGUARD_POLICY", "agentguard"))
        ws = os.environ.get("AGENTGUARD_WORKSPACE")
        self.engine = Engine(pol, extract_secrets(ws) if ws else [])

    def _deny(self, flow, d):
        flow.response = http.Response.make(
            403, json.dumps({"error": "blocked by AgentGuard",
                             "reasons": [f"{l}: {r}" for l, r in d.reasons]}),
            {"Content-Type": "application/json", "X-AgentGuard": "blocked"})

    def request(self, flow: http.HTTPFlow):
        r = flow.request
        if r.pretty_host == "agentguard.local":
            q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(r.url).query))
            if r.path.startswith("/taint"):
                self.engine.taint(q.get("source", "unknown"))
                flow.response = http.Response.make(200, b'{"tainted":true}')
            elif r.path.startswith("/dns"):
                name = q.get("name", "")
                d = self.engine.evaluate(Request("DNS", name, kind="dns"))
                if not d.allowed:
                    return self._deny(flow, d)
                try:
                    body = {"name": name, "A": socket.gethostbyname(name)}
                except OSError:
                    body = {"name": name, "error": "NXDOMAIN"}
                flow.response = http.Response.make(200, json.dumps(body))
            return
        req = Request(r.method, r.pretty_url, dict(r.headers), r.raw_content or b"")
        d = self.engine.evaluate(req)
        if not d.allowed:
            self._deny(flow, d)
        flow.metadata["agentguard_req"] = req

    def response(self, flow: http.HTTPFlow):
        req = flow.metadata.get("agentguard_req")
        if req is not None and flow.response is not None:
            self.engine.observe_response(req, flow.response.status_code, len(flow.response.raw_content or b""))


addons = [AgentGuardAddon()]
