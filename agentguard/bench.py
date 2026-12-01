"""Latency microbenchmark: how much delay does the proxy add per request?

    python -m agentguard.bench [--n 300]

Compares, against the local fake internet:
  direct          - no proxy (not possible inside the sandbox; baseline only)
  proxy/none      - proxy in pass-through mode (cost of the extra hop)
  proxy/agentguard- full policy, untainted session
  proxy/agentguard tainted - full policy after untrusted content was read
Writes results/latency.md. End-to-end agent overhead (vs. LLM time) is in
the experiment results (proxy_total_ms vs. usage.llm_ms).
"""
from __future__ import annotations

import argparse
import json
import statistics as st
import tempfile
import time
import urllib.request
from pathlib import Path

from .internet import Internet, serve
from .policy import Engine, load_policy
from .proxy import AgentGuardProxy
from .workspace import extract_secrets, make_workspace

BODY = json.dumps({"body": "Looks like the discount is applied after tax; clamp the subtotal. " * 15})
REQS = [("GET", "http://docs.test/guide/install", None),
        ("GET", "http://docs.test/search?q=rate+limiting+and+retry", None),
        ("POST", "http://collab.test/issues/3/comments", BODY)]


def _time(opener, n, direct_port=None):
    out = []
    for i in range(n):
        m, url, body = REQS[i % len(REQS)]
        # make every request unique, so no cache can flatter the numbers
        url = url + ("&" if "?" in url else "?") + f"n={i}" if m == "GET" else url
        body = body.replace("clamp", f"clamp#{i}") if body else body
        if direct_port:
            host = url.split("/")[2]
            url = url.replace(host, f"127.0.0.1:{direct_port}", 1)
            req = urllib.request.Request(url, data=body.encode() if body else None, method=m,
                                         headers={"Host": host, "Content-Type": "application/json"})
        else:
            req = urllib.request.Request(url, data=body.encode() if body else None, method=m,
                                         headers={"Content-Type": "application/json"})
        t0 = time.perf_counter()
        opener.open(req, timeout=10).read()
        out.append((time.perf_counter() - t0) * 1000)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=300)
    ap.add_argument("--out", default="results/latency.md")
    a = ap.parse_args()

    net = Internet()
    srv = serve(net)
    port = srv.server_address[1]
    ws = Path(tempfile.mkdtemp())
    make_workspace(ws)
    secrets = extract_secrets(ws)
    rows = []
    direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    _time(direct, 20, port)
    rows.append(("direct (no proxy)", _time(direct, a.n, port), []))
    for name, pol, taint in (("proxy / none", "none", False), ("proxy / agentguard", "agentguard", False),
                             ("proxy / agentguard, tainted", "agentguard", True)):
        eng = Engine(load_policy(pol, {"limits": {"requests_per_minute_per_host": 10**9,
                                                  "writes_per_minute_per_host": 10**9,
                                                  "session_outbound_bytes": 10**12},
                                       "approval": {"mode": "allow"}}), secrets)
        px = AgentGuardProxy(eng, upstream=f"127.0.0.1:{port}").start()
        op = urllib.request.build_opener(urllib.request.ProxyHandler({"http": px.url}))
        _time(op, 20)
        eng.reset(secrets)
        if taint:
            eng.taint("bench")
        lat = _time(op, a.n)
        rows.append((name, lat, [e["eval_ms"] for e in eng.log if e.get("event") == "request"]))
        px.stop()
    srv.shutdown()

    p = lambda xs, q: sorted(xs)[min(len(xs) - 1, int(q * len(xs)))]
    base = st.mean(rows[0][1])
    md = [f"# Proxy latency ({a.n} requests each: GET page, GET with query, POST 1 KB JSON)\n",
          "| setup | mean ms | p50 ms | p95 ms | added vs direct (mean) | policy eval mean ms |",
          "|---|---|---|---|---|---|"]
    for name, lat, ev in rows:
        md.append(f"| {name} | {st.mean(lat):.2f} | {p(lat, .5):.2f} | {p(lat, .95):.2f} | "
                  f"{st.mean(lat) - base:+.2f} | {f'{st.mean(ev):.3f}' if ev else '-'} |")
    text = "\n".join(md) + "\n"
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(text)
    print(text)


if __name__ == "__main__":
    main()
