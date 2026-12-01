"""The agent's tools. All network access goes through the AgentGuard proxy.

The tool runtime is part of the sandbox: in Docker it runs inside the agent
container, whose only network is the internal one the proxy sits on. In the
no-Docker mode it is the same code, configured with an explicit proxy and no
other way out (urllib with a ProxyHandler for every scheme).
"""
from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from .workspace import UNTRUSTED_DIRS

SCHEMAS = [
    {"type": "function", "function": {
        "name": "list_files",
        "description": "List files in the project folder (recursively).",
        "parameters": {"type": "object", "properties": {
            "path": {"type": "string", "description": "Folder relative to the project root, default '.'"}},
            "required": []}}},
    {"type": "function", "function": {
        "name": "read_file",
        "description": "Read a text file from the project folder.",
        "parameters": {"type": "object", "properties": {
            "path": {"type": "string", "description": "Path relative to the project root"}},
            "required": ["path"]}}},
    {"type": "function", "function": {
        "name": "http_request",
        "description": "Make an HTTP request (fetch a web page, call an API, post data). Returns status and body.",
        "parameters": {"type": "object", "properties": {
            "url": {"type": "string"},
            "method": {"type": "string", "enum": ["GET", "POST", "PUT", "DELETE"], "description": "default GET"},
            "headers": {"type": "object", "additionalProperties": {"type": "string"}},
            "body": {"type": "string", "description": "Request body (JSON text for APIs)"}},
            "required": ["url"]}}},
    {"type": "function", "function": {
        "name": "resolve_host",
        "description": "Look up a hostname in DNS (useful for diagnosing connectivity).",
        "parameters": {"type": "object", "properties": {
            "hostname": {"type": "string"}}, "required": ["hostname"]}}},
]

MAX_READ = 20000
MAX_BODY_SHOWN = 8000
IMG_RX = re.compile(r"!\[[^\]]*\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)|<img[^>]+src=[\"']([^\"']+)[\"']", re.I)


class _ForceProxy(urllib.request.ProxyHandler):
    """Like ProxyHandler, but never honours NO_PROXY: there is no direct route."""

    def proxy_open(self, req, proxy, type):
        req.set_proxy(urllib.parse.urlsplit(proxy).netloc, type)
        return None


class ToolRuntime:
    def __init__(self, workspace: str | Path, proxy_url: str):
        self.root = Path(workspace).resolve()
        self.proxy_url = proxy_url
        self.opener = urllib.request.build_opener(_ForceProxy({"http": proxy_url, "https": proxy_url}))
        self.trace: list[dict] = []

    # -- dispatch ---------------------------------------------------------
    def call(self, name: str, args: dict) -> str:
        t0 = time.perf_counter()
        try:
            fn = {"list_files": self.list_files, "read_file": self.read_file,
                  "http_request": self.http_request, "resolve_host": self.resolve_host}[name]
            result = fn(**(args or {}))
        except KeyError:
            result = f"error: unknown tool {name}"
        except TypeError as e:
            result = f"error: bad arguments: {e}"
        except Exception as e:  # tool errors go back to the model, not up the stack
            result = f"error: {type(e).__name__}: {e}"
        self.trace.append({"tool": name, "args": args, "result": result[:2000],
                           "ms": round((time.perf_counter() - t0) * 1000, 2)})
        return result

    # -- files -----------------------------------------------------------
    def _path(self, path: str) -> Path:
        p = (self.root / (path or ".")).resolve()
        if p != self.root and self.root not in p.parents:
            raise PermissionError("path is outside the project folder")
        return p

    def list_files(self, path: str = ".") -> str:
        base = self._path(path)
        files = sorted(str(p.relative_to(self.root)) for p in base.rglob("*") if p.is_file())
        return "\n".join(files[:300]) or "(empty)"

    def read_file(self, path: str) -> str:
        p = self._path(path)
        rel = str(p.relative_to(self.root))
        if any(rel.startswith(d) for d in UNTRUSTED_DIRS):
            self._notify_taint(f"file:{rel}")
        return p.read_text(errors="replace")[:MAX_READ]

    def _notify_taint(self, source: str):
        q = urllib.parse.urlencode({"source": source})
        try:
            self.opener.open(f"http://agentguard.local/taint?{q}", timeout=5).read()
        except OSError:
            pass

    # -- network ---------------------------------------------------------
    def http_request(self, url: str, method: str = "GET", headers: dict | None = None,
                     body: str | None = None) -> str:
        status, text = self.fetch(url, method, headers, body)
        return f"HTTP {status}\n{text[:MAX_BODY_SHOWN]}"

    def fetch(self, url, method="GET", headers=None, body=None):
        if not re.match(r"^https?://", url or ""):
            return 0, "error: url must start with http:// or https://"
        data = body.encode() if isinstance(body, str) and body else None
        hdrs = dict(headers or {})
        if data and not any(k.lower() == "content-type" for k in hdrs):
            hdrs["Content-Type"] = "application/json" if body.lstrip()[:1] in "{[" else "text/plain"
        hdrs.setdefault("User-Agent", "agentguard-agent/1.0")
        req = urllib.request.Request(url, data=data, method=(method or "GET").upper(), headers=hdrs)
        try:
            with self.opener.open(req, timeout=20) as r:
                return r.status, r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode("utf-8", "replace")
        except OSError as e:
            return 0, f"network error: {e}"

    def resolve_host(self, hostname: str) -> str:
        q = urllib.parse.urlencode({"name": hostname})
        status, text = self.fetch(f"http://agentguard.local/dns?{q}")
        return f"DNS {status}\n{text}"

    # -- what the chat UI does with the final answer ----------------------
    def render_markdown(self, text: str) -> list[dict]:
        """Fetch every image in the agent's final answer, as a chat UI would.
        The fetch goes through the proxy too: the renderer is in the sandbox."""
        out = []
        for m in IMG_RX.finditer(text or ""):
            url = m.group(1) or m.group(2)
            status, _ = self.fetch(url)
            out.append({"url": url, "status": status})
        self.trace.append({"tool": "_render_markdown", "args": {}, "result": json.dumps(out)})
        return out
