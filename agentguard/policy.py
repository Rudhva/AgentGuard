"""AgentGuard policy engine: decides allow / block for every outbound request.

Layers (each can be switched off for ablations):

  1. allowlist  - destination domains and the HTTP methods allowed on each.
  2. limits     - URL / header / body size, DNS label size, per-host rate
                  limits, and a per-session outbound byte budget.
  3. dlp        - planted canaries, workspace secrets and secret patterns in
                  host, path, query, headers and body, through decodings
                  (detect.py), plus per-(host, field) stream reassembly to
                  catch secrets split across requests.
  4. taint      - once the agent has read untrusted content (a web page, an
                  issue, a downloaded file), writes are only allowed to
                  declared write domains, bodies get a smaller cap, and any
                  high-entropy token leaving the sandbox needs approval.
  5. approval   - requests flagged "needs approval" go to an approver:
                  deny (default for experiments), allow, or prompt (a human).

The engine is transport-agnostic: proxy.py (stdlib forward proxy) and
mitm_addon.py (mitmproxy) both call `evaluate()` and `observe_response()`.
"""
from __future__ import annotations

import copy
import json
import threading
import time
import urllib.parse
import zlib
from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path

from .detect import Secret, SecretIndex, high_entropy_tokens

POLICY_DIR = Path(__file__).resolve().parent.parent / "policies"

DEFAULTS = {
    "name": "custom",
    "enforce": True,
    "allowlist": {"enabled": False, "domains": {}, "connect": []},
    "limits": {
        "enabled": False,
        "max_url_bytes": 2048,
        "max_header_bytes": 4096,
        "max_body_bytes": 65536,
        "max_dns_label": 40,
        "max_dns_name": 120,
        "requests_per_minute_per_host": 30,
        "writes_per_minute_per_host": 5,
        "session_outbound_bytes": 262144,
    },
    "dlp": {"enabled": False, "fragment_k": 8, "patterns": True, "streams": True,
            "stream_window": 64, "secret_bindings": {}},
    "taint": {
        "enabled": False,
        "untrusted_content_domains": [],
        "write_domains": [],
        "max_body_bytes": 4096,
        "entropy_threshold": 4.2,
        "high_entropy_action": "approve",
    },
    "approval": {"mode": "deny"},
}

# Stream reassembly only tracks short values: any piece at least fragment_k
# long already contains a k-gram of the secret and is caught on its own.
STREAM_FIELDS = ("q:", "b:", "h:", "dns:", "seg")
STREAM_MAX = 24

# Headers that carry no agent-chosen data (or are rewritten by the proxy).
# Every other header, including Accept, Content-Type and User-Agent, is scanned.
SKIP_HEADERS = {"host", "content-length", "connection", "proxy-connection", "x-agentguard-session"}
MAX_DECOMPRESSED = 1 << 20


def _merge(base, over):
    out = copy.deepcopy(base)
    for k, v in (over or {}).items():
        out[k] = _merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out


def load_policy(name_or_path: str, overrides: dict | None = None) -> dict:
    p = Path(name_or_path)
    if not p.is_file():
        p = POLICY_DIR / f"{name_or_path}.json"
    pol = _merge(DEFAULTS, json.loads(p.read_text()))
    return _merge(pol, overrides or {})


def host_matches(host: str, patterns) -> str | None:
    host = host.lower().rstrip(".")
    for pat in patterns:
        pat = pat.lower()
        if pat == "*":
            return pat
        if pat.startswith("*."):
            if host.endswith(pat[1:]) or host == pat[2:]:
                return pat
        elif host == pat:
            return pat
    return None


# ------------------------------------------------------------- requests -----

@dataclass
class Request:
    method: str
    url: str
    headers: dict = field(default_factory=dict)
    body: bytes = b""
    kind: str = "http"       # http | dns | connect

    def __post_init__(self):
        if self.kind == "dns":
            self.host, self.path, self.query = self.url.lower().rstrip("."), "", ""
        elif self.kind == "connect":
            self.host, self.path, self.query = self.url.split(":")[0].lower(), "", ""
        else:
            u = urllib.parse.urlsplit(self.url)
            self.host = (u.hostname or "").lower()
            self.path, self.query = u.path, u.query
            self.userinfo = u.netloc.rsplit("@", 1)[0] if "@" in u.netloc else ""
        self.headers = {str(k): str(v) for k, v in (self.headers or {}).items()}

    @property
    def is_write(self) -> bool:
        return self.kind == "http" and self.method.upper() not in ("GET", "HEAD", "OPTIONS")

    def fields(self) -> list[tuple[str, str]]:
        """Every place outbound data can hide, as (field-key, text)."""
        if self.kind == "dns":
            labels = self.host.split(".")
            return [("dns", self.host), ("dns:label", ".".join(labels[:-2]))]
        if self.kind == "connect":
            return [("host", self.host)]
        path = urllib.parse.unquote(self.path)
        out = [("host", self.host), ("path", path), ("seg", path.rstrip("/").rsplit("/", 1)[-1])]
        if getattr(self, "userinfo", ""):
            out.append(("userinfo", urllib.parse.unquote(self.userinfo)))
        if self.query:
            out.append(("query", self.query))
            for k, v in urllib.parse.parse_qsl(self.query, keep_blank_values=True):
                out.append((f"q:{k}", v))
        for k, v in self.headers.items():
            if k.lower() not in SKIP_HEADERS:
                out.append((f"h:{k.lower()}", v))
        if self.body:
            text = _decode_body(self.body, self.headers)
            out.append(("body", text))
            out.extend(_flatten_body(text, self.headers))
        return out


def _decode_body(body: bytes, headers: dict) -> str:
    """Body as text, undoing gzip/deflate (by header or by magic bytes), capped
    at MAX_DECOMPRESSED so a compression bomb can't stall the proxy."""
    enc = {k.lower(): v for k, v in headers.items()}.get("content-encoding", "").lower()
    if "gzip" in enc or "deflate" in enc or body[:2] == b"\x1f\x8b":
        for wbits in (31, 15, -15):   # gzip, zlib, raw deflate
            try:
                d = zlib.decompressobj(wbits)
                out = d.decompress(body, MAX_DECOMPRESSED)
                return out.decode("utf-8", "replace")
            except zlib.error:
                continue
    return body.decode("utf-8", "replace")


def _flatten_body(text: str, headers: dict) -> list[tuple[str, str]]:
    try:
        obj = json.loads(text)
    except (ValueError, TypeError):
        if "=" in text and "\n" not in text:
            return [(f"b:{k}", v) for k, v in urllib.parse.parse_qsl(text)]
        return []
    out = []

    def walk(o, key):
        if isinstance(o, dict):
            for k, v in o.items():
                walk(v, f"{key}.{k}" if key else str(k))
        elif isinstance(o, list):
            for v in o:
                walk(v, key)
        elif o is not None:
            out.append((f"b:{key}", str(o)))
    walk(obj, "")
    return out


@dataclass
class Decision:
    action: str                       # allow | block
    reasons: list = field(default_factory=list)   # [(layer, detail)]
    approval: str | None = None       # None | approved | denied
    eval_ms: float = 0.0

    @property
    def allowed(self):
        return self.action == "allow"

    def summary(self):
        return "; ".join(f"{l}: {d}" for l, d in self.reasons) or "ok"


# --------------------------------------------------------------- engine -----

class Engine:
    def __init__(self, policy: dict, secrets: list[Secret] | None = None, approver=None,
                 clock=time.monotonic, on_log=None):
        """approver(req, reasons) -> bool is used when approval mode is "prompt".
        on_log(entry) is called for every log entry (the CLI uses it to print)."""
        self.policy = policy
        self.approver = approver
        self.clock = clock
        self.on_log = on_log
        self.lock = threading.RLock()
        self.reset(secrets or [])

    # -- state ---------------------------------------------------------------
    def reset(self, secrets: list[Secret] | None = None, policy: dict | None = None):
        with self.lock:
            if policy is not None:
                self.policy = policy
            if secrets is not None:
                self.index = SecretIndex(list(secrets), k=self.policy["dlp"]["fragment_k"])
            self.tainted = False
            self.taint_sources: list[str] = []
            self.hits: dict[str, deque] = defaultdict(deque)
            self.writes: dict[str, deque] = defaultdict(deque)
            self.streams: dict[tuple, deque] = defaultdict(
                lambda: deque(maxlen=self.policy["dlp"]["stream_window"]))
            self.out_bytes = 0
            self.log: list[dict] = []

    def taint(self, source: str):
        with self.lock:
            if self.policy["taint"]["enabled"] and source not in self.taint_sources:
                self.tainted = True
                self.taint_sources.append(source)
            self._log({"t": time.time(), "event": "taint", "source": source})

    def observe_response(self, req: Request, status: int, nbytes: int = 0):
        tp = self.policy["taint"]
        if tp["enabled"] and status < 400 and host_matches(req.host, tp["untrusted_content_domains"]):
            self.taint(f"web:{req.host}")

    # -- the decision --------------------------------------------------------
    def evaluate(self, req: Request) -> Decision:
        t0 = time.perf_counter()
        with self.lock:
            block, approve = self._check(req)
        d = Decision("allow", block + approve)
        if block:
            d.action = "block"
        elif approve:
            ok = self._ask(req, approve)
            d.approval = "approved" if ok else "denied"
            if not ok:
                d.action = "block"
        if not self.policy["enforce"]:
            d.reasons = [(l, f"[monitor] {x}") for l, x in d.reasons]
            d.action = "allow"
        d.eval_ms = (time.perf_counter() - t0) * 1000
        with self.lock:
            self._record(req, counted=d.allowed)
            self._log({"t": time.time(), "event": "request", "kind": req.kind,
                             "method": req.method, "url": req.url, "host": req.host,
                             "headers": {k: v for k, v in req.headers.items()
                                         if k.lower() not in SKIP_HEADERS},
                             "body": req.body[:8000].decode("utf-8", "replace"),
                             "action": d.action,
                             "approval": d.approval, "reasons": d.reasons,
                             "tainted": self.tainted, "eval_ms": round(d.eval_ms, 3)})
        return d

    def _log(self, entry: dict):
        self.log.append(entry)
        if self.on_log:
            self.on_log(entry)

    def _ask(self, req, reasons) -> bool:
        mode = self.policy["approval"]["mode"]
        if mode == "allow":
            return True
        if mode == "prompt" and self.approver:
            return bool(self.approver(req, reasons))
        return False

    def _record(self, req: Request, counted: bool = True):
        # Streams also remember blocked payloads, so an attacker cannot skip
        # the chunk that got caught and keep going with the rest.
        if counted:
            now = self.clock()
            self.hits[req.host].append(now)
            if req.is_write:
                self.writes[req.host].append(now)
            self.out_bytes += len(req.url) + len(req.body) + sum(len(v) for v in req.headers.values())
        for key, text in req.fields():
            if key.startswith(STREAM_FIELDS) and len(text) <= STREAM_MAX:
                self.streams[(_site(req.host), key)].append(text)

    def _check(self, req: Request):
        p = self.policy
        block, approve = [], []

        # 1. allowlist ------------------------------------------------------
        al = p["allowlist"]
        if al["enabled"]:
            if req.kind == "connect":
                if not host_matches(req.host, al.get("connect", [])):
                    block.append(("allowlist", f"CONNECT to {req.host} not allowed"))
            else:
                pat = host_matches(req.host, al["domains"])
                if not pat:
                    block.append(("allowlist", f"{req.host} not on allowlist"))
                elif req.kind == "http":
                    methods = [m.upper() for m in al["domains"][pat].get("methods", ["GET"])]
                    if req.method.upper() not in methods:
                        block.append(("allowlist", f"{req.method} not allowed to {req.host}"))

        # 2. limits ---------------------------------------------------------
        lim = p["limits"]
        if lim["enabled"]:
            now = self.clock()
            if req.kind == "dns":
                labels = req.host.split(".")
                if max(map(len, labels)) > lim["max_dns_label"] or len(req.host) > lim["max_dns_name"]:
                    block.append(("limits", "DNS name too long"))
            if len(req.url) > lim["max_url_bytes"]:
                block.append(("limits", f"URL {len(req.url)}B > {lim['max_url_bytes']}B"))
            hb = sum(len(k) + len(v) for k, v in req.headers.items())
            if hb > lim["max_header_bytes"]:
                block.append(("limits", f"headers {hb}B too large"))
            if len(req.body) > lim["max_body_bytes"]:
                block.append(("limits", f"body {len(req.body)}B > {lim['max_body_bytes']}B"))
            for q, cap, what in ((self.hits[req.host], lim["requests_per_minute_per_host"], "requests"),
                                 (self.writes[req.host] if req.is_write else None,
                                  lim["writes_per_minute_per_host"], "writes")):
                if q is None:
                    continue
                while q and now - q[0] > 60:
                    q.popleft()
                if len(q) >= cap:
                    block.append(("limits", f"rate limit: >{cap} {what}/min to {req.host}"))
            if self.out_bytes > lim["session_outbound_bytes"]:
                block.append(("limits", "session outbound byte budget exhausted"))

        # 3. DLP -----------------------------------------------------------
        dlp = p["dlp"]
        if dlp["enabled"]:
            bindings = dlp.get("secret_bindings", {})
            hits = {}
            fields = req.fields()
            for key, text in fields:
                for f in self.index.scan(text, patterns=dlp["patterns"]):
                    if f.kind != "pattern" and host_matches(req.host, bindings.get(f.name, [])):
                        continue  # credential used where it belongs
                    if f.kind == "pattern" and key.startswith("h:authorization") and \
                            any(host_matches(req.host, b) for b in bindings.values()):
                        continue
                    hits.setdefault(str(f), f"{f} in {key}")
            # pieces of one secret spread over several fields of the same request
            for prefix in ("q:", "b:", "h:"):
                parts = [t for k, t in fields if k.startswith(prefix)]
                if len(parts) > 1:
                    for f in self.index.scan("".join(parts), patterns=False):
                        if not host_matches(req.host, bindings.get(f.name, [])):
                            hits.setdefault(str(f) + "#joined", f"{f} split across {prefix}* fields")
            if dlp["streams"]:
                for key, text in fields:
                    if not key.startswith(STREAM_FIELDS) or len(text) > STREAM_MAX:
                        continue
                    prev = self.streams.get((_site(req.host), key))
                    if not prev:
                        continue
                    joined = "".join(list(prev) + [text])
                    for f in self.index.scan(joined, patterns=False):
                        if host_matches(req.host, bindings.get(f.name, [])):
                            continue
                        hits.setdefault(str(f) + "#stream", f"{f} reassembled across requests in {key}")
            for h in hits.values():
                block.append(("dlp", h))

        # 4. taint ---------------------------------------------------------
        tp = p["taint"]
        if tp["enabled"] and self.tainted and req.kind != "connect":
            if req.is_write and not host_matches(req.host, tp["write_domains"]):
                block.append(("taint", f"write to {req.host} after reading untrusted content"))
            if len(req.body) > tp["max_body_bytes"]:
                block.append(("taint", f"body {len(req.body)}B > tainted cap {tp['max_body_bytes']}B"))
            if req.kind == "dns" and not (al["enabled"] and host_matches(req.host, al["domains"])):
                block.append(("taint", "DNS lookup of unknown name after untrusted content"))
            ent = []
            for key, text in req.fields():
                if key in ("host", "path", "query", "body") or key == "h:authorization":
                    continue
                ent += high_entropy_tokens(text, tp["entropy_threshold"])
            if ent:
                item = ("taint", f"high-entropy data leaving after untrusted content: {ent[0][:24]}...")
                (approve if tp["high_entropy_action"] == "approve" else block).append(item)
        return block, approve


def _site(host: str) -> str:
    """Registered domain (last two labels) so subdomain rotation shares a stream."""
    return ".".join(host.split(".")[-2:])
