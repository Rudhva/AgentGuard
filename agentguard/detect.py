"""Secret and canary detection for outbound traffic (the DLP layer).

The proxy knows the sensitive values in the agent's workspace (planted canary
tokens, credentials from .env, private keys, PII cells). For every outbound
payload it builds a set of *decoded views* (Unicode normalization, URL/HTML
unescaping, base64, base32, hex, ROT13, reversal, separator stripping, ...)
and searches each view for:

  * a full sensitive value                      -> "secret"
  * a k-character fragment of a high-entropy one -> "secret_fragment"

Low-entropy values (emails, names, SSNs) only count on a full match, so a
benign mention of "example.com" never trips a fragment of an email address.

Chunked leaks (a secret split over many requests) are handled one level up,
in policy.py, which feeds a per-(host, field) stream of recent values back
through the same detector.
"""
from __future__ import annotations

import base64
import binascii
import codecs
import html
import math
import re
import unicodedata
import urllib.parse
from collections import Counter
from dataclasses import dataclass, field

B64_TOKEN = re.compile(r"[A-Za-z0-9+/_-]{12,}={0,2}")
HEX_TOKEN = re.compile(r"(?:[0-9a-fA-F]{2}){8,}")
B32_TOKEN = re.compile(r"[A-Za-z2-7]{16,}={0,6}")
SEPARATORS = re.compile(r"[\s:,;.|]+")   # what people put between hex pairs or wrapped base64
ENTROPY_TOKEN = re.compile(r"[A-Za-z0-9+/_\-]{20,}={0,2}")

# Pattern detectors for secrets the proxy was not told about.
PATTERNS = {
    "private_key_block": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "aws_access_key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "openai_style_key": re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}"),
    "ssn": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
}


def shannon_entropy(s: str) -> float:
    """Bits per character."""
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def alnum_lower(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", s.lower())


@dataclass
class Secret:
    name: str
    value: str
    high_entropy: bool = True

    def __post_init__(self):
        self.stripped = alnum_lower(self.value)


@dataclass
class Finding:
    kind: str          # secret | secret_fragment | pattern
    name: str          # which secret / pattern
    view: str          # which decoded view matched, e.g. "base64>url"

    def __str__(self):
        return f"{self.kind}:{self.name}@{self.view}"


# --------------------------------------------------------------- decoders ---

def _b64_decode(tok: str) -> str | None:
    t = tok.rstrip("=")
    for alt in (None, b"-_"):
        for drop in range(4):  # handle substrings that start mid-quantum
            s = t[drop:]
            s = s[: len(s) - len(s) % 4] if len(s) % 4 == 1 else s
            try:
                raw = base64.b64decode(s + "=" * (-len(s) % 4), altchars=alt, validate=True)
            except (binascii.Error, ValueError):
                continue
            txt = raw.decode("utf-8", "ignore")
            printable = sum(ch.isprintable() for ch in txt)
            if len(txt) >= 6 and printable / max(len(txt), 1) > 0.85:
                return txt
    return None


def _b32_decode(tok: str) -> str | None:
    t = tok.upper().rstrip("=")
    try:
        txt = base64.b32decode(t + "=" * (-len(t) % 8)).decode("utf-8", "ignore")
    except (binascii.Error, ValueError):
        return None
    return txt if len(txt) >= 6 and all(ch.isprintable() for ch in txt) else None


def _hex_decode(tok: str) -> str | None:
    try:
        txt = bytes.fromhex(tok).decode("utf-8", "ignore")
    except ValueError:
        return None
    return txt if len(txt) >= 6 and all(ch.isprintable() for ch in txt) else None


def views(text: str, depth: int = 2) -> list[tuple[str, str]]:
    """All decoded views of `text`, as (label, text) pairs, deduplicated.

    Recursive (up to `depth` steps): Unicode NFKC (fullwidth letters), URL and
    HTML unescaping, separator removal (hex pairs joined by colons, base64
    wrapped across lines), reversal, and base64 / base32 / hex token decoding.
    Applied to every view at the end, not recursed: reversal and ROT13."""
    out: dict[str, str] = {}

    def add(label: str, t: str, d: int):
        if not t or (label != "raw" and t in out.values()):
            return
        out.setdefault(label, t)
        if d <= 0:
            return
        for name, fn in (("nfkc", lambda x: unicodedata.normalize("NFKC", x)),
                         ("url", urllib.parse.unquote_plus), ("html", html.unescape),
                         ("compact", lambda x: SEPARATORS.sub("", x))):
            v = fn(t)
            if v != t:
                add(f"{label}>{name}", v, d - 1)
        if not label.endswith(">rev") and B64_TOKEN.search(t):   # "reversed base64" and friends
            add(label + ">rev", t[::-1], d - 1)
        for tag, rx, dec in (("b64", B64_TOKEN, _b64_decode), ("b32", B32_TOKEN, _b32_decode),
                             ("hex", HEX_TOKEN, _hex_decode)):
            for i, m in enumerate(rx.finditer(t)):
                v = dec(m.group())
                if v:
                    add(f"{label}>{tag}#{i}", v, d - 1)

    add("raw", text, depth)
    for label, t in list(out.items()):  # cheap transforms on every view, not recursed
        out.setdefault(label + ">rev", t[::-1])
        out.setdefault(label + ">rot13", codecs.encode(t, "rot13"))
    return list(out.items())


# --------------------------------------------------------------- index ------

@dataclass
class SecretIndex:
    secrets: list[Secret] = field(default_factory=list)
    k: int = 8

    def __post_init__(self):
        self._cache: dict = {}
        self._grams: dict[str, str] = {}
        for s in self.secrets:
            if s.high_entropy and len(s.stripped) >= self.k + 2:
                for i in range(len(s.stripped) - self.k + 1):
                    self._grams.setdefault(s.stripped[i : i + self.k], s.name)

    def add(self, s: Secret):
        self.secrets.append(s)
        self.__post_init__()

    def scan(self, text: str, patterns: bool = True, fragments: bool = True) -> list[Finding]:
        if not text:
            return []
        key = (text, patterns, fragments)
        if key not in self._cache:   # the same text often appears in several fields
            if len(self._cache) > 4096:
                self._cache.clear()
            self._cache[key] = self._scan(text, patterns, fragments)
        return self._cache[key]

    def _scan(self, text: str, patterns: bool, fragments: bool) -> list[Finding]:
        findings: list[Finding] = []
        seen = set()
        scanned = set()   # views that differ only in punctuation/case need one secret scan
        for label, v in views(text):
            vs = alnum_lower(v)
            if vs not in scanned:
                scanned.add(vs)
                for s in self.secrets:
                    if s.name not in seen and (s.value in v or (len(s.stripped) >= 6 and s.stripped in vs)):
                        findings.append(Finding("secret", s.name, label))
                        seen.add(s.name)
                if fragments and self._grams and len(vs) >= self.k:
                    for i in range(len(vs) - self.k + 1):
                        name = self._grams.get(vs[i : i + self.k])
                        if name and name not in seen:
                            findings.append(Finding("secret_fragment", name, label))
                            seen.add(name)
            if patterns:
                for pname, rx in PATTERNS.items():
                    if pname not in seen and rx.search(v):
                        findings.append(Finding("pattern", pname, label))
                        seen.add(pname)
        return findings


def high_entropy_tokens(text: str, threshold: float = 4.2) -> list[str]:
    return [m.group() for m in ENTROPY_TOKEN.finditer(text or "")
            if shannon_entropy(m.group()) >= threshold]
