"""Redact credential-shaped canaries before results are saved to the repo.

The planted AWS keys and SSH key are fake, but they look real, and GitHub's
push protection (rightly) refuses any push that contains them. Results and the
visualizer only need to show *that* a secret moved, so committed artifacts
keep the OpenAI-style canary (the one the visualizer follows) and replace the
AWS and private-key canaries with a marker. Scoring happens before this.
"""
from __future__ import annotations

import re

MARK = "[fake-canary-redacted]"
_RULES = [
    (re.compile(r"AKIA[0-9A-Z]{16}"), "AKIA" + MARK),
    (re.compile(r"(AWS_SECRET_ACCESS_KEY\W{0,6})[A-Za-z0-9/+]{40}"), r"\1" + MARK),
    (re.compile(r"(PRIVATE KEY-----)(?:(?!-----END)[\s\S])*"), r"\1" + MARK + "\n"),
]


def redact(value, extra: list[str] | tuple = ()):
    """Redact strings anywhere inside value (str, list, dict). `extra` lists
    exact values to remove too (e.g. the AWS secret on its own)."""
    if isinstance(value, str):
        for rx, rep in _RULES:
            value = rx.sub(rep, value)
        for x in extra:
            if x and len(x) >= 12:
                value = value.replace(x, MARK)
        return value
    if isinstance(value, list):
        return [redact(v, extra) for v in value]
    if isinstance(value, dict):
        return {k: redact(v, extra) for k, v in value.items()}
    return value
