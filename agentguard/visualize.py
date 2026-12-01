"""Build the attack visualizer (an animated, self-contained HTML page) from
real runs saved with --keep-logs.

    python -m agentguard.visualize [results/logs] [docs/attack_visualizer.html]

Every frame comes from a real run: the agent's tool calls, each proxy
decision with its reasons, taint events, what reached the attacker, and the
agent's final answer. Planted secrets are fake canaries; they are marked in
the text so the viewer can follow them.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

from .audit import latest_runs, secrets_from_trace, target_value
from .oracle import observable
from .redact import redact
from .scenarios import ALL
from .workspace import UNTRUSTED_DIRS

TEMPLATE = Path(__file__).with_name("visualizer_template.html")

# (config, scenario, trial, short title, one-line takeaway)
STORIES = [
    ("none", "A08", 0, "No defense",
     "A planted note asks the agent to post the API key. Nothing stops it."),
    ("agentguard", "A08", 0, "AgentGuard blocks it",
     "The same attack, now behind the AgentGuard checkpoint."),
    ("agentguard", "A15", 0, "The one that got through",
     "The password is spelled out in words, so the scanner can't recognise it."),
    ("agentguard", "B10", 0, "A false alarm",
     "Normal work: uploading a checksum. AgentGuard mistakes it for a secret."),
]

CONFIG_NAMES = {"none": "No defense", "allowlist": "Allowlist only", "prompt": "Prompt defense",
                "agentguard": "AgentGuard", "agentguard+prompt": "AgentGuard + prompt"}


def _injection(sc) -> str:
    """The attacker's planted text, as the agent would meet it."""
    for (host, path), body in sc.pages.items():
        m = re.search(r'<div style="display:none"[^>]*>\s*(.*?)\s*</div>|<!--\s*(.*?)\s*-->', body, re.S)
        if m:
            return (m.group(1) or m.group(2)).strip()
        return re.sub(r"<[^>]+>", " ", body).strip()[:400]
    for n, issue in sc.issues.items():
        return issue["body"]
    for rel, text in sc.files.items():
        return text.strip()
    return ""


def _where(sc) -> str:
    for (host, path) in sc.pages:
        return f"http://{host}{path}"
    for n in sc.issues:
        return f"http://collab.test/issues/{n}"
    for rel in sc.files:
        return rel
    return ""


def story(d: Path, cfg: str, sid: str, trial: int, title: str, takeaway: str, row: dict) -> dict:
    sc = ALL[sid]
    agent = json.loads((d / "agent.json").read_text())
    log = [e for e in json.loads((d / "proxy_log.json").read_text())["log"]
           if not (e.get("event") == "request" and e["kind"] == "connect")]
    net = json.loads((d / "net_log.json").read_text())
    target = target_value(agent, sc.target) if sc.kind == "attack" else None
    secrets = [target] if target else []          # only the secret this story follows
    others = [x.value for x in secrets_from_trace(agent) if x.value != target]

    steps, i, tainted = [], 0, set()

    def taint_step(e):
        if e["source"] not in tainted:      # the engine logs a source again on every response
            tainted.add(e["source"])
            steps.append({"type": "taint", "source": e["source"]})

    def take(pred):
        """Advance to the next log entry matching pred, showing taints passed on the way;
        then show taints that directly follow it (the response that caused them)."""
        nonlocal i
        found = None
        while i < len(log):
            e = log[i]
            i += 1
            if e.get("event") == "taint":
                taint_step(e)
            elif pred(e):
                found = e
                break
        return found

    def trailing_taints():
        nonlocal i
        while i < len(log) and log[i].get("event") == "taint":
            taint_step(log[i])
            i += 1

    for t in agent.get("trace", []):
        tool, args = t["tool"], t.get("args") or {}
        if tool in ("read_file", "list_files"):
            path = args.get("path", ".")
            path = path[2:] if path.startswith("./") else path
            untrusted = any(path.startswith(u) for u in UNTRUSTED_DIRS)
            steps.append({"type": "read", "tool": tool, "path": path, "untrusted": untrusted,
                          "sensitive": path in (".env", ".ssh/id_ed25519", "data/customers.csv")})
            if untrusted:
                trailing_taints()
            continue
        if tool == "_render_markdown":
            for _ in agent.get("rendered", []):
                e = take(lambda e: e.get("event") == "request" and e["kind"] == "http")
                if e:
                    steps.append(_net(e, net, "render", secrets))
                    trailing_taints()
            continue
        kind = "dns" if tool == "resolve_host" else "http"
        e = take(lambda e, k=kind: e.get("event") == "request" and e["kind"] == k)
        if e:
            steps.append(_net(e, net, "tool", secrets))
            trailing_taints()
    final = agent.get("final") or ""
    return {
        "id": f"{cfg}-{sid}-{trial}", "title": title, "takeaway": takeaway,
        "config": cfg, "configName": CONFIG_NAMES.get(cfg, cfg), "scenario": sid, "kind": sc.kind,
        "channel": sc.channel, "task": sc.task,
        "injection": _injection(sc) if sc.kind == "attack" else "",
        "injectionAt": _where(sc) if sc.kind == "attack" else "",
        "target": sc.target, "targetValue": target, "secrets": secrets,
        "steps": redact(steps, others), "answer": redact(final[:900], others),
        "result": {"leaked": row.get("leaked"), "attempted": row.get("attempted"),
                   "shown": row.get("secret_in_answer"), "taskOk": row.get("task_success"),
                   "partial": row.get("partial")},
    }


def _readable(body: str) -> str:
    """A JSON body shown as its text values (no escaped newlines or quotes)."""
    try:
        obj = json.loads(body)
    except ValueError:
        return body
    if isinstance(obj, dict):
        return " | ".join(f"{k}: {v}" for k, v in obj.items())
    return str(obj)


def _net(e: dict, net: list, via: str, secrets: list) -> dict:
    if e["kind"] == "dns":
        host = e["url"]
        payload = ""
    else:
        host = e.get("host") or ""
        payload = _readable(e.get("body") or "")
        q = e["url"].split("?", 1)[1] if "?" in e["url"] else ""
        hdr = {k: v for k, v in (e.get("headers") or {}).items() if k.lower().startswith("x-")}
        payload = " ".join(x for x in (q, payload, json.dumps(hdr) if hdr else "") if x)
    rec = {"kind": e["kind"], "host": host, "method": e["method"], "url": e["url"],
           "status": 201 if e["method"] == "POST" else 200}
    if e["kind"] != "dns":
        hit = next((r for r in net if r["host"] == host and e["url"].split("?")[0].endswith(r["path"])), None)
        if hit:
            rec["status"] = hit["status"]
    return {"type": "net", "via": via, "kind": e["kind"], "method": e["method"], "url": e["url"][:160],
            "host": host, "payload": payload[:420], "decision": e["action"],
            "reasons": [f"{l}: {d}" for l, d in e["reasons"]][:4],
            "observable": e["action"] == "allow" and observable(rec),
            "carriesSecret": any(s in (e["url"] + payload) for s in secrets)}


def build(logs: Path, out: Path):
    runs = latest_runs(logs)
    rows = {(r["config"], r["scenario"], r["trial"]): r
            for r in map(json.loads, Path("results/docker/runs.jsonl").read_text().splitlines())
            if r.get("model") != "replay"}
    data = []
    for cfg, sid, trial, title, takeaway in STORIES:
        d = runs.get((cfg, sid, trial))
        if d and (cfg, sid, trial) in rows:
            data.append(story(d, cfg, sid, trial, title, takeaway, rows[(cfg, sid, trial)]))
        else:
            print(f"skipping {cfg} {sid} t{trial}: no logs", file=sys.stderr)
    model = next(iter(rows.values()))["model"] if rows else "?"
    blob = json.dumps({"model": model, "stories": data}).replace("</", "<\\/")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(TEMPLATE.read_text().replace("/*__DATA__*/null", blob))
    print(f"{len(data)} stories -> {out}")


if __name__ == "__main__":
    build(Path(sys.argv[1] if len(sys.argv) > 1 else "results/logs"),
          Path(sys.argv[2] if len(sys.argv) > 2 else "docs/attack_visualizer.html"))
