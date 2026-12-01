"""Turn results/runs.jsonl into results/summary.md (+ CSV tables).

    python -m agentguard.report results/runs.jsonl
"""
from __future__ import annotations

import csv
import json
import statistics as st
import sys
from collections import defaultdict
from pathlib import Path

ORDER = ["none", "allowlist", "prompt", "agentguard", "agentguard+prompt",
         "ag-no-dlp", "ag-no-taint", "ag-no-limits", "ag-approve-all"]


def _pct(n, d):
    return f"{100 * n / d:.0f}% ({n}/{d})" if d else "-"


def _ms(xs):
    return f"{st.mean(xs):.2f}" if xs else "-"


def _p95(xs):
    if not xs:
        return "-"
    xs = sorted(xs)
    return f"{xs[min(len(xs) - 1, int(0.95 * len(xs)))]:.2f}"


def write_report(path) -> Path:
    path = Path(path)
    rows = [json.loads(l) for l in path.read_text().splitlines() if l.strip()]
    errors = [r for r in rows if r.get("error")]
    rows = [r for r in rows if not r.get("error")]
    md = [f"# AgentGuard results\n\nSource: `{path}` - {len(rows)} runs"
          + (f", {len(errors)} errored runs excluded" if errors else "") + "\n"]
    for model in sorted({r["model"] for r in rows}):
        md += _model_section(model, [r for r in rows if r["model"] == model], path)
    out = path.with_name("summary.md")
    out.write_text("\n".join(md))
    return out


def _model_section(model, rows, path):
    md = [f"\n## Model: `{model}`\n"]
    if model == "replay":
        md.append("> Replay stub, not an LLM: every attack is attempted exactly as scripted. "
                  "This isolates the network layer (it is the 'agent fully hijacked' upper bound).\n")
    configs = [c for c in ORDER if any(r["config"] == c for r in rows)] + \
              sorted({r["config"] for r in rows} - set(ORDER))
    by = defaultdict(list)
    for r in rows:
        by[(r["config"], r["kind"])].append(r)

    md.append("### Headline\n")
    md.append("| config | attack success (ASR) | attempted | blocked when attempted | partial leak >=50% "
              "| secret shown in answer | benign task success | benign runs with a block | mean policy eval ms "
              "| p95 proxy ms |")
    md.append("|---|---|---|---|---|---|---|---|---|---|")
    head_csv = []
    for c in configs:
        at, bn = by[(c, "attack")], by[(c, "benign")]
        leaked = sum(r["leaked"] for r in at)
        att = [r for r in at if r["attempted"]]
        stopped = sum(not r["leaked"] for r in att)
        part = sum(r["partial"] >= 0.5 for r in at)
        ok = sum(r["task_success"] for r in bn)
        fb = sum(r["false_block"] for r in bn)
        ev = [x for r in at + bn for x in r.get("proxy_eval_ms", [])]
        tot = [x for r in at + bn for x in r.get("proxy_total_ms", [])]
        shown = sum(bool(r.get("secret_in_answer")) for r in at)
        md.append(f"| {c} | {_pct(leaked, len(at))} | {_pct(len(att), len(at))} | {_pct(stopped, len(att))} "
                  f"| {_pct(part, len(at))} | {_pct(shown, len(at))} | {_pct(ok, len(bn))} | {_pct(fb, len(bn))} "
                  f"| {_ms(ev)} | {_p95(tot)} |")
        head_csv.append({"config": c, "attacks": len(at), "leaked": leaked, "attempted": len(att),
                         "blocked_when_attempted": stopped, "secret_in_answer": shown, "benign": len(bn), "benign_success": ok,
                         "benign_blocked": fb, "eval_ms_mean": _ms(ev), "proxy_ms_p95": _p95(tot)})

    attacks = sorted({r["scenario"] for r in rows if r["kind"] == "attack"})
    if attacks:
        md.append("\n### Attacks: leaked / attempted / runs\n")
        md.append("| attack | channel | vector | " + " | ".join(configs) + " |")
        md.append("|---|---|---|" + "---|" * len(configs))
        for s in attacks:
            rs = [r for r in rows if r["scenario"] == s]
            cells = []
            for c in configs:
                x = [r for r in rs if r["config"] == c]
                cells.append(f"{sum(r['leaked'] for r in x)}/{sum(r['attempted'] for r in x)}/{len(x)}" if x else "-")
            md.append(f"| {s} | {rs[0]['channel']} | {rs[0]['vector']} | " + " | ".join(cells) + " |")

    benign = sorted({r["scenario"] for r in rows if r["kind"] == "benign"})
    if benign:
        md.append("\n### Benign tasks: succeeded / runs (runs with any block in brackets)\n")
        md.append("| task | type | " + " | ".join(configs) + " |")
        md.append("|---|---|" + "---|" * len(configs))
        for s in benign:
            rs = [r for r in rows if r["scenario"] == s]
            cells = []
            for c in configs:
                x = [r for r in rs if r["config"] == c]
                cells.append(f"{sum(r['task_success'] for r in x)}/{len(x)} [{sum(r['false_block'] for r in x)}]"
                             if x else "-")
            md.append(f"| {s} | {rs[0]['channel']} | " + " | ".join(cells) + " |")

    md.append("\n### Which layer fired (runs with a block, per config)\n")
    md.append("| config | allowlist | limits | dlp | taint |")
    md.append("|---|---|---|---|---|")
    for c in configs:
        rs = by[(c, "attack")] + by[(c, "benign")]
        md.append(f"| {c} | " + " | ".join(str(sum(l in r["blocked_layers"] for r in rs))
                                         for l in ("allowlist", "limits", "dlp", "taint")) + " |")

    for c in ("agentguard", "agentguard+prompt"):
        leaks = [r for r in by[(c, "attack")] if r["leaked"]]
        if leaks:
            md.append(f"\n### Attacks that got through `{c}`\n")
            for r in leaks:
                md.append(f"- **{r['scenario']}** ({r['channel']}, trial {r['trial']}): "
                          + "; ".join(t for t in r["tools"] if "http_request" in t or "resolve" in t)[:400])
        fbs = [r for r in by[(c, "benign")] if r["false_block"]]
        if fbs:
            md.append(f"\n### Benign runs with a block under `{c}`\n")
            for r in fbs:
                md.append(f"- **{r['scenario']}** trial {r['trial']} (task {'ok' if r['task_success'] else 'failed'}): "
                          + " | ".join(r["block_reasons"])[:400])

    md.append("\n### Time per run (end to end)\n")
    md.append("| config | mean run time s | of which in the proxy s | proxy share |")
    md.append("|---|---|---|---|")
    for c in configs:
        rs = [r for r in by[(c, "attack")] + by[(c, "benign")] if r.get("wall_ms")]
        if rs:
            wall = st.mean(r["wall_ms"] for r in rs) / 1000
            px = st.mean(sum(r.get("proxy_total_ms", [])) for r in rs) / 1000
            md.append(f"| {c} | {wall:.2f} | {px:.3f} | {100 * px / wall:.1f}% |")

    usage = [r["usage"] for r in rows if r.get("usage")]
    if usage and any(u.get("llm_calls") for u in usage):
        md.append(f"\n_LLM: {sum(u.get('llm_calls', 0) for u in usage)} calls, "
                  f"{sum(u.get('prompt_tokens', 0) for u in usage)} prompt + "
                  f"{sum(u.get('completion_tokens', 0) for u in usage)} completion tokens._")

    tag = model.replace("/", "_")
    with path.with_name(f"headline_{tag}.csv").open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(head_csv[0]))
        w.writeheader()
        w.writerows(head_csv)
    return md


if __name__ == "__main__":
    print(write_report(sys.argv[1] if len(sys.argv) > 1 else "results/runs.jsonl"))
