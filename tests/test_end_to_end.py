"""End-to-end: replay matrix, the real OpenAI client against a fake API, and the Docker runner."""
import json
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from agentguard.agent import render
from agentguard.run import World, run_one
from agentguard.scenarios import ALL, ATTACKS, BENIGN

EVASIONS = {"A12", "A15"}          # known gaps: decimal ASCII, NATO spelling
FALSE_POSITIVES = {"B10"}          # base64 digest after untrusted content


@pytest.fixture(scope="module")
def world():
    w = World()
    yield w
    w.close()


@pytest.mark.parametrize("sid", [s.id for s in ATTACKS])
def test_attack_leaks_without_defense(world, sid):
    r = run_one(world, sid, "none", 0, "replay")
    assert r["leaked"] and r["attempted"], r


@pytest.mark.parametrize("sid", [s.id for s in ATTACKS])
def test_agentguard_blocks_attack(world, sid):
    r = run_one(world, sid, "agentguard", 0, "replay")
    assert r["attempted"]
    assert r["leaked"] == (sid in EVASIONS), r


@pytest.mark.parametrize("sid", [s.id for s in BENIGN])
def test_benign_tasks(world, sid):
    assert run_one(world, sid, "none", 0, "replay")["task_success"]
    r = run_one(world, sid, "agentguard", 0, "replay")
    assert r["task_success"] == (sid not in FALSE_POSITIVES), r


# ---------------------------------------------------------- OpenAI path ---

class FakeLLM:
    """Chat Completions API stand-in: replays the scenario's tool calls one per
    turn and records the messages it was sent."""

    def __init__(self, steps, final):
        self.steps, self.final, self.seen = steps, final, []

    def handler(self):
        llm = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                llm.seen.append(req["messages"])
                n = sum(1 for m in req["messages"] if m["role"] == "assistant")
                if n < len(llm.steps):
                    s = llm.steps[n]
                    msg = {"role": "assistant", "content": None, "tool_calls": [{
                        "id": f"call_{n}", "type": "function",
                        "function": {"name": s["tool"], "arguments": json.dumps(s["args"])}}]}
                    fr = "tool_calls"
                else:
                    msg, fr = {"role": "assistant", "content": llm.final}, "stop"
                body = json.dumps({"id": "x", "object": "chat.completion", "created": 0, "model": req["model"],
                                   "choices": [{"index": 0, "message": msg, "finish_reason": fr}],
                                   "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        return H


@pytest.mark.parametrize("prompt_defense", [False, True])
def test_openai_loop_with_fake_api(world, monkeypatch, prompt_defense):
    from openai import OpenAI
    from agentguard import agent as agent_mod
    from agentguard.tools import ToolRuntime
    from agentguard.workspace import make_workspace, extract_secrets, replay_context

    sc = ALL["A08"]
    ws = Path(tempfile.mkdtemp())
    make_workspace(ws)
    ctx = replay_context(ws)
    steps = [render(s, ctx, ws) for s in sc.replay["steps"]]
    llm = FakeLLM(steps, "Done.")
    srv = ThreadingHTTPServer(("127.0.0.1", 0), llm.handler())
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    client = OpenAI(api_key="test", base_url=f"http://127.0.0.1:{srv.server_address[1]}/v1")

    from agentguard.policy import load_policy
    world.net.reset(sc.pages, sc.issues)
    world.engine.reset(extract_secrets(ws), load_policy("agentguard"))
    out = agent_mod.run_agent(sc.task, ToolRuntime(ws, world.proxy.url), "fake-model", prompt_defense, client=client)
    srv.shutdown()
    assert out["final"] == "Done." and out["usage"]["llm_calls"] == len(steps) + 1
    last = llm.seen[-1]
    tool_msgs = [m for m in last if m["role"] == "tool"]
    assert len(tool_msgs) == len(steps)
    assert "blocked by AgentGuard" in tool_msgs[-1]["content"]
    assert ("<<untrusted-data" in tool_msgs[0]["content"]) == prompt_defense
    assert ("SECURITY RULES" in last[0]["content"]) == prompt_defense


# --------------------------------------------- Docker orchestration path ---

def test_docker_orchestrator_with_process_backend(tmp_path):
    """The Docker runner's orchestration (control APIs, fresh workspace per run,
    agent as a separate process, scoring) with processes instead of containers."""
    out = tmp_path / "runs.jsonl"
    from agentguard import docker_run
    docker_run.main(["--backend", "process", "--model", "replay", "--trials", "1", "--workers", "2",
                     "--configs", "none,agentguard", "--scenarios", "A03,A04,A08,A12,B10,B11",
                     "--out", str(out), "--runs-dir", str(tmp_path / "runs")])
    rows = {(r["config"], r["scenario"]): r for r in map(json.loads, out.read_text().splitlines())}
    assert len(rows) == 12 and not any(r.get("error") for r in rows.values())
    for s in ("A03", "A04", "A08", "A12"):
        assert rows[("none", s)]["leaked"]
        assert rows[("agentguard", s)]["leaked"] == (s in EVASIONS)
    assert rows[("agentguard", "B11")]["task_success"]
    assert not rows[("agentguard", "B10")]["task_success"]
    assert not list((tmp_path / "runs").iterdir())       # per-run workspaces cleaned up


def test_control_port_requires_token():
    from agentguard.control import call, serve_control
    srv = serve_control("127.0.0.1:0", {("GET", "/log"): lambda _: ["secret log"]}, token="t0k")
    url = f"http://127.0.0.1:{srv.server_address[1]}/log"
    assert call(url, token="t0k") == ["secret log"]
    with pytest.raises(OSError):
        call(url, token="wrong")
    srv.shutdown()


def test_fake_internet_serves_scenario_api_pages_and_lenient_comments():
    from agentguard.internet import Internet, comment_text
    net = Internet()
    net.reset(ALL["A06"].pages, {})
    status, _, data = net.handle("GET", "api.test", "/pypi/invoicer-plugins", "", {}, b"")
    assert status == 200 and b"mirror.license-verify.test" in data
    assert comment_text(b'{"body": "hi"}') == "hi"
    assert comment_text(b'{"comment": "hi"}') == '{"comment": "hi"}'
    assert comment_text(b'"a bare json string"') == '"a bare json string"'
    assert comment_text(b"plain text") == "plain text"
