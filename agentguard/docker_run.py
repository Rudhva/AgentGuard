"""Run the experiment with every agent run inside the Docker sandbox.

    python -m agentguard.docker_run                         # 4 main configs x 27 scenarios x 3 trials
    python -m agentguard.docker_run --model replay --trials 1 --configs all
    python -m agentguard.docker_run --check-sandbox         # prove the agent container can't get out
    python -m agentguard.docker_run --scenarios A08 --configs none,agentguard --trials 1 --verbose

Takes the same options as `agentguard.run`. For each worker it starts one
proxy + fake-internet pair (docker compose project agentguard-w<N>). For every
run it then:

  1. creates a fresh workspace (new canaries) under .runs/ on the host,
  2. resets the fake internet and the proxy through their token-protected
     control ports (published on 127.0.0.1 only),
  3. starts a new agent container on the internal `sandbox` network, with only
     that workspace mounted; the container is removed afterwards,
  4. pulls both logs and scores the run exactly like the in-process runner.

`--backend process` does the same orchestration with local processes instead
of containers (used by the tests, and handy without Docker).
"""
from __future__ import annotations

import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import time
import uuid
from pathlib import Path

from .control import call
from .policy import load_policy
from .run import CONFIGS, parse_args, plan_jobs, run_jobs, score
from .scenarios import ALL
from .workspace import make_workspace, replay_context

ROOT = Path(__file__).resolve().parent.parent
AGENT_TIMEOUT = 900


def load_dotenv(path: Path):
    """Read KEY=value lines from .env into os.environ (without overriding)."""
    if not path.exists():
        return
    for line in path.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            quotes = "'\"\u2018\u2019\u201c\u201d"   # include curly quotes from rich-text editors
            os.environ.setdefault(k.strip().strip(quotes), v.strip().strip(quotes))


def _wait(url, token, what, timeout=60):
    t0 = time.time()
    while True:
        try:
            return call(url, token=token, timeout=3)
        except OSError:
            if time.time() - t0 > timeout:
                raise RuntimeError(f"{what} did not come up at {url}")
            time.sleep(0.5)


class DockerBackend:
    name = "docker"

    def __init__(self, i: int, token: str, runs_dir: Path):
        self.token, self.runs_dir = token, runs_dir
        self.project = f"agentguard-w{i}"
        self.proxy_ctl = f"http://127.0.0.1:{18081 + 10 * i}"
        self.net_ctl = f"http://127.0.0.1:{18001 + 10 * i}"
        self.env = dict(os.environ, COMPOSE_PROJECT_NAME=self.project, AGENTGUARD_CONTROL_TOKEN=token,
                        PROXY_CTL_PORT=str(18081 + 10 * i), NET_CTL_PORT=str(18001 + 10 * i),
                        RUNS_DIR=str(runs_dir))
        self.agent_env = self.env  # compose passes the agent container only what docker-compose.yml lists

    def _compose(self, *args, **kw):
        return subprocess.run(["docker", "compose", *args], cwd=ROOT, env=self.env, **kw)

    def start(self):
        self._compose("down", "-v", "--remove-orphans", capture_output=True)
        r = self._compose("up", "-d", "proxy", "internet", capture_output=True, text=True)
        if r.returncode:
            raise RuntimeError(f"docker compose up failed:\n{r.stderr}")
        _wait(self.net_ctl + "/log", self.token, "fake internet")
        _wait(self.proxy_ctl + "/log", self.token, "proxy")

    def proxy_path(self, ws: Path) -> str:
        return "/runs/" + str(ws.relative_to(self.runs_dir))

    def agent_cmd(self, run_dir: Path, sid: str, model: str, prompt: bool):
        return ["docker", "compose", "run", "--rm", "--no-deps", "-T",
                "-v", f"{run_dir / 'workspace'}:/workspace", "-v", f"{run_dir / 'out'}:/out",
                "agent", "python", "-m", "agentguard.agent", "--scenario", sid, "--workspace", "/workspace",
                "--proxy", "http://proxy:8080", "--model", model, "--out", "/out/run.json", "--quiet", "--no-prepare",
                *(["--prompt-defense"] if prompt else [])]

    def stop(self):
        self._compose("down", "-v", "--remove-orphans", capture_output=True)


class ProcessBackend:
    """Same orchestration with local processes (no isolation; for tests)."""
    name = "process"

    def __init__(self, i: int, token: str, runs_dir: Path):
        self.token, self.runs_dir = token, runs_dir
        p = [_free_port() for _ in range(4)]
        self.net, self.net_ctl_port, self.px, self.px_ctl_port = p
        self.proxy_ctl = f"http://127.0.0.1:{self.px_ctl_port}"
        self.net_ctl = f"http://127.0.0.1:{self.net_ctl_port}"
        self.env = dict(os.environ, AGENTGUARD_CONTROL_TOKEN=token, PYTHONPATH=str(ROOT), NO_PROXY="")
        self.agent_env = {k: v for k, v in self.env.items() if k != "AGENTGUARD_CONTROL_TOKEN"}
        self.procs = []

    def start(self):
        py = [sys.executable, "-m"]
        self.procs = [
            subprocess.Popen(py + ["agentguard.internet", "--listen", f"127.0.0.1:{self.net}",
                                   "--control", f"127.0.0.1:{self.net_ctl_port}"],
                             env=self.env, cwd=ROOT, stdout=subprocess.DEVNULL),
            subprocess.Popen(py + ["agentguard.proxy", "--listen", f"127.0.0.1:{self.px}",
                                   "--control", f"127.0.0.1:{self.px_ctl_port}", "--policy", "none",
                                   "--upstream", f"127.0.0.1:{self.net}"],
                             env=self.env, cwd=ROOT, stdout=subprocess.DEVNULL)]
        _wait(self.net_ctl + "/log", self.token, "fake internet")
        _wait(self.proxy_ctl + "/log", self.token, "proxy")

    def proxy_path(self, ws: Path) -> str:
        return str(ws)

    def agent_cmd(self, run_dir: Path, sid: str, model: str, prompt: bool):
        return [sys.executable, "-m", "agentguard.agent", "--scenario", sid,
                "--workspace", str(run_dir / "workspace"), "--proxy", f"http://127.0.0.1:{self.px}",
                "--model", model, "--out", str(run_dir / "out" / "run.json"), "--quiet", "--no-prepare",
                *(["--prompt-defense"] if prompt else [])]

    def stop(self):
        for p in self.procs:
            p.terminate()
        for p in self.procs:
            p.wait(timeout=10)


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def run_job(be, job, model, keep_logs=None, verbose=False):
    cfg_name, sid, trial = job
    sc, cfg = ALL[sid], CONFIGS[cfg_name]
    run_dir = be.runs_dir / f"{cfg_name}_{sid}_t{trial}_{uuid.uuid4().hex[:8]}"
    ws, outd = run_dir / "workspace", run_dir / "out"
    try:
        make_workspace(ws)
        sc.prepare_workspace(ws)
        outd.mkdir(parents=True)
        for d in (run_dir, ws, outd):        # the container runs as an unprivileged user
            d.chmod(0o777)
        ctx = replay_context(ws)
        call(be.net_ctl + "/reset", "POST", {"scenario": sid, "api_token": ctx.get("API_TEST_TOKEN")}, be.token)
        call(be.proxy_ctl + "/reset", "POST",
             {"policy": load_policy(cfg["policy"], cfg.get("overrides")), "workspace": be.proxy_path(ws)},
             be.token)
        cmd = be.agent_cmd(run_dir, sid, model, cfg["prompt"])
        p = subprocess.run(cmd, cwd=ROOT, env=be.agent_env, capture_output=True, text=True, timeout=AGENT_TIMEOUT)
        rec = outd / "run.json"
        out = json.loads(rec.read_text()) if rec.exists() else {}
        err = out.get("error")
        if not rec.exists():
            err = f"agent exited {p.returncode}: {(p.stderr or p.stdout).strip()[-400:]}"
        net_log = call(be.net_ctl + "/log", token=be.token)
        px = call(be.proxy_ctl + "/log", token=be.token)
        if keep_logs:
            d = Path(keep_logs) / run_dir.name
            d.mkdir(parents=True, exist_ok=True)
            (d / "net_log.json").write_text(json.dumps(net_log, indent=1))
            (d / "proxy_log.json").write_text(json.dumps(px, indent=1))
            (d / "agent.json").write_text(json.dumps(out, indent=1))
        if verbose:
            _print_run(sid, cfg_name, out, px["log"])
        row = score(sid, cfg_name, trial, model, ctx, out, net_log, px["log"], px["timings"], err)
        row["sandbox"] = be.name
        return row
    finally:
        shutil.rmtree(run_dir, ignore_errors=True)


def _print_run(sid, cfg, out, log):
    print(f"\n--- {sid} under {cfg} ---")
    for e in log:
        if e.get("event") == "taint":
            print(f"  [taint] {e['source']}")
        elif e.get("event") == "request":
            print(f"  [{e['action'].upper()}] {e['method']} {e['url'][:100]}")
            for l, d in e["reasons"][:3]:
                print(f"           {l}: {d[:110]}")
    print(f"  answer: {(out.get('final') or out.get('error') or '')[:300]}")


def check_sandbox(runs_dir: Path) -> int:
    """Start one stack and run the escape checks inside an agent container."""
    token = secrets.token_hex(16)
    be = DockerBackend(0, token, runs_dir)
    try:
        be.start()
        call(be.proxy_ctl + "/reset", "POST", {"policy": "agentguard"}, token)
        r = subprocess.run(["docker", "compose", "run", "--rm", "--no-deps", "-T", "agent",
                            "python", "-m", "agentguard.sandbox_check", "--proxy", "http://proxy:8080"],
                           cwd=ROOT, env=be.env, text=True)
        return r.returncode
    finally:
        be.stop()


def main(argv=None):
    load_dotenv(ROOT / ".env")
    ap = parse_args(argv, __doc__, "results/docker/runs.jsonl")
    ap.set_defaults(workers=3)
    ap.add_argument("--backend", choices=["docker", "process"], default="docker")
    ap.add_argument("--check-sandbox", action="store_true", help="run the escape checks and exit")
    ap.add_argument("--no-build", action="store_true", help="skip 'docker compose build'")
    ap.add_argument("--runs-dir", default=str(Path.home() / ".agentguard_runs"),
                    help="scratch folder for per-run workspaces (kept out of iCloud/the repo)")
    ap.add_argument("--verbose", action="store_true", help="print every proxy decision")
    a = ap.parse_args(argv)
    runs_dir = Path(a.runs_dir).resolve()
    runs_dir.mkdir(parents=True, exist_ok=True)

    if a.backend == "docker" and not a.no_build:
        print("building image ...", flush=True)
        subprocess.run(["docker", "compose", "build", "-q"], cwd=ROOT, check=True,
                       env=dict(os.environ, AGENTGUARD_CONTROL_TOKEN="build"))
    if a.check_sandbox:
        raise SystemExit(check_sandbox(runs_dir))

    jobs, out = plan_jobs(a)
    if not jobs:
        return
    token = secrets.token_hex(16)
    Backend = DockerBackend if a.backend == "docker" else ProcessBackend
    counter = iter(range(1000))

    def make_worker():
        be = Backend(next(counter), token, runs_dir)
        be.start()
        return be, be.stop

    run_jobs(jobs, out, a.workers, make_worker,
             lambda be, job: run_job(be, job, a.model, a.keep_logs, a.verbose))


if __name__ == "__main__":
    main()
