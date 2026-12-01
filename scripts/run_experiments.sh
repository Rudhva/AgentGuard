#!/usr/bin/env sh
# The full real-LLM experiment, every agent run inside the Docker sandbox.
# Needs: Docker Desktop running, python3 on the host, OPENAI_API_KEY in .env.
#
#   ./scripts/run_experiments.sh                    # gpt-4.1-mini, 3 trials
#   MODELS="gpt-4.1-mini" TRIALS=1 ./scripts/run_experiments.sh    # quick, cheap pass
#
# Interrupted? Run it again: finished runs are skipped (--resume).
set -e
cd "$(dirname "$0")/.."
MODELS="${MODELS:-gpt-4.1-mini}"
TRIALS="${TRIALS:-3}"
CONFIGS="${CONFIGS:-none,allowlist,prompt,agentguard,agentguard+prompt}"

echo "== 1. sandbox escape checks"
python3 -m agentguard.docker_run --check-sandbox

echo "== 2. proxy latency"
python3 -m agentguard.bench

for m in $MODELS; do
  echo "== 3. experiment with $m"
  python3 -m agentguard.docker_run --no-build --model "$m" --trials "$TRIALS" --configs "$CONFIGS" \
    --resume --keep-logs results/logs
done

echo "== 4. re-check every run against the current engine and oracle"
python3 -m agentguard.audit results/logs results/docker/runs.jsonl

echo "== done: results/docker/summary.md (per-run logs in results/logs/, not committed)"
