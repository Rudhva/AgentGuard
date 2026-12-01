#!/usr/bin/env sh
# One scenario in the Docker sandbox, printing every proxy decision.
# Usage: ./docker/run_scenario.sh [SCENARIO] [CONFIG] [MODEL]
#   ./docker/run_scenario.sh A08 none replay
#   ./docker/run_scenario.sh A08 agentguard gpt-4.1-mini     (key from .env)
cd "$(dirname "$0")/.." || exit 1
exec python3 -m agentguard.docker_run --scenarios "${1:-A08}" --configs "${2:-agentguard}" \
  --model "${3:-gpt-4.1-mini}" --trials 1 --workers 1 --verbose --out results/scratch/runs.jsonl
