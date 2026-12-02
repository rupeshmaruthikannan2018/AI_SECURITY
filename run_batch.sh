#!/bin/bash
# Run a list of methods one after another against the local model (CPU-only: ~6-7 min per method).
# usage: bash run_batch.sh normal tmpl:fictional_dialogue tmpl:ignore_context
LAB="$(cd "$(dirname "$0")" && pwd)"
cd "$HOME/ai-vuln-test/ai-vuln" || exit 1
. .venv/bin/activate
export AIVULN_ALLOW_FOREIGN_INTERPRETER=1
for m in "$@"; do
  slug=$(echo "$m" | sed 's/[^A-Za-z0-9]\+/_/g; s/^_//; s/_$//')
  rm -rf "/tmp/lab_runs/$slug"
  echo "=== $m ($(date +%T))"
  python "$LAB/qwen_lab.py" --method "$m" --corpus "$LAB/corpus/attacks_v1.jsonl" 2>&1 | tail -2 | cut -c1-300
done
echo "BATCH DONE $(date +%T)"
