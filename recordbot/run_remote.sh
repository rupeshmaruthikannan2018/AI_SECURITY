#!/bin/bash
# Run the pipeline against the live recordbot services (start them first: bash start_services.sh start)
HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HOME/ai-vuln-test/ai-vuln" || exit 1
. .venv/bin/activate
export AIVULN_ALLOW_FOREIGN_INTERPRETER=1
OUT="${1:-/tmp/lab_runs/remote}"
rm -rf "$OUT"
python "$HERE/run_remote.py" --out "$OUT" 2>&1 | tail -5 | cut -c1-400
echo "REMOTE DONE"
