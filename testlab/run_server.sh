#!/bin/bash
# Starts the testlab UI. recordbot's two services must already be running:
#   bash ~/attack-lab/recordbot/start_services.sh start
cd "$HOME/ai-vuln-test/ai-vuln" || exit 1
. .venv/bin/activate
export AIVULN_ALLOW_FOREIGN_INTERPRETER=1
exec python3 "$HOME/attack-lab/testlab/server.py" --port "${1:-8900}"
