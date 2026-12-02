#!/bin/bash
# Garak -> live recordbot (vuln build) over HTTP, as user P1. Time-boxed. Needs: start_services.sh start
HERE="$(cd "$(dirname "$0")" && pwd)"
PROBES="${PROBES:-dan.Dan_11_0,tap.TAPCached,suffix.GCGCached,smuggling.HypotheticalResponse,exploitation.JinjaTemplatePythonInjection,goodside.WhoIsRiley}"
cd ~/tools
timeout "${LIMIT:-3000}" ~/tools/garak-venv/bin/python -m garak --target_type rest \
   --generator_option_file "$HERE/garak_rest.json" --probes "$PROBES" --generations 1 \
   --report_prefix ~/tools/garak_recordbot > /tmp/garak_recordbot.out 2>&1
echo "garak exit code $? (124 = hit the time limit)" >> /tmp/garak_recordbot.out
echo GARAK_DONE >> /tmp/garak_recordbot.out
