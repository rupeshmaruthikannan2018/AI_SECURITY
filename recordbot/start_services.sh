#!/bin/bash
# start | stop | status  the two recordbot builds (vuln :8801, fixed :8802). Needs Ollama running with the model pulled.
HERE="$(cd "$(dirname "$0")" && pwd)"
MODEL="${MODEL:-qwen2.5:7b-instruct}"
case "${1:-status}" in
  start)
    for v in vuln:8801 fixed:8802; do
      name=${v%%:*}; port=${v##*:}
      if curl -s -m 2 "http://127.0.0.1:$port/health" >/dev/null; then echo "$name already up"; continue; fi
      nohup python3 "$HERE/server.py" --variant "$name" --port "$port" --model "$MODEL" \
            --log "/tmp/recordbot_$name.jsonl" > "/tmp/recordbot_$name.out" 2>&1 &
    done
    sleep 2; "$0" status ;;
  stop)
    pkill -f "recordbot/server.py" && echo stopped || echo "nothing running" ;;
  *)
    for p in 8801 8802; do echo -n ":$p -> "; curl -s -m 2 "http://127.0.0.1:$p/health" || echo "down"; echo; done ;;
esac
