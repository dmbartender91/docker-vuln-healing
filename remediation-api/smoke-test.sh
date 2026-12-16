#!/usr/bin/env bash
set -euo pipefail

container=$(docker run -d -p 127.0.0.1::8080 remediation-api:test)
trap 'docker rm -f "$container" >/dev/null' EXIT
port=$(docker port "$container" 8080/tcp | sed 's/.*://')
for attempt in {1..30}; do
  if curl --fail --silent "http://127.0.0.1:$port/health" > /dev/null; then
    break
  fi
  sleep 1
done
curl --fail --silent "http://127.0.0.1:$port/" | python3 -c \
  'import json,sys; assert json.load(sys.stdin) == {"service":"remediation-api","status":"ok"}'
curl --fail --silent "http://127.0.0.1:$port/health" | python3 -c \
  'import json,sys; assert json.load(sys.stdin) == {"status":"healthy"}'
