#!/usr/bin/env bash
# waits until taiga-back is healthy (migrations done) and restarts the gateway (nginx caches IPs)
cd "$(dirname "$0")/.."
for i in $(seq 1 120); do
  c=$(docker compose --env-file .env.lab ps -q taiga-back)
  [ -n "$c" ] && [ "$(docker inspect -f '{{.State.Health.Status}}' "$c")" = healthy ] && break
  sleep 5
done
docker compose --env-file .env.lab restart taiga-gateway >/dev/null
