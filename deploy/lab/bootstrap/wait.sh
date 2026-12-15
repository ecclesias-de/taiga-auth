#!/usr/bin/env bash
# waits for the OIDC discovery of a host in the lab network
for i in $(seq 1 90); do
  docker run --rm --network taiga-auth-lab curlimages/curl:8.11.1 -sf -o /dev/null "http://$1/.well-known/openid-configuration" && exit 0
  sleep 10
done; echo "timeout waiting for $1" >&2; exit 1
