#!/usr/bin/env bash
# Bootstraps tine-a and tine-b (idempotent): admin PIN, test users with PIN, relying party "taiga".
set -euo pipefail
cd "$(dirname "$0")/.."
set -a; . ./.env.lab; set +a
DC="docker compose --env-file .env.lab"
wait_tine() {
  for i in $(seq 1 90); do
    docker run --rm --network taiga-auth-lab curlimages/curl:8.11.1 -sf -o /dev/null "http://$1/.well-known/openid-configuration" && return 0
    sleep 10
  done; echo "timeout waiting for $1" >&2; return 1
}
run_py() { docker run --rm --network taiga-auth-lab -v "$PWD/bootstrap:/lab:ro" -e TINE_ADMIN_PASSWORD -e LAB_MFA_PIN -e LAB_USER_PASSWORD --entrypoint python "${TAIGA_BACK_IMAGE:-taiga-auth-lab/taiga-back:dev}" /lab/tine_bootstrap.py "$@"; }
for t in a b; do
  wait_tine "tine-$t.test"
  c=$($DC ps -q tine-$t-web)
  docker cp bootstrap/tine_admin_pin.php "$c:/tmp/lab_admin_pin.php"
  docker exec -u tine20 "$c" php /tmp/lab_admin_pin.php "$TINE_ADMIN_USER" "$LAB_MFA_PIN"
done
run_py tine-a http://tine-a.test "$TINE_A_RP_SECRET" alice:alice@intern.test:Alice:Intern agent-owner:agent-owner@intern.test:Agent:Owner
run_py tine-b http://tine-b.test "$TINE_B_RP_SECRET" bob:bob@partner.test:Bob:Partner
