#!/usr/bin/env bash
# pytest of the plugins in the taiga-back test image (against taiga-db in the lab).
#   1. full suite with all plugins
#   2. plugin matrix: authcore tests with every subset of TAIGA_AUTH_PLUGINS
#      (UNIT_MATRIX=0 skips it; extra args go to step 1 only)
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
docker exec taiga-auth-lab-taiga-db-1 psql -U taiga -d taiga -tc \
  "SELECT 1 FROM pg_database WHERE datname='taiga_auth_test'" | grep -q 1 || \
  docker exec taiga-auth-lab-taiga-db-1 psql -U taiga -d taiga -c "CREATE DATABASE taiga_auth_test"
SITE=/opt/venv/lib/python3.11/site-packages
MOUNTS=()
for p in core:taiga_contrib_authcore oidc:taiga_contrib_oidcmulti mfa:taiga_contrib_mfa tokens:taiga_contrib_agenttokens; do
  d=${p%%:*}; pkg=${p##*:}
  [ -d "$ROOT/$d/$pkg" ] && MOUNTS+=(-v "$ROOT/$d/$pkg:$SITE/$pkg:ro")
done

run() {  # run <plugins> <pytest args...>
  local plugins=$1; shift
  docker run --rm --network taiga-auth-lab "${MOUNTS[@]}" -v "$ROOT:/plugins:ro" -w /taiga-back \
    -e TAIGA_AUTH_PLUGINS="$plugins" -e PYTHONDONTWRITEBYTECODE=1 -e DJANGO_SETTINGS_MODULE=settings.taiga_auth_test \
    --entrypoint python taiga-auth-lab/taiga-back:test -m pytest -c /plugins/pytest.ini \
    -p no:cacheprovider --create-db "$@"
}

TESTS=$(cd "$ROOT" && ls -d */tests_* 2>/dev/null | sed 's#^#/plugins/#' | tr '\n' ' ')
# shellcheck disable=SC2086
run "${TAIGA_AUTH_PLUGINS-mfa,oidcmulti,agenttokens}" $TESTS "$@"

if [ "${UNIT_MATRIX:-1}" = "1" ]; then
  for combo in "" mfa oidcmulti agenttokens mfa,oidcmulti mfa,agenttokens oidcmulti,agenttokens; do
    echo "== plugin matrix: TAIGA_AUTH_PLUGINS='${combo}'"
    run "$combo" /plugins/core/tests_authcore
  done
fi
