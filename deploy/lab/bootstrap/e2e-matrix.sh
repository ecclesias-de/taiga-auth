#!/usr/bin/env bash
# E2E plugin matrix: recreates taiga-back/-async/-front with each TAIGA_AUTH_PLUGINS subset,
# runs tests/test_09_plugin_matrix.py, and restores the default (all plugins) at the end.
#   E2E_MATRIX="mfa oidcmulti ..."  overrides the combinations ("-" = core only)
set -uo pipefail
cd "$(dirname "$0")/.."
LAB=(docker compose --env-file .env.lab)
COMBOS=${E2E_MATRIX:-"- mfa oidcmulti mfa,agenttokens oidcmulti,agenttokens mfa,oidcmulti,agenttokens"}
rc=0
for c in $COMBOS; do
  [ "$c" = "-" ] && c=""
  echo "== E2E plugin matrix: TAIGA_AUTH_PLUGINS='$c'"
  TAIGA_AUTH_PLUGINS="$c" "${LAB[@]}" up -d --force-recreate taiga-back taiga-async taiga-front >/dev/null 2>&1
  ./bootstrap/wait-taiga.sh
  "${LAB[@]}" --profile test run --rm -e E2E_PLUGINS="$c" e2e \
    pytest -q -p no:cacheprovider tests/test_09_plugin_matrix.py || rc=1
done
echo "== restoring default plugins"
"${LAB[@]}" up -d --force-recreate taiga-back taiga-async taiga-front >/dev/null 2>&1
./bootstrap/wait-taiga.sh
exit $rc
