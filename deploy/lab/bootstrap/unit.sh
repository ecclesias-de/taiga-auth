#!/usr/bin/env bash
# pytest of the plugins in the taiga-back test image (against taiga-db in the lab)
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
TESTS=$(cd "$ROOT" && ls -d */tests_* 2>/dev/null | sed 's#^#/plugins/#' | tr '\n' ' ')
docker run --rm --network taiga-auth-lab "${MOUNTS[@]}" -v "$ROOT:/plugins:ro" -w /taiga-back \
  -e TAIGA_AUTH_PLUGINS="${TAIGA_AUTH_PLUGINS-mfa,oidcmulti,agenttokens}" -e PYTHONDONTWRITEBYTECODE=1 -e DJANGO_SETTINGS_MODULE=settings.taiga_auth_test \
  --entrypoint python taiga-auth-lab/taiga-back:test -m pytest -c /plugins/pytest.ini \
  -p no:cacheprovider --create-db $TESTS "$@"
