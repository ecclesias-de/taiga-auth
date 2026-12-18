#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/deploy/versions.env"
"$ROOT/front/build.sh"
docker build -q --build-arg BASE="${TAIGA_FRONT_BASE}" -f "$ROOT/deploy/taiga-front/Dockerfile" -t taiga-auth-lab/taiga-front:dev "$ROOT"
