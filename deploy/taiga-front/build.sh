#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
"$ROOT/front/taiga-auth/build.sh"
docker build -q -f "$ROOT/deploy/taiga-front/Dockerfile" -t taiga-auth-lab/taiga-front:dev "$ROOT"
