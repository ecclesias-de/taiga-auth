#!/usr/bin/env bash
# Builds: taiga-back base (taigaio/taiga-back at a pinned commit), plugin image (dev) and test image.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
# shellcheck source=versions.env
. "$ROOT/deploy/versions.env"
REF=${1:-$TAIGA_BACK_REF}
UP="$ROOT/upstream/taiga-back"
if [ ! -d "$UP/.git" ]; then git clone https://github.com/taigaio/taiga-back.git "$UP"; fi
git -C "$UP" cat-file -e "$REF^{commit}" 2>/dev/null || git -C "$UP" fetch -q --depth 1 origin "$REF"
git -C "$UP" checkout -q "$REF"
REF=$(git -C "$UP" rev-parse --short=7 HEAD)
docker image inspect "taiga-auth-lab/taiga-back-base:$REF" >/dev/null 2>&1 || \
  docker build -q -f "$UP/docker/Dockerfile" -t "taiga-auth-lab/taiga-back-base:$REF" "$UP"
docker build -q --build-arg BASE="taiga-auth-lab/taiga-back-base:$REF" --target runtime \
  -f "$ROOT/deploy/taiga-back/Dockerfile" -t taiga-auth-lab/taiga-back:dev "$ROOT"
docker build -q --build-arg BASE="taiga-auth-lab/taiga-back-base:$REF" --target test \
  -f "$ROOT/deploy/taiga-back/Dockerfile" -t taiga-auth-lab/taiga-back:test "$ROOT"
"$ROOT/deploy/taiga-front/build.sh"
