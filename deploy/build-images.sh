#!/usr/bin/env bash
# Builds: taiga-back base (taigaio/taiga-back at a pinned commit), plugin image (dev) and test image.
set -euo pipefail
REF=${1:-ac6755f}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
UP="$ROOT/upstream/taiga-back"
if [ ! -d "$UP/.git" ]; then git clone https://github.com/taigaio/taiga-back.git "$UP"; fi
git -C "$UP" fetch -q --depth 200 origin main || true
git -C "$UP" checkout -q "$REF"
docker image inspect "taiga-auth-lab/taiga-back-base:$REF" >/dev/null 2>&1 || \
  docker build -q -f "$UP/docker/Dockerfile" -t "taiga-auth-lab/taiga-back-base:$REF" "$UP"
docker build -q --build-arg BASE="taiga-auth-lab/taiga-back-base:$REF" --target runtime \
  -f "$ROOT/deploy/taiga-back/Dockerfile" -t taiga-auth-lab/taiga-back:dev "$ROOT"
docker build -q --build-arg BASE="taiga-auth-lab/taiga-back-base:$REF" --target test \
  -f "$ROOT/deploy/taiga-back/Dockerfile" -t taiga-auth-lab/taiga-back:test "$ROOT"
[ -x "$ROOT/deploy/taiga-front/build.sh" ] && "$ROOT/deploy/taiga-front/build.sh" || true
