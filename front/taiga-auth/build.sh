#!/usr/bin/env bash
# "Build" without a toolchain: concatenate vendor + sources into dist/.
set -euo pipefail
cd "$(dirname "$0")"
rm -rf dist && mkdir -p dist
cat vendor/qrcode-generator-2.0.4.js src/taiga-auth.js $(ls src/*.js | grep -v taiga-auth.js || true) > dist/taiga-auth.js
cp src/taiga-auth.css src/taiga-auth.json dist/
cp src/partials/*.html dist/
