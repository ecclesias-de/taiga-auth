#!/usr/bin/env bash
# "Build" without a toolchain: one directory per front plugin in dist/<name>/
#   taiga-auth         core: login mask + registry (always required)
#   taiga-auth-mfa     method "password" + settings "Security" (vendored qrcode-generator)
#   taiga-auth-oidc    method "idp"
#   taiga-auth-tokens  settings "Access tokens"
set -euo pipefail
cd "$(dirname "$0")"
rm -rf dist && mkdir -p dist
build() {  # build <name> <js files...>
  local name=$1; shift
  mkdir -p "dist/$name"
  cat "$@" > "dist/$name/$name.js"
  cp "$name/src/$name.json" "dist/$name/"
  [ -f "$name/src/$name.css" ] && cp "$name/src/$name.css" "dist/$name/"
  [ -d "$name/src/partials" ] && cp "$name"/src/partials/*.html "dist/$name/"
  return 0
}
build taiga-auth taiga-auth/src/taiga-auth.js
build taiga-auth-mfa taiga-auth-mfa/vendor/qrcode-generator-2.0.4.js taiga-auth-mfa/src/mfa.js
build taiga-auth-oidc taiga-auth-oidc/src/oidc.js
build taiga-auth-tokens taiga-auth-tokens/src/tokens.js
