#!/bin/sh
# taiga-front + taiga-auth: choose the front plugins at container start (before
# 30_config_env_subst.sh renders conf.json from the template).
#   TAIGA_AUTH_ENABLED  False -> Taiga's own login, no taiga-auth plugins (rollback)
#   TAIGA_AUTH_PLUGINS  same list as in the backend, default "mfa,oidcmulti,agenttokens"
set -eu
T=/usr/share/nginx/html/conf.json.template
cp "$T.taiga-auth" "$T"
enabled=$(echo "${TAIGA_AUTH_ENABLED:-True}" | tr '[:upper:]' '[:lower:]')
case "$enabled" in
  1|true|yes|on) ;;
  *)
    sed -i -e 's#"contribPlugins": __TAIGA_AUTH_CONTRIB__#"contribPlugins": ${CONTRIB_PLUGINS}#' \
           -e 's#"defaultLoginEnabled": false,#"defaultLoginEnabled": true,#' \
           -e '/"loginFormType": "local_mfa",/d' "$T"
    echo "taiga-auth: disabled (Taiga login)"; exit 0 ;;
esac
list='"plugins/taiga-auth/taiga-auth.json"'
for p in $(echo "${TAIGA_AUTH_PLUGINS-mfa,oidcmulti,agenttokens}" | tr ',' ' '); do
  case "$p" in
    mfa) list="$list,\"plugins/taiga-auth-mfa/taiga-auth-mfa.json\"" ;;
    oidcmulti) list="$list,\"plugins/taiga-auth-oidc/taiga-auth-oidc.json\"" ;;
    agenttokens) list="$list,\"plugins/taiga-auth-tokens/taiga-auth-tokens.json\"" ;;
    *) echo "taiga-auth: unknown plugin '$p'" >&2; exit 1 ;;
  esac
done
sed -i "s#__TAIGA_AUTH_CONTRIB__#[$list]#" "$T"
echo "taiga-auth: contribPlugins [$list]"
