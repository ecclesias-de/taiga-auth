# taiga-front with the taiga-auth front plugins. Standard login off, taiga-auth as the only login.
# Which plugins are active is decided at container start (taiga-auth-entrypoint.sh,
# env TAIGA_AUTH_PLUGINS / TAIGA_AUTH_ENABLED), like in the backend.
# BASE: see deploy/versions.env (TAIGA_FRONT_BASE)
ARG BASE=taigaio/taiga-front:6.10.3
FROM ${BASE}
LABEL org.opencontainers.image.source="https://github.com/ecclesias-de/taiga-auth" \
      org.opencontainers.image.licenses="MPL-2.0"
COPY front/dist/ /usr/share/nginx/html/plugins/
COPY deploy/taiga-front/taiga-auth-entrypoint.sh /docker-entrypoint.d/29_taiga_auth.sh
RUN set -eux; T=/usr/share/nginx/html/conf.json.template; \
    sed -i 's#"contribPlugins": ${CONTRIB_PLUGINS}#"contribPlugins": __TAIGA_AUTH_CONTRIB__#' $T; \
    sed -i 's#"defaultLoginEnabled": true#"defaultLoginEnabled": false#' $T; \
    sed -i 's#"publicRegisterEnabled": ${PUBLIC_REGISTER_ENABLED}#"publicRegisterEnabled": false#' $T; \
    sed -i 's#"defaultLoginEnabled": false,#"defaultLoginEnabled": false,\n    "loginFormType": "local_mfa",#' $T; \
    grep -q '__TAIGA_AUTH_CONTRIB__' $T; grep -q '"defaultLoginEnabled": false' $T; \
    cp $T $T.taiga-auth; chmod +x /docker-entrypoint.d/29_taiga_auth.sh
