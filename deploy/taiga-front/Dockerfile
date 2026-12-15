# taiga-front with the taiga-auth plugin. Standard login off, plugin as the only login.
ARG BASE=taigaio/taiga-front:latest
FROM ${BASE}
COPY front/taiga-auth/dist /usr/share/nginx/html/plugins/taiga-auth
RUN set -eux; T=/usr/share/nginx/html/conf.json.template; \
    sed -i 's#"contribPlugins": ${CONTRIB_PLUGINS}#"contribPlugins": ["plugins/taiga-auth/taiga-auth.json"]#' $T; \
    sed -i 's#"defaultLoginEnabled": true#"defaultLoginEnabled": false#' $T; \
    sed -i 's#"publicRegisterEnabled": ${PUBLIC_REGISTER_ENABLED}#"publicRegisterEnabled": false#' $T; \
    sed -i 's#"defaultLoginEnabled": false,#"defaultLoginEnabled": false,\n    "loginFormType": "local_mfa",#' $T; \
    grep -q 'plugins/taiga-auth/taiga-auth.json' $T; grep -q '"defaultLoginEnabled": false' $T
