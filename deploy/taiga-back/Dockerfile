# taiga-back with taiga-auth plugins.
# BASE: image built from taigaio/taiga-back at a pinned commit (see deploy/build-images.sh)
ARG BASE=taiga-auth-lab/taiga-back-base:ac6755f
FROM ${BASE} AS runtime
LABEL org.opencontainers.image.source="https://github.com/ecclesias-de/taiga-auth" \
      org.opencontainers.image.licenses="MPL-2.0"
COPY core /opt/taiga-auth/core
COPY oidc /opt/taiga-auth/oidc
COPY mfa /opt/taiga-auth/mfa
COPY tokens /opt/taiga-auth/tokens
COPY deploy/taiga-back/config.append.py /tmp/config.append.py
RUN set -eux; \
    for p in core oidc mfa tokens; do \
      if [ -f /opt/taiga-auth/$p/pyproject.toml ]; then pip install --no-cache-dir /opt/taiga-auth/$p; fi; \
    done; \
    cat /tmp/config.append.py >> /taiga-back/settings/config.py; \
    cat /tmp/config.append.py >> /taiga-back/docker/config.py; \
    rm /tmp/config.append.py

# Test image: Taiga test infrastructure (tests/ is in .dockerignore upstream) + pytest
FROM runtime AS test
COPY upstream/taiga-back/requirements-devel.txt /tmp/requirements-devel.txt
RUN pip install --no-cache-dir -r /tmp/requirements-devel.txt
COPY upstream/taiga-back/tests /taiga-back/tests
COPY deploy/taiga-back/test_settings.py /taiga-back/settings/taiga_auth_test.py
