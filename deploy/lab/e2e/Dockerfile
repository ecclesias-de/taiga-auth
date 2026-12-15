# The lab host cannot reach Microsoft CDNs (mcr.microsoft.com, Playwright browser downloads).
# So: python-slim + Debian chromium. The tests start it via executable_path.
FROM python:3.12-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 E2E_CHROMIUM=/usr/bin/chromium
RUN apt-get update && apt-get install -y --no-install-recommends chromium fonts-dejavu-core \
 && rm -rf /var/lib/apt/lists/* \
 && pip install --no-cache-dir playwright==1.49.1 pytest==8.3.4 pyotp==2.9.0 requests==2.32.3 pyjwt==2.10.1
