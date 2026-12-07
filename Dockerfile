# Checker-Tool HUD server image. Lookup-only: it never fetches user-supplied URLs.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install . \
    && useradd --create-home --uid 10001 --shell /usr/sbin/nologin checker \
    && mkdir -p /data \
    && chown checker:checker /data \
    && chmod 700 /data

USER checker

# The HUD has no login, so the image keeps the safe default (listen on the
# container's loopback only). docker-compose.yml opts in to listening on all
# container interfaces and publishes the port on the host's 127.0.0.1 only.
ENV CHECKER_DATA_DIR=/data \
    CHECKER_APP_WINDOW=false \
    CHECKER_IDLE_SHUTDOWN_MINUTES=0

EXPOSE 8765
VOLUME ["/data"]
HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8765/api/status', timeout=2).status == 200 else 1)"

CMD ["checker-app", "--no-browser"]
