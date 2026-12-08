FROM python:3.15-slim-bookworm

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    AEGIS_DB_PATH=/data/aegis.db \
    AEGIS_LOG_DIR=/var/log/aegis \
    AEGIS_RUNBOOK_DIR=/app/runbooks

LABEL org.opencontainers.image.title="Aegis" \
      org.opencontainers.image.description="An evidence-first AI SRE copilot with human-approved remediation" \
      org.opencontainers.image.licenses="BUSL-1.1" \
      org.opencontainers.image.source="https://github.com/underratedgitter/Aegis" \
      org.opencontainers.image.documentation="https://github.com/underratedgitter/Aegis#readme"

WORKDIR /app
COPY requirements.lock pyproject.toml ./
COPY README.md LICENSE ./
COPY aegis ./aegis
COPY runbooks ./runbooks

# Runtime dependencies only (no dev extras), each checked against the hashes pinned in
# requirements.lock (make lock), including the build backend; the project itself then adds
# no dependency and no unhashed download. The service runs as an unprivileged user that
# owns just the two writable locations: the database and the log directory.
RUN pip install --require-hashes -r requirements.lock \
    && pip install --no-deps --no-build-isolation . \
    && pip check \
    && rm -rf build ./*.egg-info \
    && useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin aegis \
    && mkdir -p /data /var/log/aegis \
    && chown aegis:aegis /data /var/log/aegis

USER aegis
EXPOSE 8000

HEALTHCHECK --interval=10s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import os, httpx; httpx.get('http://127.0.0.1:%s/healthz' % os.getenv('PORT', '8000')).raise_for_status()"]

CMD ["python", "-m", "aegis.control_main"]
