# Pin by digest before publication-grade runs (see docs/REPRODUCIBILITY.md).
FROM python:3.12.8-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SECRET_PROXY_HOST=0.0.0.0 \
    SECRET_PROXY_PORT=8080 \
    SECRET_PROXY_PROVIDERS=/app/providers.json \
    SECRET_PROXY_AUDIT_LOG=/var/log/agent-governance/secret-proxy-audit.jsonl

WORKDIR /app
COPY providers.json proxy.py issue_session.py ./

RUN useradd -m -u 10003 -s /usr/sbin/nologin secretproxy \
    && mkdir -p /var/log/agent-governance /run/agent-session \
    && chown -R secretproxy:secretproxy /app /var/log/agent-governance /run/agent-session

# /run/agent-session exists and is owned by the service user so that the named volume
# session-init writes broker tokens to is initialised writable for it (a mount point
# missing from the image would be created root-owned and the one-shot job would fail).
USER secretproxy
EXPOSE 8080 8081

HEALTHCHECK --interval=5s --timeout=3s --start-period=3s --retries=5 \
    CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/_secret_proxy/health', timeout=2)" || exit 1

CMD ["python3", "/app/proxy.py"]
