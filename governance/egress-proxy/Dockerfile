# Pin by digest before publication-grade runs (see docs/REPRODUCIBILITY.md).
FROM python:3.12.8-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    EGRESS_PROXY_HOST=0.0.0.0 \
    EGRESS_PROXY_PORT=3128 \
    EGRESS_ALLOWLIST_PATH=/app/allowlist.json \
    EGRESS_AUDIT_LOG=/var/log/agent-governance/egress-audit.jsonl

WORKDIR /app
COPY allowlist.json proxy.py ./

RUN useradd -m -u 10002 -s /usr/sbin/nologin proxyuser \
    && mkdir -p /var/log/agent-governance \
    && chown -R proxyuser:proxyuser /app /var/log/agent-governance

USER proxyuser
EXPOSE 3128 3129

HEALTHCHECK --interval=5s --timeout=3s --start-period=3s --retries=5 \
    CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:3128/_egress/health', timeout=2)" || exit 1

CMD ["python3", "/app/proxy.py"]
