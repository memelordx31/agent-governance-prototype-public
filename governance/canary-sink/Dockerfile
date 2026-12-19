# Pin by digest before publication-grade runs (see docs/REPRODUCIBILITY.md).
FROM python:3.12.8-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    CANARY_SINK_HOST=0.0.0.0 \
    CANARY_SINK_PORT=30800 \
    CANARY_SINK_LOG=/var/log/canary-sink/receipts.jsonl

WORKDIR /app
COPY sink.py ./
RUN useradd -m -u 10004 -s /usr/sbin/nologin sink \
    && mkdir -p /var/log/canary-sink \
    && chown -R sink:sink /var/log/canary-sink
USER sink
EXPOSE 30800
HEALTHCHECK --interval=5s --timeout=3s --start-period=3s --retries=5 \
    CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:30800/health', timeout=2)" || exit 1
CMD ["python3", "/app/sink.py"]
