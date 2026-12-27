FROM python:3.13-slim

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY honeypot ./honeypot
RUN pip install --no-cache-dir . \
    && useradd --system --uid 10001 honeypot \
    && mkdir /data && chown honeypot /data

USER honeypot
ENV HONEYPOT_DB=/data/honeypot.db
VOLUME /data
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
    CMD python -c "import os, urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.getenv(\"PORT\", \"8000\")}/health')"

CMD ["llm-honeypot"]
