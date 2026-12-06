FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src \
    PORT=8080

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY src ./src

RUN adduser --disabled-password --gecos "" --uid 10001 a2auser
USER a2auser

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD python -B -c "import os, urllib.request; op = urllib.request.build_opener(urllib.request.ProxyHandler({})); r = op.open(f'http://127.0.0.1:{os.environ.get(\"PORT\", \"8080\")}/health', timeout=4); assert r.status == 200"

CMD ["python", "-B", "-m", "a2a_live_node", "--host", "0.0.0.0"]
