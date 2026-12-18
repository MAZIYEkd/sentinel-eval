# syntax=docker/dockerfile:1
FROM python:3.11-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Create unprivileged service account
RUN groupadd --gid 10001 sentinel && \
    useradd --uid 10001 --gid sentinel --shell /sbin/nologin --create-home sentinel

COPY pyproject.toml LICENSE README.md ./
COPY sentinel_eval ./sentinel_eval
COPY benchmarks ./benchmarks

RUN python -m pip install --upgrade pip && \
    pip install . && \
    chown -R sentinel:sentinel /app

USER sentinel

EXPOSE 8000

HEALTHCHECK --interval=20s --timeout=3s --start-period=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=2)" || exit 1

CMD ["uvicorn", "sentinel_eval.server:app", "--host", "0.0.0.0", "--port", "8000"]
