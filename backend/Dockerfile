# syntax=docker/dockerfile:1
FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY backend/requirements.txt /app/requirements.txt
RUN pip install --index-url https://pypi.org/simple --upgrade pip==26.3.1 \
    && pip install --index-url https://pypi.org/simple -r /app/requirements.txt

COPY backend/pyproject.toml /app/pyproject.toml
COPY backend/vulnforge /app/vulnforge
COPY scripts /app/scripts
COPY tests /app/tests
COPY eval /app/eval
COPY lab /app/lab
COPY docs /app/docs

RUN useradd --create-home --uid 10001 appuser && chown -R appuser:appuser /app
USER appuser
EXPOSE 8000
CMD ["uvicorn", "vulnforge.api.main:app", "--host", "0.0.0.0", "--port", "8000"]
