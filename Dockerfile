FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

WORKDIR /app

COPY pyproject.toml README.md ./
COPY src ./src
COPY config ./config
COPY sql ./sql

RUN pip install --no-cache-dir ".[numaflow]"

ENV LOGRAPH_STATE_BACKEND=postgres
ENV LOGRAPH_EVIDENCE_RULES=/app/config/evidence_rules.toml
ENV LOGRAPH_SCHEMA_PATH=/app/sql/001_init_graph.sql

CMD ["lograph-numaflow"]
