FROM python:3.13-slim
WORKDIR /app
RUN pip install --no-cache-dir "psycopg[binary]==3.3.4"
ENV PYTHONPATH=/app/src PYTHONDONTWRITEBYTECODE=1
COPY src src
COPY sql sql
COPY config config
COPY demo/events.json demo/replay.py demo/
USER 1000
CMD ["python", "demo/replay.py"]
