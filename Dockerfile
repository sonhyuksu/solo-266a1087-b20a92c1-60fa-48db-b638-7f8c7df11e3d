FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    ACCEPTANCE_DB_PATH=/data/acceptance.db \
    APP_DB_PATH=/data/acceptance.db

WORKDIR /srv

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app

# SQLite database lives on a named volume at /data.
RUN mkdir -p /data && chown -R nobody:nogroup /data
VOLUME ["/data"]

EXPOSE 8000
USER nobody
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
