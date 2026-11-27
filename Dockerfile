FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml README.md ./
COPY sentinelai ./sentinelai
RUN pip install --no-cache-dir . \
    && useradd --create-home sentinel \
    && mkdir /data \
    && chown sentinel /data

USER sentinel
ENV SENTINEL_DB=/data/sentinelai.db
EXPOSE 8000
# Listening on all interfaces requires SENTINEL_API_KEY to be set.
CMD ["sentinelai", "serve", "--host", "0.0.0.0", "--port", "8000"]
