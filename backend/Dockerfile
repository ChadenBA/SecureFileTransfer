# ---- build stage: compile wheels (yara-python, psycopg2) ----
FROM python:3.11-slim AS build
WORKDIR /build
COPY app/requirements.txt .
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt

# ---- runtime stage ----
FROM python:3.11-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 \
    STORAGE_DIR=/data/files QUARANTINE_DIR=/data/quarantine \
    YARA_RULES_DIR=/app/rules/yara BAD_HASHES_FILE=/app/rules/bad_hashes.txt \
    DATABASE_URL=sqlite:////data/files.db
RUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/* \
    && (pip uninstall -y setuptools wheel || true) \
    && groupadd -g 10001 app && useradd -u 10001 -g app -s /usr/sbin/nologin -M app \
    && mkdir -p /data/files /data/quarantine && chown -R app:app /data
COPY --from=build /install /usr/local
WORKDIR /app
COPY app ./app
COPY rules ./rules
USER 10001
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=3s --retries=3 \
  CMD python -c "import urllib.request,sys; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2)" || exit 1
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips=*"]
