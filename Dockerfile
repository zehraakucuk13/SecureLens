FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    SECURELENS_DATA_DIR=/app/data

WORKDIR /app

RUN groupadd --system securelens \
    && useradd --system --gid securelens --home-dir /nonexistent --shell /usr/sbin/nologin securelens

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir --requirement /app/requirements.txt

COPY app /app/app
RUN mkdir -p /app/data \
    && chown -R securelens:securelens /app/data \
    && chmod -R a-w /app/app

USER securelens

EXPOSE 8000

HEALTHCHECK --interval=20s --timeout=5s --start-period=15s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/config', timeout=3)" || exit 1

CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1", "--no-access-log"]
