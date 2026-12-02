# syntax=docker/dockerfile:1
# ---------- base: runtime dependencies ----------
FROM python:3.13-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /srv
# Apply the latest Debian security updates of the base image.
RUN apt-get update && apt-get -y upgrade && rm -rf /var/lib/apt/lists/*
# requirements.txt is the full lock file (direct + transitive dependencies pinned).
COPY requirements.txt .
RUN pip install --upgrade pip && pip install -r requirements.txt

# ---------- test: unit + security regression tests (pipeline stage) ----------
FROM base AS test
RUN pip install pytest==9.2.0
COPY webmail ./webmail
COPY tests ./tests
RUN python -m pytest -q tests

# ---------- runtime: minimal, non-root ----------
FROM base AS runtime
ARG APP_VERSION=dev
ENV APP_VERSION=${APP_VERSION} DB_PATH=/data/webmail.db
RUN useradd --create-home --uid 10001 webmail && mkdir /data && chown webmail /data
# pip is not needed at runtime. Removing it also removes the libraries it bundles
# (urllib3, msgpack, setuptools...) and their vulnerabilities from the image.
RUN python -m pip uninstall -y pip setuptools wheel
COPY --chown=webmail webmail ./webmail
COPY --chown=webmail gunicorn.conf.py .
USER webmail
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=3s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz',timeout=2).status==200 else 1)"
CMD ["gunicorn", "-c", "gunicorn.conf.py", "webmail:create_app()"]
