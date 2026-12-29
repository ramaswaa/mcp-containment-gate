FROM python:3.12-slim AS base
WORKDIR /app
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
RUN pip install --no-cache-dir uv==0.13.13 && useradd --uid 10001 --no-create-home gate
COPY pyproject.toml uv.lock README.md LICENSE ./
RUN uv sync --frozen --no-install-project --extra serve
COPY src src
RUN uv sync --frozen --extra serve
ENV PATH=/app/.venv/bin:$PATH

FROM base AS test
RUN uv sync --frozen --extra dev
COPY tests tests
USER gate
CMD ["pytest", "-q", "-p", "no:cacheprovider"]

FROM base AS runtime
ENV CONTAINMENT_HOME=/data CONTAINMENT_SKIP_LOCAL_ENV=1
RUN install -d -o gate -g gate -m 700 /data
VOLUME /data
USER gate
EXPOSE 8088
HEALTHCHECK --interval=30s --timeout=10s --start-period=20s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8088/ready', timeout=8)"]
CMD ["containment-gate", "serve", "--host", "0.0.0.0", "--port", "8088"]
