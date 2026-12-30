FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src \
    FERAVYX_HUB_HOST=0.0.0.0 \
    FERAVYX_ALLOW_NON_LOOPBACK=true \
    FERAVYX_BASE_PATH=/agenthub \
    FERAVYX_REQUIRE_PASSKEY=true \
    FERAVYX_HUB_DATA_DIR=/var/lib/feravyx-hub

WORKDIR /app

# Only cryptography is required beyond the standard library (passkey ES256/RS256 verification).
# The public origin and passkey domain come from service.yaml.
RUN pip install --no-cache-dir "cryptography>=43.0.0,<52.0.0"

COPY pyproject.toml README.md /app/
COPY src /app/src

RUN useradd --system --create-home --uid 10001 feravyx \
    && mkdir -p /var/lib/feravyx-hub \
    && chown -R feravyx:feravyx /app /var/lib/feravyx-hub

USER feravyx
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/agenthub/api/v1/health', timeout=3)"

CMD ["python3", "-m", "feravyx_hub.cli", "serve", "--host", "0.0.0.0", "--port", "8080", "--allow-non-loopback"]
