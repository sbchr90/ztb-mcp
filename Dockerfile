# syntax=docker/dockerfile:1
# Read-only ZTB MCP server, stdio transport only: run with `docker run -i --rm --env-file .env ztb-mcp`.
# Behind TLS inspection (e.g. Zscaler Client Connector), pass the root CA as a build secret:
#   docker build --secret id=zscaler_ca,src=certs/zscaler-root-ca.pem -t ztb-mcp .
# The secret is used only for the downloads below and never stored in an image layer.

ARG PYTHON_VERSION=3.15

FROM python:${PYTHON_VERSION}-slim AS builder
COPY --from=ghcr.io/astral-sh/uv:0.14.0 /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=0
WORKDIR /app

# Trust the default CA store plus the optional build secret, for this RUN only.
# Dependencies first, so code changes don't invalidate this layer.
RUN --mount=type=cache,target=/root/.cache/uv \
    --mount=type=secret,id=zscaler_ca,required=false \
    --mount=type=bind,source=uv.lock,target=uv.lock \
    --mount=type=bind,source=pyproject.toml,target=pyproject.toml \
    if [ -s /run/secrets/zscaler_ca ]; then \
      cat /etc/ssl/certs/ca-certificates.crt /run/secrets/zscaler_ca > /tmp/ca.pem; \
      export SSL_CERT_FILE=/tmp/ca.pem; \
    fi; \
    uv sync --frozen --no-dev --no-install-project; \
    status=$?; rm -f /tmp/ca.pem; exit $status

COPY pyproject.toml uv.lock README.md LICENSE ./
COPY src ./src
RUN --mount=type=cache,target=/root/.cache/uv \
    --mount=type=secret,id=zscaler_ca,required=false \
    if [ -s /run/secrets/zscaler_ca ]; then \
      cat /etc/ssl/certs/ca-certificates.crt /run/secrets/zscaler_ca > /tmp/ca.pem; \
      export SSL_CERT_FILE=/tmp/ca.pem; \
    fi; \
    uv sync --frozen --no-dev --no-editable; \
    status=$?; rm -f /tmp/ca.pem; exit $status


FROM python:${PYTHON_VERSION}-slim
LABEL org.opencontainers.image.title="ztb-mcp" \
      org.opencontainers.image.description="Read-only MCP server for the Zscaler Zero Trust Branch (ZTB) API" \
      org.opencontainers.image.source="https://github.com/sbchr90/ztb-mcp" \
      org.opencontainers.image.licenses="MIT"

RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin ztb
COPY --from=builder /app/.venv /app/.venv
ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
WORKDIR /app
USER ztb

# stdio only: no EXPOSE. The HTTP transport has no auth layer and must not be published from a container.
ENTRYPOINT ["ztb-mcp"]
