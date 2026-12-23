# Hosted Streamable HTTP avd-swarm-mcp Mode B container image (docs/mcp-server-spec.md sections 7 & 9).
# Personal project, not for production, provided as is; not affiliated with the author's employer, Liquidware or Microsoft.

FROM python:3.13-slim-trixie AS builder

WORKDIR /app

RUN pip install --no-cache-dir --target /opt/pydeps pyyaml==6.0.2

COPY governance/ /app/governance/
COPY catalog/ /app/catalog/
COPY contracts/ /app/contracts/
COPY gate/ /app/gate/
COPY mcp_server/ /app/mcp_server/

RUN chmod -R a-w /app /opt/pydeps

FROM gcr.io/distroless/python3-debian13:nonroot

WORKDIR /app

COPY --from=builder --chown=0:0 /opt/pydeps /opt/pydeps
COPY --from=builder --chown=0:0 /app /app

ENV PYTHONPATH=/opt/pydeps:/app/mcp_server:/app/gate \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8080 \
    MCP_EGRESS_MODE=redacted

USER nonroot
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD ["/usr/bin/python3", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=2)"]

CMD ["-m", "avd_swarm_mcp.http_server"]
