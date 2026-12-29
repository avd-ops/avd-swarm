# Hosted Streamable HTTP avd-swarm-mcp Mode B container image (docs/mcp-server-spec.md sections 7 & 9).
# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.

FROM python:3.13-slim-trixie AS builder

WORKDIR /src

COPY pyproject.toml /src/
COPY docs/mcp-server-spec.md /src/docs/mcp-server-spec.md
COPY governance/ /src/governance/
COPY catalog/ /src/catalog/
COPY contracts/ /src/contracts/
COPY gate/ /src/gate/
COPY mcp_server/ /src/mcp_server/
COPY gateway/avd_gateway/__init__.py /src/gateway/avd_gateway/__init__.py
COPY gateway/avd_gateway/prices.py /src/gateway/avd_gateway/prices.py
COPY gateway/avd_gateway/operator_assertion.py /src/gateway/avd_gateway/operator_assertion.py
COPY buddy/brain-index.sqlite /src/buddy/brain-index.sqlite

RUN pip install --no-cache-dir build==1.2.2.post1 hatchling==1.27.0 && \
    python3 -m build --wheel --no-isolation --outdir /tmp/wheels . && \
    pip install --no-cache-dir --target /opt/pydeps mcp==2.3.0 pyyaml==6.0.4 && \
    pip install --no-cache-dir --no-deps --target /opt/pydeps /tmp/wheels/avd_swarm_mcp-*.whl && \
    mkdir -p /opt/pydeps/avd_gateway && \
    cp /src/gateway/avd_gateway/__init__.py /src/gateway/avd_gateway/prices.py /src/gateway/avd_gateway/operator_assertion.py /opt/pydeps/avd_gateway/ && \
    chmod -R a-w /opt/pydeps

FROM gcr.io/distroless/python3-debian13:nonroot

WORKDIR /app

COPY --from=builder --chown=0:0 /opt/pydeps /opt/pydeps

ENV PYTHONPATH=/opt/pydeps \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8080 \
    MCP_EGRESS_MODE=redacted

USER nonroot
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD ["/usr/bin/python3", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=2)"]

CMD ["-m", "avd_swarm_mcp.http_server"]
