# avd-swarm alert-job Container Apps Job image (ADR 0082 Phase 2).
# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
#
# Hardened 2-stage distroless build matching buddy/Dockerfile and spikes/s1a/agent_api/Dockerfile:
# - Stage 1 installs pinned pyyaml==6.0.2 into /opt/pydeps and stages read-only runtime modules.
# - Stage 2 runs on shell-less distroless python3-debian13:nonroot (UID 65532) with root-owned read-only /app.

FROM python:3.13-slim-trixie AS builder

WORKDIR /app

RUN pip install --no-cache-dir --target /opt/pydeps pyyaml==6.0.2

COPY governance/ /app/governance/
COPY contracts/ /app/contracts/
COPY catalog/ /app/catalog/
COPY runbooks/ /app/runbooks/
COPY gate/ /app/gate/
COPY gateway/avd_gateway/ /app/gateway/avd_gateway/
COPY mcp_server/avd_swarm_mcp/ /app/mcp_server/avd_swarm_mcp/
COPY runner/avd_runner/ /app/runner/avd_runner/
COPY scripts/scan_issue_leaks.py /app/scripts/scan_issue_leaks.py
COPY scripts/public-ids.txt /app/scripts/public-ids.txt

RUN chmod -R a-w /app /opt/pydeps

FROM gcr.io/distroless/python3-debian13:nonroot

LABEL org.opencontainers.image.source="https://github.com/avd-ops/avd-swarm"

WORKDIR /app

COPY --from=builder --chown=0:0 /opt/pydeps /opt/pydeps
COPY --from=builder --chown=0:0 /app /app

ENV PYTHONPATH=/opt/pydeps:/app:/app/runner:/app/gateway:/app/gate:/app/mcp_server:/app/scripts \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

USER nonroot

ENTRYPOINT ["/usr/bin/python3", "-m", "avd_runner", "alert-job"]
