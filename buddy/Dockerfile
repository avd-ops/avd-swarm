# AVD Workbench / avd-buddy Container App image (docs/decisions/0010-avd-buddy-container-app-hosting.md, docs/workbench-spec.md).
# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
#
# Hardened 2-stage build (LASR execution minimalism, ADR 0038):
# - Stage 1 installs pyyaml and generates PWA icons.
# - Stage 2 runs on shell-less distroless python3-debian13:nonroot (UID 65532) with root-owned read-only /app.

FROM python:3.13-slim-trixie AS builder

WORKDIR /app

RUN pip install --no-cache-dir --target /opt/pydeps pyyaml==6.0.2

COPY assets/buddy/ /app/assets/buddy/
COPY assets/assistant/ /app/assets/assistant/
COPY governance/buddy-voice.yml /app/governance/buddy-voice.yml
COPY governance/assistant-triage.yml /app/governance/assistant-triage.yml
COPY governance/model-prices.yml /app/governance/model-prices.yml
COPY governance/assistant-index.yml /app/governance/assistant-index.yml
COPY governance/answers.yml /app/governance/answers.yml
COPY governance/policy.yml /app/governance/policy.yml
COPY governance/compliance.yml /app/governance/compliance.yml
COPY catalog/ /app/catalog/
COPY contracts/ /app/contracts/
COPY gate/ /app/gate/
COPY mcp_server/ /app/mcp_server/
COPY gateway/avd_gateway/__init__.py /app/gateway/avd_gateway/__init__.py
COPY gateway/avd_gateway/prices.py /app/gateway/avd_gateway/prices.py
COPY gateway/avd_gateway/operator_assertion.py /app/gateway/avd_gateway/operator_assertion.py
COPY scripts/voice_check.py /app/scripts/voice_check.py
COPY scripts/build_buddy_icons.py /app/scripts/build_buddy_icons.py
COPY scripts/scan_issue_leaks.py /app/scripts/scan_issue_leaks.py
COPY scripts/public-ids.txt /app/scripts/public-ids.txt
COPY buddy/ /app/buddy/

RUN python3 /app/scripts/build_buddy_icons.py && \
    chmod -R a-w /app /opt/pydeps

FROM gcr.io/distroless/python3-debian13:nonroot

WORKDIR /app

COPY --from=builder --chown=0:0 /opt/pydeps /opt/pydeps
COPY --from=builder --chown=0:0 /app /app

ENV PYTHONPATH=/opt/pydeps \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8080 \
    BUDDY_REQUIRE_EASY_AUTH=true \
    BUDDY_SIM_MODE=false

USER nonroot
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD ["/usr/bin/python3", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=2)"]

CMD ["/app/buddy/server.py"]
