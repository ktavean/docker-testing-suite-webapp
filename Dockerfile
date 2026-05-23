# ═══════════════════════════════════════════════════════════════
#  Docker Hardening Hub v0.8
#  Multi-stage build: Node → Python runtime
#
#  Scanners: Hadolint (static lint) + Trivy (config + base image
#  CVEs) + OSV/NVD (package CVEs) + CIS advisors + Dive (image
#  layer efficiency, via separate image-analysis pipeline)
#
#  Stateless backend — no database, no persistent volume. Scan
#  history is owned by the browser (localStorage).
#
#  No Podman, no sandbox, no --privileged, no special flags.
#  Run: podman run -d -p 8080:8080 licenta:latest
# ═══════════════════════════════════════════════════════════════

# ── Stage 1: Build React frontend ────────────────────────────
FROM docker.io/library/node:22-alpine AS frontend

WORKDIR /build
COPY frontend/package*.json ./
RUN npm install --ignore-scripts
COPY frontend/ .
RUN npm run build

# ── Stage 2: Runtime ─────────────────────────────────────────
FROM docker.io/library/python:3.12-slim-bookworm

LABEL maintainer="security-tools@example.com"
LABEL description="Docker Hardening Hub — Dockerfile + image security scanner"

ENV DEBIAN_FRONTEND=noninteractive

# System deps: nginx, supervisor, curl, skopeo (registry → tarball,
# no daemon required). Single layer, aggressive cleanup.
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        nginx \
        supervisor \
        curl \
        ca-certificates \
        skopeo && \
    rm -rf /var/lib/apt/lists/*

# Hadolint
ARG HADOLINT_VERSION=2.12.0
RUN curl -fsSL \
        "https://github.com/hadolint/hadolint/releases/download/v${HADOLINT_VERSION}/hadolint-Linux-x86_64" \
        -o /usr/local/bin/hadolint && \
    chmod +x /usr/local/bin/hadolint

# Trivy
ARG TRIVY_VERSION=0.70.0
RUN curl -fsSL \
        "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.deb" \
        -o /tmp/trivy.deb && \
    dpkg -i /tmp/trivy.deb && \
    rm /tmp/trivy.deb

# Dive — layer-efficiency analyzer for the image-analysis pipeline.
# Reads docker-archive tarballs directly, no daemon needed.
ARG DIVE_VERSION=0.13.1
RUN curl -fsSL \
        "https://github.com/wagoodman/dive/releases/download/v${DIVE_VERSION}/dive_${DIVE_VERSION}_linux_amd64.tar.gz" \
        -o /tmp/dive.tar.gz && \
    tar -xzf /tmp/dive.tar.gz -C /usr/local/bin dive && \
    chmod +x /usr/local/bin/dive && \
    rm /tmp/dive.tar.gz

# Python deps
COPY backend/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt && rm /tmp/requirements.txt

# Non-root user. Image-analysis tarballs are written to /tmp by the
# router (transient — cleaned up by the worker per-job). No persistent
# volume needed: history lives in the browser's localStorage.
RUN useradd -u 1000 -m -s /bin/sh appuser && \
    mkdir -p /app && \
    chown -R appuser:appuser /app

# App code
COPY --chown=appuser:appuser backend/ /app/
COPY --from=frontend --chown=appuser:appuser /build/dist/ /app/static/
COPY nginx.conf /etc/nginx/nginx.conf
COPY supervisord.conf /etc/supervisord.conf

EXPOSE 8080

USER appuser

CMD ["supervisord", "-c", "/etc/supervisord.conf"]

HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
    CMD curl -sf http://localhost:8080/api/health || exit 1
