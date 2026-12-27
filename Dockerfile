# ORI SIEM — imagem de laboratório/CLI (batch, sem porta exposta).
# Multi-stage, base fixada, usuário não-root, sem cache de pip.
# Antes de produção: fixar a base também por digest (Dependabot propõe).
FROM python:3.12-slim-bookworm AS builder
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /build
COPY requirements.txt ./
RUN python -m venv /opt/venv \
 && /opt/venv/bin/pip install --no-cache-dir -r requirements.txt

FROM python:3.12-slim-bookworm AS runtime
ARG VERSION=0.5.0
LABEL org.opencontainers.image.title="ORI SIEM" \
      org.opencontainers.image.description="SIEM + SOAR open source original (CLI/núcleo)" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/orisiem/orisiem"
ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONPATH="/app/src" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
RUN groupadd --gid 10001 ori && useradd --uid 10001 --gid 10001 \
      --no-create-home --shell /usr/sbin/nologin ori \
 && mkdir -p /app/saida-soar && chown 10001:10001 /app/saida-soar
COPY --from=builder /opt/venv /opt/venv
WORKDIR /app
COPY --chown=10001:10001 src ./src
COPY --chown=10001:10001 regras ./regras
COPY --chown=10001:10001 playbooks ./playbooks
COPY --chown=10001:10001 exemplos ./exemplos
COPY --chown=10001:10001 LICENSE NOTICE ./
USER 10001:10001
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD ["python", "-c", "import siem_soar; print(siem_soar.__version__)"]
ENTRYPOINT ["python", "-m", "siem_soar"]
CMD ["--help"]
