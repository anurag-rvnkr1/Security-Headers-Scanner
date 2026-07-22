# syntax=docker/dockerfile:1
#
# Build from the repository root:
#   docker build --file Docker/Dockerfile --tag security-headers-scanner:latest .

ARG PYTHON_VERSION=3.12

FROM python:${PYTHON_VERSION}-slim-bookworm AS builder

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /build

# Native build tooling is intentionally confined to this stage. It supports
# source distributions without increasing the runtime image's attack surface.
RUN apt-get update \
    && apt-get install --yes --no-install-recommends \
        build-essential \
        libxml2-dev \
        libxslt1-dev \
    && rm -rf /var/lib/apt/lists/*

COPY . .

RUN python -m pip install --upgrade pip setuptools wheel \
    && python -m pip wheel --wheel-dir /wheels .


FROM python:${PYTHON_VERSION}-slim-bookworm AS runtime

LABEL org.opencontainers.image.title="Security Headers Scanner" \
      org.opencontainers.image.description="HTTP response security-header assessment CLI" \
      org.opencontainers.image.source="https://github.com/anurag-rvnkr1/Security-Headers-Scanner" \
      org.opencontainers.image.licenses="Apache-2.0"

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/home/scanner/.local/bin:${PATH}"

RUN apt-get update \
    && apt-get install --yes --no-install-recommends \
        libxml2 \
        libxslt1.1 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 scanner \
    && useradd --create-home --uid 10001 --gid scanner --shell /usr/sbin/nologin scanner

WORKDIR /app

COPY --from=builder /wheels /wheels

RUN python -m pip install --no-cache-dir /wheels/*.whl \
    && rm -rf /wheels

USER scanner:scanner

ENTRYPOINT ["security-headers-scanner"]
CMD ["--help"]
