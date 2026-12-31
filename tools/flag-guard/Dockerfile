FROM python:3.12-slim

ARG TOGGLE_VERSION=1.0.0.11.cc19124
ENV TOGGLE_VERSION=${TOGGLE_VERSION}
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system flagguard \
    && useradd --system --gid flagguard --home /app flagguard

WORKDIR /app
COPY pyproject.toml README.md flag_guard.py ./
COPY flag_guard ./flag_guard

RUN pip install --no-cache-dir .

USER flagguard
ENTRYPOINT ["flag-guard"]
