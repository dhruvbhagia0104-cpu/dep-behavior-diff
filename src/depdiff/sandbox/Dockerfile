# Sandbox image used by the Docker backend.
# Pin the base image by digest in production (Dependabot can bump it).
FROM python:3.12-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends strace util-linux \
 && rm -rf /var/lib/apt/lists/* \
 && python -m pip install --no-cache-dir --upgrade pip setuptools wheel

WORKDIR /work
