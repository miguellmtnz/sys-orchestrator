FROM python:3.11-slim

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update && apt-get install -y --no-install-recommends \
    sleuthkit \
    tshark \
    sqlite3 \
    openssl \
    jq \
    ripgrep \
    file \
    binutils \
    xxd \
    curl \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir \
    cryptography \
    scapy \
    openpyxl \
    pypdf \
    pycryptodome

WORKDIR /workspace
