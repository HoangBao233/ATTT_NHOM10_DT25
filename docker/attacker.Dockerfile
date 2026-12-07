FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap \
    hydra \
    hping3 \
    curl \
    dnsutils \
    openssh-client \
    sshpass \
    tcpdump \
    iputils-ping \
    python3 \
    python3-scapy \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /workspace
CMD ["sleep", "infinity"]
