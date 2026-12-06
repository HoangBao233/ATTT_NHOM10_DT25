FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    openssh-server \
    nginx \
    dnsmasq \
    tcpdump \
    iproute2 \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /var/run/sshd \
    && useradd -m -s /bin/bash labuser \
    && echo "labuser:LabDemoOnly!2026" | chpasswd

EXPOSE 22 53/udp 80

COPY dnsmasq.conf /etc/dnsmasq.d/lab.conf

CMD ["/bin/bash", "-c", "service nginx start && service dnsmasq start && /usr/sbin/sshd -D"]
