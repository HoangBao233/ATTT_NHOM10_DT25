FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    openssh-server \
    nginx \
    dnsmasq \
    tcpdump \
    iproute2 \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /var/run/sshd

# Cau hinh dnsmasq chi phan giai cuc bo trong mang lab internal:true
RUN printf "no-resolv\nlisten-address=127.0.0.1,172.28.0.10\nbind-interfaces\naddress=/#/172.28.0.10\n" > /etc/dnsmasq.d/lab.conf

# Cho phep dang nhap SSH bang mat khau de mo phong brute-force trong lab
RUN sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config \
    && sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config

EXPOSE 22 53/udp 80

CMD ["/bin/bash", "-c", "set -e; if [ -f /run/demo_keys/demo_credentials.env ]; then . /run/demo_keys/demo_credentials.env; fi; id -u \"${LAB_SSH_USER:-labuser}\" >/dev/null 2>&1 || useradd -m -s /bin/bash \"${LAB_SSH_USER:-labuser}\"; echo \"${LAB_SSH_USER:-labuser}:${LAB_SSH_PASS:-LabDemoOnly!2026}\" | chpasswd; service nginx start; service dnsmasq start; exec /usr/sbin/sshd -D"]
