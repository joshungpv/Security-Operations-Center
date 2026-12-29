# Máy tấn công giả lập (thay cho Kali trong sơ đồ gốc). CHỈ dùng trong lab.
ARG BASE_IMAGE=ubuntu:26.04
FROM ${BASE_IMAGE}
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      nmap hydra nikto sqlmap curl sshpass openssh-client netcat-openbsd \
      iputils-ping dnsutils ca-certificates python3 \
 && rm -rf /var/lib/apt/lists/*
COPY attacks/ /opt/attacks/
RUN chmod +x /opt/attacks/*.sh
WORKDIR /opt/attacks
CMD ["sleep", "infinity"]
