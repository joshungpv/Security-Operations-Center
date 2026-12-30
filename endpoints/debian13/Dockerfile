# Máy chủ Debian 13 "nạn nhân": Apache + SSH + UFW + Fail2Ban + YARA + Wazuh agent 5.0.0
# Agent được lấy thẳng từ image chính thức wazuh/wazuh-agent nên không cần
# truy cập packages.wazuh.com lúc build.
ARG WAZUH_VERSION=5.0.0
ARG BASE_IMAGE=debian:13
FROM wazuh/wazuh-agent:${WAZUH_VERSION} AS wazuh-agent

FROM ${BASE_IMAGE}
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      apache2 openssh-server rsyslog fail2ban ufw iptables yara inotify-tools \
      python3 ca-certificates curl snoopy procps iproute2 tzdata sudo \
 && rm -rf /var/lib/apt/lists/*

# ---- Wazuh agent (copy từ image chính thức) ----
COPY --from=wazuh-agent /var/ossec /var/ossec
COPY --from=wazuh-agent /etc/cont-init.d /etc/cont-init.d
COPY --from=wazuh-agent /permanent_data.env /permanent_data.env
RUN groupadd -r wazuh && useradd -r -g wazuh -d /var/ossec -s /usr/sbin/nologin wazuh \
 && find /var/ossec -uid 101 -exec chown -h wazuh {} + \
 && find /var/ossec -gid 101 -exec chgrp -h wazuh {} +

# ---- Cấu hình dịch vụ ----
COPY rootfs/ /
COPY wazuh/ossec.conf /wazuh-config-mount/etc/ossec.conf
RUN chmod +x /usr/local/bin/*.sh \
 && mkdir -p /var/run/sshd /var/log/yara /var/log/revshell /var/log/suricata /var/log/fail2ban /var/quarantine /var/www/html/uploads \
 && chown www-data:www-data /var/www/html/uploads && chmod 1777 /var/www/html/uploads \
 # Tài khoản "victim" (CHỈ dùng trong lab). Mật khẩu KHÔNG cố định trong image:
 # entrypoint đặt từ biến VICTIM_PASSWORD (scripts/setup.sh sinh ngẫu nhiên), trước đó tài khoản bị khoá.
 && useradd -m -s /bin/bash victim && passwd -l victim >/dev/null \
 && sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config \
 && sed -i 's/^#\?LogLevel.*/LogLevel VERBOSE/' /etc/ssh/sshd_config \
 && sed -i 's/^module(load="imklog"/#module(load="imklog"/' /etc/rsyslog.conf \
 && touch /var/log/auth.log /var/log/fail2ban.log /var/log/yara/yara.json /var/log/revshell/revshell.json /var/log/fail2ban/fail2ban.json

# Giám sát lệnh thực thi (execve) bằng snoopy: mọi tiến trình mới nạp libsnoopy qua ld.so.preload
RUN chmod +x /usr/local/bin/execmon.py \
 && lib=$(dpkg -L snoopy | grep -m1 'libsnoopy.so$') && echo "$lib" > /etc/ld.so.preload
EXPOSE 22 80
HEALTHCHECK --interval=30s --timeout=10s --start-period=120s --retries=5 \
  CMD /var/ossec/bin/wazuh-control status | grep -q "wazuh-agentd is running" && curl -fs http://localhost/ >/dev/null
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
