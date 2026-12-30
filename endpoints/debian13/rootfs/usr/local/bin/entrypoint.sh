#!/bin/bash
# Khởi động các dịch vụ của máy Debian 13 rồi chạy Wazuh agent ở foreground.
set -u
log() { echo "[debian13] $*"; }

# 1) rsyslog: ghi /var/log/auth.log cho sshd
#    (Ubuntu chạy rsyslog bằng user "syslog", Debian chạy bằng root)
id syslog >/dev/null 2>&1 && chown syslog:adm /var/log/auth.log
rsyslogd || log "rsyslogd lỗi"

# 1b) execmon: log lệnh thực thi của snoopy (qua rsyslog) -> JSON cho Wazuh
mkdir -p /var/log/execmon && touch /var/log/snoopy.log /var/log/execmon/exec.json
id syslog >/dev/null 2>&1 && chown syslog:adm /var/log/snoopy.log
(tail -n0 -F /var/log/snoopy.log 2>/dev/null | python3 -u /usr/local/bin/execmon.py /var/log/execmon/exec.json) &

# 2) UFW (cần NET_ADMIN). Lỗi thì chỉ cảnh báo, không dừng container.
if [ "${ENABLE_UFW:-true}" = "true" ]; then
  sed -i 's/^IPV6=.*/IPV6=no/' /etc/default/ufw
  { ufw --force reset && ufw default deny incoming && ufw default allow outgoing \
    && ufw allow 22/tcp && ufw allow 80/tcp && ufw --force enable; } >/dev/null 2>&1 \
    && log "UFW bật: deny incoming, allow 22/80" || log "Không bật được UFW (thiếu NET_ADMIN?)"
fi

# 2b) Mật khẩu tài khoản victim: lấy từ VICTIM_PASSWORD (do scripts/setup.sh sinh ngẫu nhiên).
#     Trống thì đặt một mật khẩu ngẫu nhiên không ai biết (kịch bản SSH của attacker sẽ không đăng nhập được).
if [ -n "${VICTIM_PASSWORD:-}" ]; then
  printf 'victim:%s\n' "$VICTIM_PASSWORD" | chpasswd && log "Đặt mật khẩu victim từ VICTIM_PASSWORD"
else
  printf 'victim:%s\n' "$(head -c 64 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | cut -c1-24)" | chpasswd
  log "VICTIM_PASSWORD trống: victim có mật khẩu ngẫu nhiên không ai biết. Chạy ./scripts/setup.sh rồi tạo lại container."
fi
unset VICTIM_PASSWORD

# 3) SSH + Apache
/usr/sbin/sshd && log "sshd chạy"
apachectl start && log "apache chạy"

# 4) Fail2Ban
rm -f /var/run/fail2ban/fail2ban.sock
fail2ban-client -x start >/dev/null && log "fail2ban chạy"

# 5) YARA watcher (quét file mới trong thư mục upload/tmp)
/usr/local/bin/yara-watch.sh >> /var/log/yara/watcher.log 2>&1 &

# 5b) Reverse shell watcher (quét /proc tìm reverse shell fileless)
/usr/local/bin/revshell-watch.sh >> /var/log/revshell/watcher.log 2>&1 &

# 5c) Phản ứng tự động có giới hạn (MINISOC_MODE: observe mặc định trong lab | enforce | off)
mkdir -p /var/log/mini-soc && touch /var/log/mini-soc/response.json /var/log/mini-soc/decoy.json
python3 /usr/local/sbin/mini-soc-responder >> /var/log/mini-soc/responder.log 2>&1 &

# 5d) File mồi + tài khoản mồi (honeytoken): mọi lần đụng tới đều là dấu hiệu tấn công
if [ "${LAB_DECOYS:-yes}" = yes ]; then
  python3 /usr/local/sbin/mini-soc-decoy --install >> /var/log/mini-soc/decoy-watch.log 2>&1
  (sleep 5; exec python3 /usr/local/sbin/mini-soc-decoy >> /var/log/mini-soc/decoy-watch.log 2>&1) &
  log "mini-soc-decoy: đã tạo mồi và đang theo dõi"
fi
log "mini-soc-responder chạy (chế độ ${MINISOC_MODE:-off})"

# 6) Wazuh agent: chờ token đăng ký do service "enroll" tạo
if [ ! -s /var/ossec/etc/client.keys ] && [ -z "${WAZUH_ENROLLMENT_TOKEN:-}" ]; then
  TOKEN_FILE="${WAZUH_TOKEN_FILE:-/enroll/token}"
  log "Chờ token đăng ký agent tại $TOKEN_FILE ..."
  for _ in $(seq 1 120); do [ -s "$TOKEN_FILE" ] && break; sleep 5; done
  if [ -s "$TOKEN_FILE" ]; then
    export WAZUH_ENROLLMENT_TOKEN="$(cat "$TOKEN_FILE")"
  else
    log "Không có token, agent sẽ không đăng ký được"; 
  fi
fi
export WAZUH_AGENT_NAME="${WAZUH_AGENT_NAME:-debian13}"

# Chờ Suricata tạo eve.json (container suricata dùng chung network namespace với máy này)
for _ in $(seq 1 30); do [ -e /var/log/suricata/eve.json ] && break; sleep 2; done

if [ -s /var/ossec/etc/client.keys ]; then
  # Đã đăng ký từ lần chạy trước (volume giữ client.keys): không dùng token nữa,
  # chỉ trỏ lại endpoint + CA để cấu hình được làm mới mà vẫn giữ danh tính agent.
  unset WAZUH_ENROLLMENT_TOKEN
  export WAZUH_MANAGER_ENDPOINT="${WAZUH_MANAGER_HOST:-wazuh.manager}:1517/wazuh-manager/"
  [ -f /var/ossec/etc/certs/root-ca.pem ] && export WAZUH_MANAGER_CA=/var/ossec/etc/certs/root-ca.pem
fi

exec /entrypoint-agent.sh
