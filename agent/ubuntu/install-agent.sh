#!/usr/bin/env bash
# mini-SOC – cài Wazuh agent 5.x + Fail2Ban + YARA lên MỘT server Ubuntu thật (chạy bằng root).
#
#   sudo ./install-agent.sh --token-file /root/wazuh.token [tuỳ chọn]
#   echo "$TOKEN" | sudo ./install-agent.sh --token-stdin [tuỳ chọn]
#
# Mặc định AN TOÀN: chế độ "observe" (Fail2Ban chỉ ghi lại IP đáng chặn, không chặn),
# active response của Wazuh tắt, YARA chỉ phát hiện (không cách ly), UFW không bị động tới.
# Chạy lại script bao nhiêu lần cũng được (idempotent): lần sau chỉ cập nhật cấu hình.
#
# Tuỳ chọn:
#   --token-file FILE | --token-stdin   enrollment token (tạo trên máy quản lý bằng mint-token.sh)
#   --name NAME              tên agent (mặc định: hostname)
#   --method apt|deb|bundle  cách cài agent (mặc định apt: repo chính thức packages.wazuh.com)
#   --package FILE           file .deb (với --method deb) hoặc .tar.gz (với --method bundle)
#   --version VER            phiên bản gói (mặc định 5.0.0-1)
#   --mode observe|enforce   observe = chỉ cảnh báo (mặc định lần đầu); enforce = Fail2Ban chặn thật.
#                            Được nhớ ở /etc/mini-soc/mode: chạy lại không có --mode thì giữ chế độ cũ.
#   --admin-ip CIDR          IP/CIDR không bao giờ bị Fail2Ban chặn (lặp lại được, được nhớ ở
#                            /etc/mini-soc/admin-ips). IP SSH hiện tại và IP máy quản lý luôn được thêm.
#   --ufw                    bật UFW: deny incoming, cho phép cổng SSH (+ --allow-port)
#   --allow-port SPEC        cổng UFW cho phép thêm, VD 80/tcp, 443/tcp (lặp lại được)
#   --ufw-force              bật UFW kể cả khi còn dịch vụ đang nghe mà chưa được cho phép
#   --no-fail2ban | --no-yara   bỏ qua thành phần tương ứng
#   --yara-dirs "D1 D2"      thư mục YARA theo dõi (mặc định /tmp /var/tmp /dev/shm + web root; được nhớ)
#   --yara-rules FILE        file rule YARA (mặc định files/rules.yar hoặc yara/rules.yar của repo)
#   --yara-quarantine        cách ly file khớp rule vào /var/quarantine
#   --auditd                 cài auditd + bộ luật mini-SOC (execve, reverse shell, leo thang quyền,
#                            cron/systemd/ld.so.preload...) và cho Wazuh đọc audit.log
#   --auditd-exec all|users  ghi execve của mọi tiến trình (all, mặc định) hoặc chỉ người dùng
#                            đăng nhập + user web www-data (users, ít log hơn trên server bận)
#   --allow-active-response  giữ active response của Wazuh (mặc định tắt)
#   --response off|observe|enforce  phản ứng tự động có giới hạn (mini-soc-responder): chặn IP, khoá phiên,
#                            cô lập máy khi có tín hiệu tin cậy cao; luôn có danh sách loại trừ (IP quản trị),
#                            tự hoàn tác sau TTL, giới hạn số lần. Mặc định off. Được nhớ ở /etc/mini-soc/response.conf
#   --decoys | --no-decoys   file mồi (/root/.aws/credentials, <web root>/.env.backup, /var/backups/db-root.cnf)
#                            + tài khoản mồi (svc-deploy, backup-adm: hết hạn, khoá mật khẩu, nologin). Mọi lần
#                            đọc file hay thử đăng nhập đều là cảnh báo. Mặc định tắt; được nhớ.
#   --reconfigure            chỉ cập nhật cấu hình, không cần token (agent đã đăng ký)
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
FILES="$HERE/files"
MARK_BEGIN="<!-- mini-soc:begin (quản lý bởi install-agent.sh, đừng sửa tay) -->"
MARK_END="<!-- mini-soc:end -->"
OSSEC=/var/ossec
CONF=$OSSEC/etc/ossec.conf

info() { printf '\033[1;34m[mini-soc]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[mini-soc]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[mini-soc] LỖI:\033[0m %s\n' "$*" >&2; exit 1; }

# ─────────────────────────── tham số ───────────────────────────
TOKEN="${WAZUH_ENROLLMENT_TOKEN:-}"; NAME="$(hostname -s)"; METHOD=apt; PACKAGE=""; VERSION="5.0.0-1"
MODE=""; ADMIN_IPS=(); UFW=false; UFW_FORCE=false; ALLOW_PORTS=(); F2B=true; YARA=true
YARA_DIRS=""; YARA_RULES=""; YARA_QUAR=false; KEEP_AR=false; RECONF=false; AUDITD=false; AUDIT_EXEC=all
RESPONSE=""; DECOYS=""
while [ $# -gt 0 ]; do
  case "$1" in
    --token-file) TOKEN="$(tr -d ' \r\n' < "${2:?}")"; shift 2 ;;
    --token-stdin) TOKEN="$(head -c 8192 | tr -d ' \r\n')"; shift ;;
    --name) NAME="${2:?}"; shift 2 ;;
    --method) METHOD="${2:?}"; shift 2 ;;
    --package) PACKAGE="${2:?}"; shift 2 ;;
    --version) VERSION="${2:?}"; shift 2 ;;
    --mode) MODE="${2:?}"; shift 2 ;;
    --admin-ip) ADMIN_IPS+=("${2:?}"); shift 2 ;;
    --ufw) UFW=true; shift ;;
    --ufw-force) UFW_FORCE=true; shift ;;
    --allow-port) ALLOW_PORTS+=("${2:?}"); shift 2 ;;
    --no-fail2ban) F2B=false; shift ;;
    --no-yara) YARA=false; shift ;;
    --yara-dirs) YARA_DIRS="${2:?}"; shift 2 ;;
    --yara-rules) YARA_RULES="${2:?}"; shift 2 ;;
    --yara-quarantine) YARA_QUAR=true; shift ;;
    --allow-active-response) KEEP_AR=true; shift ;;
    --auditd) AUDITD=true; shift ;;
    --auditd-exec) AUDIT_EXEC="${2:?}"; shift 2 ;;
    --reconfigure) RECONF=true; shift ;;
    --response) RESPONSE="${2:?}"; shift 2 ;;
    --decoys) DECOYS=true; shift ;;
    --no-decoys) DECOYS=false; shift ;;
    -h|--help) sed -n '2,41p' "$0"; exit 0 ;;
    *) die "Tham số không hợp lệ: $1 (xem --help)" ;;
  esac
done
# Chế độ được nhớ giữa các lần chạy; lần đầu mặc định observe
[ -z "$MODE" ] && MODE=$(cat /etc/mini-soc/mode 2>/dev/null || echo observe)
case "$MODE" in observe|enforce) ;; *) die "--mode phải là observe hoặc enforce" ;; esac
case "$METHOD" in apt|deb|bundle) ;; *) die "--method phải là apt, deb hoặc bundle" ;; esac
case "$AUDIT_EXEC" in all|users) ;; *) die "--auditd-exec phải là all hoặc users" ;; esac
# --response được nhớ; lần đầu mặc định off
[ -z "$RESPONSE" ] && RESPONSE=$(sed -n 's/^MODE=//p' /etc/mini-soc/response.conf 2>/dev/null | head -1)
RESPONSE="${RESPONSE:-off}"
case "$RESPONSE" in off|observe|enforce) ;; *) die "--response phải là off, observe hoặc enforce" ;; esac
# --decoys được nhớ (mồi đã cài thì giữ, trừ khi --no-decoys)
[ -z "$DECOYS" ] && { [ -f /var/lib/mini-soc/decoys.json ] && DECOYS=true || DECOYS=false; }
# --auditd được nhớ: chạy lại (VD --reconfigure) không cần nhắc lại
[ -f /etc/audit/rules.d/mini-soc.rules ] && AUDITD=true
[[ "$NAME" =~ ^[A-Za-z0-9._-]+$ ]] || die "Tên agent chỉ được gồm chữ, số, . _ -"

[ "$(id -u)" -eq 0 ] || die "Cần chạy bằng root (sudo)."
OS_ID=$(. /etc/os-release; echo "${ID:-}"); OS_VER=$(. /etc/os-release; echo "${VERSION_ID:-}")
OS_PRETTY=$(. /etc/os-release; echo "${PRETTY_NAME:-?}")
[ "$OS_ID" = "ubuntu" ] || warn "Script viết cho Ubuntu; hệ điều hành này là '$OS_PRETTY'. Tiếp tục với rủi ro của bạn."
command -v systemctl >/dev/null || die "Cần systemd."
export DEBIAN_FRONTEND=noninteractive

ENROLLED=false
[ -s $OSSEC/etc/client.keys ] && ENROLLED=true
if ! $ENROLLED && ! $RECONF && [ -z "$TOKEN" ]; then
  die "Chưa có enrollment token. Tạo trên máy quản lý:  ./scripts/mint-token.sh <địa-chỉ-manager>"
fi

apt_install() { apt-get install -y --no-install-recommends "$@" >/dev/null; }
APT_UPDATED=false
apt_update_once() { $APT_UPDATED || { apt-get update -qq; APT_UPDATED=true; }; }

# ─────────────────────────── 1) Wazuh agent ───────────────────────────
install_agent_apt() {
  apt_update_once; apt_install ca-certificates curl gnupg
  if [ ! -s /usr/share/keyrings/wazuh.gpg ]; then
    curl -fsS https://packages.wazuh.com/key/GPG-KEY-WAZUH \
      | gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import >/dev/null 2>&1
    chmod 644 /usr/share/keyrings/wazuh.gpg
  fi
  echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/production/5.x/apt/ stable main" \
    > /etc/apt/sources.list.d/wazuh.list
  apt-get update -qq
  # Gói đọc token/tên từ biến môi trường lúc cài (postinst)
  WAZUH_ENROLLMENT_TOKEN="$TOKEN" WAZUH_AGENT_NAME="$NAME" \
    apt-get install -y "wazuh-agent=$VERSION" >/dev/null
}

install_agent_deb() {
  [ -f "$PACKAGE" ] || die "--method deb cần --package <file .deb>"
  apt_update_once
  WAZUH_ENROLLMENT_TOKEN="$TOKEN" WAZUH_AGENT_NAME="$NAME" \
    apt-get install -y "$(realpath "$PACKAGE")" >/dev/null
}

# Bundle = /var/ossec lấy từ image chính thức wazuh/wazuh-agent (agent/ubuntu/make-bundle.sh).
# Dùng khi server không tới được packages.wazuh.com. Cấu hình token giống cách image làm.
install_agent_bundle() {
  [ -f "$PACKAGE" ] || die "--method bundle cần --package <wazuh-agent-*-bundle.tar.gz>"
  getent group wazuh >/dev/null || groupadd -r wazuh
  id wazuh >/dev/null 2>&1 || useradd -r -g wazuh -d $OSSEC -s /usr/sbin/nologin wazuh
  local tmp; tmp=$(mktemp -d)
  tar -xzf "$PACKAGE" -C "$tmp" --numeric-owner
  [ -x "$tmp/var/ossec/bin/wazuh-agentd" ] || die "Bundle không hợp lệ"
  rm -rf "$tmp/var/ossec/data_tmp"
  local bid; bid=$(cat "$tmp/bundle-wazuh-uid" 2>/dev/null || echo 101)
  find "$tmp/var/ossec" -uid "$bid" -exec chown -h wazuh {} +
  find "$tmp/var/ossec" -gid "$bid" -exec chgrp -h wazuh {} +
  mkdir -p $OSSEC && cp -a "$tmp/var/ossec/." $OSSEC/
  rm -rf "$tmp"
  sed -i 's#<config-profile>.*</config-profile>#<config-profile>ubuntu, ubuntu'"${OS_VER%%.*}"'</config-profile>#' "$CONF"
  # Địa chỉ manager lấy từ chính token (bộ giải mã của agent), token để ở chỗ agent đọc lần đầu
  local desc adr
  desc=$(printf '%s' "$TOKEN" | $OSSEC/bin/wazuh-agentd --show-token 2>&1) || die "Token bị từ chối: $desc"
  adr=$(printf '%s\n' "$desc" | sed -n 's/^adr: //p')
  [ -n "$adr" ] || die "Token không chứa địa chỉ manager"
  sed -i "/<manager>/,/<\/manager>/ s#<endpoint>.*</endpoint>#<endpoint>${adr}</endpoint>#" "$CONF"
  sed -i "s#<agent_name>.*</agent_name>#<agent_name>${NAME}</agent_name>#" "$CONF"
  : > $OSSEC/etc/enrollment_token; chmod 600 $OSSEC/etc/enrollment_token; chown root:root $OSSEC/etc/enrollment_token
  printf '%s' "$TOKEN" > $OSSEC/etc/enrollment_token
  install -m 644 "$FILES/wazuh-agent.service" /etc/systemd/system/wazuh-agent.service
}

if $ENROLLED; then
  info "Agent đã đăng ký trước đó ($(cut -d' ' -f2 $OSSEC/etc/client.keys | head -1)): chỉ cập nhật cấu hình."
elif $RECONF; then
  [ -x $OSSEC/bin/wazuh-agentd ] || die "--reconfigure nhưng chưa cài agent"
else
  info "Cài Wazuh agent (cách: $METHOD, tên: $NAME)..."
  "install_agent_$METHOD"
  [ "$METHOD" != bundle ] && apt-mark hold wazuh-agent >/dev/null 2>&1 || true
fi
[ -f "$CONF" ] || die "Không thấy $CONF sau khi cài agent"

# Địa chỉ manager (để thêm vào ignoreip của Fail2Ban)
MANAGER_HOST=$(sed -n '/<manager>/,/<\/manager>/ s#.*<endpoint>\([^<]*\)</endpoint>.*#\1#p' "$CONF" | head -1)
MANAGER_HOST="${MANAGER_HOST%%/*}"; MANAGER_HOST="${MANAGER_HOST%:*}"; MANAGER_HOST="${MANAGER_HOST#[}"; MANAGER_HOST="${MANAGER_HOST%]}"
MANAGER_IPS=$(getent ahosts "$MANAGER_HOST" 2>/dev/null | awk '{print $1}' | sort -u | paste -sd' ' -) || true
[ -z "$MANAGER_IPS" ] && [[ "$MANAGER_HOST" =~ ^[0-9.]+$ ]] && MANAGER_IPS="$MANAGER_HOST"

# ─────────────────────────── 2) cấu hình agent ───────────────────────────
WEB_LOGS=(); WEB_ROOTS=()
[ -f /var/log/apache2/access.log ] && WEB_LOGS+=(/var/log/apache2/access.log /var/log/apache2/error.log)
[ -f /var/log/nginx/access.log ] && WEB_LOGS+=(/var/log/nginx/access.log /var/log/nginx/error.log)
[ -d /var/www ] && WEB_ROOTS+=(/var/www)

BLOCK=$(mktemp -p /run mini-soc-block.XXXXXX)   # /run: không nằm trong vùng FIM theo dõi
{
  echo "$MARK_BEGIN"
  echo "<ossec_config>"
  [ -f /var/log/auth.log ] && printf '  <localfile>\n    <log_format>syslog</log_format>\n    <location>/var/log/auth.log</location>\n  </localfile>\n'
  for l in "${WEB_LOGS[@]}"; do
    printf '  <localfile>\n    <log_format>apache</log_format>\n    <location>%s</location>\n  </localfile>\n' "$l"
  done
  if $F2B; then
    printf '  <localfile>\n    <log_format>syslog</log_format>\n    <location>/var/log/fail2ban.log</location>\n  </localfile>\n'
    printf '  <localfile>\n    <log_format>json</log_format>\n    <location>/var/log/fail2ban/fail2ban.json</location>\n  </localfile>\n'
  fi
  $YARA && printf '  <localfile>\n    <log_format>json</log_format>\n    <location>/var/log/yara/yara.json</location>\n  </localfile>\n'
  $AUDITD && printf '  <localfile>\n    <log_format>audit</log_format>\n    <location>/var/log/audit/audit.log</location>\n  </localfile>\n'
  [ "$RESPONSE" != off ] && printf '  <localfile>\n    <log_format>json</log_format>\n    <location>/var/log/mini-soc/response.json</location>\n  </localfile>\n'
  $DECOYS && printf '  <localfile>\n    <log_format>json</log_format>\n    <location>/var/log/mini-soc/decoy.json</location>\n  </localfile>\n'
  cat <<'XML'
  <localfile>
    <log_format>full_command</log_format>
    <command>ss -ltnpH | awk '{print $4, $6}' | sort</command>
    <alias>listening-ports</alias>
    <frequency>600</frequency>
  </localfile>
  <syscheck>
    <!-- Cả /etc theo dõi tức thời: cấu hình truy cập + tài khoản (ssh, sudoers, passwd, group, pam.d),
         chỗ cài cắm duy trì (crontab, cron.d, systemd/system, profile.d, ld.so.preload, rc.local, profile,
         bash.bashrc) và cấu hình chính các công cụ phòng thủ (fail2ban, ufw, yara).
         KHÔNG khai báo từng file: theo dõi một file mất tác dụng sau lần đầu file bị thay bằng file mới
         (useradd, sed -i, trình soạn thảo đều làm vậy) – đã thấy khi đo trên Ubuntu thật. -->
    <directories realtime="yes" check_all="yes" report_changes="yes">/etc</directories>
    <directories realtime="yes" check_all="yes">/usr/lib/systemd/system</directories>
    <directories realtime="yes" check_all="yes" report_changes="yes">/var/spool/cron</directories>
    <!-- Trong thư mục home chỉ theo dõi file khởi động shell (~/.bashrc, ~/.profile...: T1546.004) và khoá SSH
         (authorized_keys: T1098.004), kể cả của user tạo SAU khi cài agent. recursion_level giới hạn ở
         /home/<user>/.ssh để không đặt inotify lên cả cây thư mục home -->
    <directories realtime="yes" check_all="yes" report_changes="yes" recursion_level="2" restrict=".bashrc$|.bash_profile$|.bash_login$|.bash_logout$|.profile$|.zshrc$|.zprofile$|.zshenv$|authorized_keys$|authorized_keys2$">/home</directories>
    <directories realtime="yes" check_all="yes" report_changes="yes" recursion_level="1" restrict=".bashrc$|.bash_profile$|.bash_login$|.profile$|.zshrc$|.zprofile$|.zshenv$|authorized_keys$|authorized_keys2$">/root</directories>
    <directories realtime="yes" check_all="yes" report_changes="yes">/root/.ssh,/home/*/.ssh</directories>
    <!-- thư mục tạm hay bị thả công cụ/mã độc (YARA cũng quét các thư mục này) -->
    <directories realtime="yes" check_all="yes">/tmp,/var/tmp,/dev/shm</directories>
    <directories check_all="yes">/usr/local/bin,/usr/local/sbin</directories>
    <ignore>/etc/ld.so.cache</ignore>
    <ignore>/etc/mtab</ignore>
    <!-- file tạm của chính Wazuh agent (hc_*) và của Docker mỗi lần docker exec / healthcheck (runc-process*):
         không phải dấu hiệu tấn công, chỉ gây nhiễu -->
    <ignore type="sregex">^/tmp/hc_|^/tmp/runc-process</ignore>
    <nodiff>/etc/shadow</nodiff>
    <nodiff>/etc/gshadow</nodiff>
    <nodiff type="sregex">^/etc/ssl/private/</nodiff>
XML
  # /home/*/.ssh: thêm tường minh các thư mục đang có (phòng khi wildcard không được mở rộng)
  for h in /home/*/.ssh; do [ -d "$h" ] && printf '    <directories realtime="yes" check_all="yes" report_changes="yes">%s</directories>\n' "$h"; done
  for d in "${WEB_ROOTS[@]}"; do
    printf '    <directories realtime="yes" check_all="yes" report_changes="yes">%s</directories>\n' "$d"
  done
  # FIM đọc file để tính hash: phải bỏ qua file mồi, nếu không mỗi lần quét đều tự kích hoạt mồi
  if $DECOYS; then
    printf '    <ignore type="sregex">%s</ignore>\n' "$(python3 "$FILES/mini-soc-decoy.py" --paths | sed 's/^/^/; s/$/$/' | paste -sd'|')"
  fi
  echo "  </syscheck>"
  echo "</ossec_config>"
  echo "$MARK_END"
} > "$BLOCK"
[ -f /var/log/auth.log ] || warn "Không có /var/log/auth.log (thiếu rsyslog?): đăng nhập SSH sẽ không được Wazuh thấy. Cài: apt install rsyslog"

cp -a "$CONF" "$CONF.mini-soc.bak"
python3 - "$CONF" "$BLOCK" "$MARK_BEGIN" "$MARK_END" <<'PY'
import sys, re
conf, block, b, e = sys.argv[1:]
s = open(conf).read()
s = re.sub(re.escape(b) + r".*?" + re.escape(e) + r"\n?", "", s, flags=re.S)
s = s.rstrip("\n") + "\n\n" + open(block).read()
open(conf, "w").write(s)
PY
rm -f "$BLOCK"
if $KEEP_AR; then
  sed -i '/<active-response>/,/<\/active-response>/ s#<disabled>yes</disabled>#<disabled>no</disabled>#' "$CONF"
else
  sed -i '/<active-response>/,/<\/active-response>/ s#<disabled>no</disabled>#<disabled>yes</disabled>#' "$CONF"
fi

# ─────────────────────────── 3) Fail2Ban ───────────────────────────
# IP quản trị được nhớ giữa các lần chạy (xoá bớt: sửa /etc/mini-soc/admin-ips rồi chạy lại)
mkdir -p /etc/mini-soc
echo "$MODE" > /etc/mini-soc/mode
touch /etc/mini-soc/admin-ips
for ip in "${ADMIN_IPS[@]}"; do grep -qxF "$ip" /etc/mini-soc/admin-ips || echo "$ip" >> /etc/mini-soc/admin-ips; done
mapfile -t ADMIN_IPS < <(grep -vE '^\s*(#|$)' /etc/mini-soc/admin-ips)
ignore_list() {
  local l="127.0.0.1/8 ::1"
  for ip in "${ADMIN_IPS[@]}"; do l="$l $ip"; done
  [ -n "$MANAGER_IPS" ] && l="$l $MANAGER_IPS"
  # IP của phiên SSH đang chạy script: không bao giờ tự chặn chính mình
  local me="${SSH_CLIENT:-}"; me="${me%% *}"; [ -n "$me" ] && l="$l $me"
  [ -n "${SUDO_SSH_CLIENT:-}" ] && l="$l ${SUDO_SSH_CLIENT%% *}"
  # sudo xoá biến SSH_CLIENT -> lấy IP từ phiên đăng nhập của terminal hiện tại
  local who_ip; who_ip=$(who -m 2>/dev/null | sed -n 's/.*(\([0-9a-fA-F.:]*\)).*/\1/p')
  [ -n "$who_ip" ] && l="$l $who_ip"
  echo "$l" | tr ' ' '\n' | awk 'NF && !seen[$0]++' | paste -sd' ' -
}
if $F2B; then
  info "Cấu hình Fail2Ban (chế độ: $MODE)..."
  apt_update_once; apt_install fail2ban python3-systemd
  install -m 644 "$FILES/fail2ban/wazuh-json.conf" /etc/fail2ban/action.d/wazuh-json.conf
  mkdir -p /var/log/fail2ban; touch /var/log/fail2ban/fail2ban.json
  if [ "$MODE" = observe ]; then
    ACTION='wazuh-json[name=%(__name__)s, mode=observe, evban=would_ban, evunban=would_unban]'
  else
    ACTION='%(action_)s
            wazuh-json[name=%(__name__)s, mode=enforce]'
  fi
  BANACTION=iptables-multiport
  if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then BANACTION=ufw; fi
  $UFW && BANACTION=ufw
  # Ở chế độ enforce phải có công cụ chặn thật, nếu không Fail2Ban "ban" mà không chặn gì
  if [ "$MODE" = enforce ] && [ "$BANACTION" = iptables-multiport ] && ! command -v iptables >/dev/null; then
    apt_install iptables
  fi
  {
    cat <<EOF
# Quản lý bởi mini-SOC install-agent.sh (chế độ: $MODE). Sửa bằng cách chạy lại script.
[DEFAULT]
ignoreip  = $(ignore_list)
bantime   = 1h
bantime.increment = true
bantime.maxtime   = 1w
findtime  = 10m
maxretry  = 5
banaction = $BANACTION
banaction_allports = $BANACTION
action    = $ACTION

[sshd]
enabled  = true
backend  = systemd
mode     = aggressive

[recidive]
enabled  = true
EOF
    if [ -f /var/log/apache2/access.log ]; then
      printf '\n[apache-auth]\nenabled = true\n\n[apache-badbots]\nenabled = true\nmaxretry = 1\n\n[apache-noscript]\nenabled = true\n'
    fi
    if [ -f /var/log/nginx/access.log ]; then
      printf '\n[nginx-http-auth]\nenabled = true\n\n[nginx-botsearch]\nenabled = true\n'
    fi
  } > /etc/fail2ban/jail.d/mini-soc.local
  printf '[DEFAULT]\nlogtarget = /var/log/fail2ban.log\n' > /etc/fail2ban/fail2ban.d/mini-soc.local
  fail2ban-client -t >/dev/null || die "Cấu hình Fail2Ban lỗi: fail2ban-client -t"
  systemctl enable fail2ban >/dev/null 2>&1; systemctl restart fail2ban
fi

# ─────────────────────────── 4) YARA ───────────────────────────
if $YARA; then
  info "Cấu hình YARA watcher (cách ly: $YARA_QUAR)..."
  apt_update_once; apt_install yara inotify-tools python3
  src="$YARA_RULES"
  [ -z "$src" ] && for c in "$FILES/rules.yar" "$HERE/../../yara/rules.yar"; do [ -f "$c" ] && { src="$c"; break; }; done
  [ -f "$src" ] || die "Không tìm thấy file rule YARA (dùng --yara-rules)"
  yara -w "$src" /dev/null >/dev/null 2>&1 || die "File rule YARA lỗi cú pháp: $src"
  install -d -m 755 /etc/yara; install -m 644 "$src" /etc/yara/rules.yar
  install -m 755 "$FILES/yara-watch.sh" /usr/local/sbin/mini-soc-yara-watch
  install -m 644 "$FILES/mini-soc-yara-watch.service" /etc/systemd/system/mini-soc-yara-watch.service
  # Giữ danh sách thư mục cũ khi chạy lại mà không có --yara-dirs
  [ -z "$YARA_DIRS" ] && [ -f /etc/default/mini-soc-yara ] && YARA_DIRS=$(. /etc/default/mini-soc-yara; echo "${YARA_WATCH_DIRS:-}")
  dirs=$(echo ${YARA_DIRS:-/tmp /var/tmp /dev/shm ${WEB_ROOTS[*]:-}})
  printf 'YARA_WATCH_DIRS="%s"\nYARA_QUARANTINE=%s\n' "$dirs" "$YARA_QUAR" > /etc/default/mini-soc-yara
  mkdir -p /var/log/yara; touch /var/log/yara/yara.json
  systemctl daemon-reload; systemctl enable mini-soc-yara-watch >/dev/null 2>&1; systemctl restart mini-soc-yara-watch
fi
install -m 644 "$FILES/logrotate-mini-soc" /etc/logrotate.d/mini-soc

# ─────────────────────────── 4a) file mồi + tài khoản mồi (--decoys) ───────────────────────────
if $DECOYS; then
  info "Cài file mồi + tài khoản mồi..."
  command -v inotifywait >/dev/null || { apt_update_once; apt_install inotify-tools python3; }
  install -m 755 "$FILES/mini-soc-decoy.py" /usr/local/sbin/mini-soc-decoy
  install -m 644 "$FILES/mini-soc-decoy.service" /etc/systemd/system/mini-soc-decoy.service
  python3 /usr/local/sbin/mini-soc-decoy --install
  mkdir -p /var/log/mini-soc; touch /var/log/mini-soc/decoy.json
  systemctl daemon-reload; systemctl enable mini-soc-decoy >/dev/null 2>&1; systemctl restart mini-soc-decoy
elif [ -f /var/lib/mini-soc/decoys.json ]; then
  info "Gỡ file mồi + tài khoản mồi (--no-decoys)..."
  systemctl disable --now mini-soc-decoy >/dev/null 2>&1 || true
  python3 /usr/local/sbin/mini-soc-decoy --remove || true
  rm -f /etc/systemd/system/mini-soc-decoy.service /usr/local/sbin/mini-soc-decoy
fi

# ─────────────────────────── 4b) auditd (chỉ khi --auditd) ───────────────────────────
if $AUDITD; then
  info "Cấu hình auditd (execve: $AUDIT_EXEC)..."
  apt_update_once; apt_install auditd
  if [ "$AUDIT_EXEC" = all ]; then
    exec_rules='-a always,exit -F arch=b64 -S execve,execveat -F key=exec
-a always,exit -F arch=b32 -S execve,execveat -F key=exec'
  else
    exec_rules='-a always,exit -F arch=b64 -S execve,execveat -F auid>=1000 -F auid!=unset -F key=exec
-a always,exit -F arch=b64 -S execve,execveat -F euid=33 -F key=exec_web'
  fi
  net_rules=""
  for b in bash dash sh zsh python3 perl php ruby nc ncat netcat socat busybox; do
    p=$(command -v "$b" 2>/dev/null) || continue; p=$(readlink -f "$p")
    case " $net_rules " in *"exe=$p "*) continue ;; esac
    net_rules+="-a always,exit -F arch=b64 -S connect -F a2=16 -F exe=$p -F key=shell_net"$'\n'
    net_rules+="-a always,exit -F arch=b64 -S connect -F a2=28 -F exe=$p -F key=shell_net"$'\n'
  done
  python3 - "$FILES/auditd-mini-soc.rules.tpl" /etc/audit/rules.d/mini-soc.rules "$exec_rules" "$net_rules" <<'PY'
import sys
tpl, out, ex, net = sys.argv[1:]
open(out, "w").write(open(tpl).read().replace("@@EXEC_RULES@@", ex).replace("@@NET_RULES@@", net.rstrip("\n")))
PY
  # file mồi: auditd cho biết chính xác user (auid) và chương trình đã đọc
  if $DECOYS; then
    python3 /usr/local/sbin/mini-soc-decoy --paths | while read -r f; do
      echo "-w $f -p rwa -k decoy"; done >> /etc/audit/rules.d/mini-soc.rules
  fi
  chmod 640 /etc/audit/rules.d/mini-soc.rules
  systemctl enable auditd >/dev/null 2>&1 || true
  if systemctl restart auditd 2>/dev/null && augenrules --load >/dev/null 2>&1 && auditctl -l | grep -q 'key=exec'; then
    info "auditd đang chạy với $(auditctl -l | wc -l) luật."
  else
    warn "Không nạp được luật auditd (máy ảo/container không cho phép audit?). Xem: systemctl status auditd; auditctl -l"
  fi
  touch /var/log/audit/audit.log 2>/dev/null || true
fi

# ─────────────────────────── 5) UFW (chỉ khi --ufw) ───────────────────────────
if $UFW; then
  apt_update_once; apt_install ufw
  ssh_ports=$(sshd -T 2>/dev/null | awk '/^port /{print $2}' | sort -u)
  [ -n "$ssh_ports" ] || die "Không xác định được cổng SSH (sshd -T): dừng để tránh tự khoá mình. Không bật UFW."
  allowed=()
  for p in $ssh_ports; do allowed+=("$p/tcp"); done
  allowed+=("${ALLOW_PORTS[@]}")
  # Dịch vụ đang nghe trên địa chỉ không phải loopback nhưng chưa được cho phép -> sẽ bị chặn
  blocked=()
  while read -r port; do
    printf '%s\n' "${allowed[@]}" | grep -qx "$port/tcp" || blocked+=("$port/tcp")
  done < <(ss -ltnH | awk '{print $4}' | grep -vE '^(127\.|\[::1\]|::1)' | sed 's/.*://' | sort -un)
  if [ ${#blocked[@]} -gt 0 ] && ! $UFW_FORCE; then
    die "UFW sẽ chặn các cổng đang có dịch vụ nghe: ${blocked[*]}. Thêm --allow-port cho cổng cần mở, hoặc --ufw-force nếu chắc chắn."
  fi
  for a in "${allowed[@]}"; do ufw allow "$a" >/dev/null; done
  ufw default deny incoming >/dev/null; ufw default allow outgoing >/dev/null
  ufw --force enable >/dev/null
  info "UFW bật: cho phép ${allowed[*]}"
fi

# ─────────────────────────── 5b) phản ứng tự động (--response observe|enforce) ───────────────────────────
mkdir -p /etc/mini-soc
if [ ! -f /etc/mini-soc/response.conf ]; then
  cat > /etc/mini-soc/response.conf <<'CONF'
# mini-SOC responder – phản ứng tự động có giới hạn. Đổi chế độ: install-agent.sh --reconfigure --response <chế độ>
# MODE: off (không làm gì) | observe (chỉ ghi điều sẽ làm, nên chạy vài tuần trước) | enforce (thực hiện thật)
MODE=off
# Hành động được phép: block_ip (chặn IP vào+ra), lock_session (giết tiến trình + cho tài khoản hết hạn),
# isolate (cô lập máy, chỉ giữ manager + localhost + IP quản trị). Bỏ bớt nếu muốn.
ACTIONS=block_ip,lock_session,isolate
# Tự hoàn tác sau (giây)
BLOCK_TTL=900
LOCK_TTL=900
ISOLATE_TTL=600
# Giới hạn: tối đa số hành động mỗi giờ, số lần cô lập mỗi 24 giờ
MAX_ACTIONS_PER_HOUR=10
MAX_ISOLATE_PER_DAY=1
# Cô lập khi có ít nhất N loại tín hiệu nghiêm trọng khác nhau trong CORRELATE_WINDOW giây
ISOLATE_MIN_SIGNALS=2
CORRELATE_WINDOW=600
# Loại trừ: IP/CIDR không bao giờ bị chặn (ngoài /etc/mini-soc/admin-ips, IP manager, localhost, IP của máy này)
EXCLUDE_IPS=
# User không bao giờ bị khoá (root luôn được loại trừ). Quản trị viên (nhóm sudo/admin/wheel) được loại trừ
# trừ khi LOCK_ADMINS=yes.
EXCLUDE_USERS=root
LOCK_ADMINS=no
CONF
fi
sed -i "s/^MODE=.*/MODE=$RESPONSE/" /etc/mini-soc/response.conf
install -m 755 "$FILES/mini-soc-responder.py" /usr/local/sbin/mini-soc-responder
install -m 644 "$FILES/mini-soc-responder.service" /etc/systemd/system/mini-soc-responder.service
if [ "$RESPONSE" = off ]; then
  systemctl disable --now mini-soc-responder >/dev/null 2>&1 || true
else
  info "Phản ứng tự động: $RESPONSE (cấu hình: /etc/mini-soc/response.conf)"
  if [ "$RESPONSE" = enforce ] && ! command -v iptables >/dev/null; then apt_update_once; apt_install iptables; fi
  mkdir -p /var/log/mini-soc; touch /var/log/mini-soc/response.json
  systemctl daemon-reload; systemctl enable mini-soc-responder >/dev/null 2>&1; systemctl restart mini-soc-responder
fi

# ─────────────────────────── 6) khởi động + kiểm tra ───────────────────────────
systemctl daemon-reload
systemctl enable wazuh-agent >/dev/null 2>&1
systemctl restart wazuh-agent
info "Chờ agent kết nối tới manager..."
status=""
for _ in $(seq 1 30); do
  status=$(sed -n "s/^status='\(.*\)'/\1/p" $OSSEC/var/run/wazuh-agentd.state 2>/dev/null || true)
  [ "$status" = connected ] && break; sleep 3
done
if [ "$status" = connected ]; then
  info "Agent '$NAME' đã kết nối (manager: $MANAGER_HOST)."
else
  warn "Agent chưa kết nối (trạng thái: ${status:-không rõ}). Xem: tail -50 $OSSEC/logs/ossec.log"
  grep -iE "error|token|enroll" $OSSEC/logs/ossec.log | tail -5 >&2 || true
  exit 2
fi
cat <<EOF
  Chế độ:          $MODE $( [ "$MODE" = observe ] && echo '(chỉ cảnh báo, chưa chặn IP)')
  Fail2Ban:        $($F2B && echo "bật, banaction=$BANACTION, ignoreip: $(ignore_list)" || echo tắt)
  YARA:            $($YARA && echo "bật, theo dõi: $(. /etc/default/mini-soc-yara; echo "$YARA_WATCH_DIRS")" || echo tắt)
  auditd:          $($AUDITD && echo "bật (execve: $AUDIT_EXEC)" || echo tắt)
  Active response: $($KEEP_AR && echo bật || echo tắt)
  File mồi:        $($DECOYS && echo "bật ($(python3 /usr/local/sbin/mini-soc-decoy --paths | paste -sd' ')), tài khoản mồi svc-deploy backup-adm" || echo tắt)
  Phản ứng tự động: $RESPONSE$( [ "$RESPONSE" != off ] && echo " (TTL chặn $(sed -n 's/^BLOCK_TTL=//p' /etc/mini-soc/response.conf)s, loại trừ thêm /etc/mini-soc/admin-ips)")
  UFW:             $(command -v ufw >/dev/null && ufw status | head -1 || echo 'chưa cài')
Kiểm tra đường đi cảnh báo: sudo $HERE/selftest.sh
EOF
