#!/usr/bin/env bash
# mini-SOC – gỡ những gì install-agent.sh đã cài trên server (chạy bằng root).
#   sudo ./uninstall-agent.sh            gỡ agent, YARA watcher, luật auditd và cấu hình Fail2Ban của mini-SOC
#   sudo ./uninstall-agent.sh --keep-fail2ban   giữ Fail2Ban (chỉ xoá jail/action của mini-SOC)
# Không đụng tới UFW (tránh mở toang server); tắt bằng tay nếu muốn: ufw disable
# Nhớ xoá agent khỏi manager: dashboard > Agents, hoặc API DELETE /agents.
set -uo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Cần chạy bằng root" >&2; exit 1; }
KEEP_F2B=false; [ "${1:-}" = "--keep-fail2ban" ] && KEEP_F2B=true
systemctl disable --now mini-soc-responder 2>/dev/null   # ExecStopPost hoàn tác mọi chặn/khoá còn hiệu lực
[ -x /usr/local/sbin/mini-soc-responder ] && python3 /usr/local/sbin/mini-soc-responder --revert-all 2>/dev/null
rm -f /etc/systemd/system/mini-soc-responder.service /usr/local/sbin/mini-soc-responder
systemctl disable --now mini-soc-decoy 2>/dev/null
[ -x /usr/local/sbin/mini-soc-decoy ] && python3 /usr/local/sbin/mini-soc-decoy --remove 2>/dev/null
rm -f /etc/systemd/system/mini-soc-decoy.service /usr/local/sbin/mini-soc-decoy
systemctl disable --now mini-soc-yara-watch 2>/dev/null
rm -f /etc/systemd/system/mini-soc-yara-watch.service /usr/local/sbin/mini-soc-yara-watch /etc/default/mini-soc-yara /etc/logrotate.d/mini-soc
if [ -f /etc/audit/rules.d/mini-soc.rules ]; then rm -f /etc/audit/rules.d/mini-soc.rules; augenrules --load >/dev/null 2>&1; fi
rm -rf /etc/mini-soc
rm -f /etc/fail2ban/jail.d/mini-soc.local /etc/fail2ban/fail2ban.d/mini-soc.local /etc/fail2ban/action.d/wazuh-json.conf
if $KEEP_F2B; then systemctl restart fail2ban 2>/dev/null; else apt-get purge -y fail2ban >/dev/null 2>&1; fi
systemctl disable --now wazuh-agent 2>/dev/null
if dpkg -s wazuh-agent >/dev/null 2>&1; then
  apt-mark unhold wazuh-agent >/dev/null 2>&1; apt-get purge -y wazuh-agent >/dev/null
  rm -f /etc/apt/sources.list.d/wazuh.list
else
  rm -f /etc/systemd/system/wazuh-agent.service
fi
rm -rf /var/ossec
systemctl daemon-reload
echo "[mini-soc] Đã gỡ. Log cũ còn ở /var/log/yara và /var/log/fail2ban (xoá tay nếu muốn)."
