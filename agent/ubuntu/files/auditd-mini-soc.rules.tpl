## mini-SOC – luật auditd cho server Ubuntu thật (sinh bởi install-agent.sh --auditd).
## Wazuh 5 đã có sẵn bộ rule Sigma cho auditd (integration "auditd"): tải-rồi-chạy (curl|sh),
## shell/netcat do user web chạy, xoá lịch sử lệnh, ghi /etc/ld.so.preload, đào coin...
## Các "key" bên dưới giúp lọc nhanh trên dashboard: tìm theo  key=...
-b 8192
--backlog_wait_time 60000
-f 1

## 1) Chương trình được thực thi (execve) – nền tảng để phát hiện reverse shell, leo thang quyền
@@EXEC_RULES@@

## 2) Shell / trình thông dịch tự mở kết nối mạng (reverse shell kiểu bash -i >& /dev/tcp/..., python -c socket)
@@NET_RULES@@

## 3) Leo thang đặc quyền
-w /usr/bin/sudo -p x -k priv_esc
-w /usr/bin/su -p x -k priv_esc
-w /usr/bin/pkexec -p x -k priv_esc
-a always,exit -F arch=b64 -S setuid,setreuid,setresuid -F a0=0 -F auid>=1000 -F auid!=unset -F key=priv_esc
-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -F key=kernel_modules

## 4) Chỗ cài cắm duy trì (persistence) và cấu hình nhạy cảm
-w /etc/crontab -p wa -k persist_cron
-w /etc/cron.d/ -p wa -k persist_cron
-w /var/spool/cron/ -p wa -k persist_cron
-w /etc/systemd/system/ -p wa -k persist_systemd
-w /usr/lib/systemd/system/ -p wa -k persist_systemd
-w /etc/ld.so.preload -p wa -k preload
-w /etc/profile.d/ -p wa -k persist_profile
-w /root/.ssh/ -p wa -k ssh_keys
-w /etc/sudoers -p wa -k sudoers
-w /etc/sudoers.d/ -p wa -k sudoers
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/ssh/sshd_config -p wa -k sshd_config
-w /etc/ssh/sshd_config.d/ -p wa -k sshd_config
