#!/bin/bash
# Chạy phần khởi tạo của image wazuh-agent chính thức, sau đó giữ container sống.
bash /etc/cont-init.d/0-wazuh-init || exit 1
bash /etc/cont-init.d/1-agent || exit 1
trap '/var/ossec/bin/wazuh-control stop; exit 0' SIGTERM SIGINT
tail -F /var/ossec/logs/ossec.log &
wait $!
