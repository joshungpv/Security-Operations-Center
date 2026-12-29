#!/usr/bin/env bash
# Tạo CA + chứng chỉ TLS cho Wazuh indexer / manager / dashboard và mật khẩu ngẫu nhiên.
# Chạy bên trong container (xem scripts/setup.sh) nên máy host không cần openssl.
# Biến môi trường:
#   OUT_DIR       thư mục đích (mặc định /out)
#   AGENT_SANS    các IP/DNS mà agent dùng để gọi tới manager, cách nhau bởi dấu phẩy
set -euo pipefail

OUT_DIR="${OUT_DIR:-/out}"
AGENT_SANS="${AGENT_SANS:-}"
DAYS=3650
SUBJ_BASE="/C=US/L=California/O=Wazuh/OU=Wazuh"

mkdir -p "$OUT_DIR"/{root-ca,wazuh_indexer,wazuh_manager,wazuh_dashboard}/certs "$OUT_DIR/credentials"
cd "$OUT_DIR"

# issue_cn <file> <dir> <CN> <SAN> [EKU]
issue_cn() {
  local name=$1 dir=$2 cn=$3 san=$4 eku=${5:-serverAuth,clientAuth}
  openssl genrsa -out "$tmp/$name.key.rsa" 2048 2>/dev/null
  openssl pkcs8 -topk8 -nocrypt -in "$tmp/$name.key.rsa" -out "$dir/$name-key.pem"
  openssl req -new -key "$dir/$name-key.pem" -subj "$SUBJ_BASE/CN=$cn" -out "$tmp/$name.csr"
  {
    echo "basicConstraints=CA:FALSE"
    echo "keyUsage=critical,digitalSignature,keyEncipherment"
    echo "extendedKeyUsage=$eku"
    echo "subjectKeyIdentifier=hash"
    echo "authorityKeyIdentifier=keyid,issuer"
    [ -n "$san" ] && echo "subjectAltName=$san"
  } > "$tmp/$name.ext"
  openssl x509 -req -in "$tmp/$name.csr" -CA root-ca/certs/root-ca.pem -CAkey root-ca/certs/root-ca.key \
    -CAcreateserial -out "$dir/$name.pem" -days "$DAYS" -sha256 -extfile "$tmp/$name.ext" 2>/dev/null
}

# SAN cho kênh agent (cổng 1517): tên trong mạng compose + các địa chỉ người dùng khai báo
agent_san="DNS:wazuh.manager,DNS:localhost,IP:127.0.0.1"
IFS=',' read -ra extra <<< "$AGENT_SANS"
for s in "${extra[@]}"; do
  s=$(echo "$s" | tr -d ' ')
  [ -z "$s" ] && continue
  if [[ "$s" =~ ^[0-9.]+$ ]]; then agent_san="$agent_san,IP:$s"; else agent_san="$agent_san,DNS:$s"; fi
done

if [ -f root-ca/certs/root-ca.pem ] && [ "${RENEW_MANAGER_CERT:-}" = "1" ]; then
  # Cấp lại chứng chỉ manager (cùng CA) khi đổi/thêm địa chỉ mà agent dùng để gọi tới
  [ -f root-ca/certs/root-ca.key ] || { echo "[gen-certs] Thiếu root-ca.key, không cấp lại được"; exit 1; }
  tmp=$(mktemp -d)
  issue_cn wazuh.manager-remoted  wazuh_manager/certs   wazuh.manager   "$agent_san"
  issue_cn wazuh.manager-apid     wazuh_manager/certs   wazuh.manager   "$agent_san"
  rm -rf "$tmp" root-ca/certs/root-ca.srl
  chown 0:101 wazuh_manager/certs/*; chmod 640 wazuh_manager/certs/*
  echo "[gen-certs] Đã cấp lại chứng chỉ manager (SAN: $agent_san)"
elif [ -f root-ca/certs/root-ca.pem ]; then
  echo "[gen-certs] Đã có chứng chỉ trong $OUT_DIR, bỏ qua (xoá thư mục config/ để tạo lại)."
else
  tmp=$(mktemp -d)
  openssl genrsa -out root-ca/certs/root-ca.key 4096 2>/dev/null
  openssl req -x509 -new -nodes -key root-ca/certs/root-ca.key -sha256 -days "$DAYS" \
    -subj "$SUBJ_BASE/CN=Wazuh Root CA" -out root-ca/certs/root-ca.pem \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "subjectKeyIdentifier=hash"

  issue_cn wazuh.indexer          wazuh_indexer/certs   wazuh.indexer   "DNS:wazuh.indexer,DNS:localhost,IP:127.0.0.1"
  issue_cn admin                  wazuh_indexer/certs   admin           ""  clientAuth
  issue_cn wazuh.manager-remoted  wazuh_manager/certs   wazuh.manager   "$agent_san"
  issue_cn wazuh.manager-apid     wazuh_manager/certs   wazuh.manager   "$agent_san"
  issue_cn wazuh.dashboard        wazuh_dashboard/certs wazuh.dashboard "DNS:wazuh.dashboard,DNS:localhost,IP:127.0.0.1"
  rm -rf "$tmp" root-ca/certs/root-ca.srl

  # Quyền theo chuẩn của wazuh-docker: root:101, 0640; admin 0600 root
  chown -R 0:101 root-ca wazuh_indexer wazuh_manager wazuh_dashboard
  chmod 640 root-ca/certs/* wazuh_indexer/certs/* wazuh_manager/certs/* wazuh_dashboard/certs/*
  chown 0:0 wazuh_indexer/certs/admin*.pem root-ca/certs/root-ca.key
  chmod 600 wazuh_indexer/certs/admin*.pem root-ca/certs/root-ca.key
  echo "[gen-certs] Đã tạo chứng chỉ (SAN của manager: $agent_san)"
fi

# ---- Mật khẩu (theo quy tắc mật khẩu của Wazuh 5) ----
gen_pw() {
  local p=""
  until [[ ${#p} -ge 24 && "$p" =~ [a-z] && "$p" =~ [A-Z] && "$p" =~ [0-9] && "$p" =~ [._+:@%^=~-] ]]; do
    p=$(LC_ALL=C tr -dc 'A-Za-z0-9._+@%=~-' < /dev/urandom | head -c 28)
  done
  printf '%s' "$p"
}
if [ -f credentials/indexer.env ]; then
  echo "[gen-certs] Đã có mật khẩu trong $OUT_DIR/credentials, giữ nguyên."
else
  ADMIN=$(gen_pw); KIB=$(gen_pw); MGR=$(gen_pw); API=$(gen_pw); WUI=$(gen_pw)
  umask 077
  printf 'WAZUH_INDEXER_ADMIN_PASSWORD=%s\nWAZUH_INDEXER_KIBANASERVER_PASSWORD=%s\nWAZUH_INDEXER_MANAGER_PASSWORD=%s\n' "$ADMIN" "$KIB" "$MGR" > credentials/indexer.env
  printf 'WAZUH_INDEXER_MANAGER_PASSWORD=%s\nWAZUH_MANAGER_API_PASSWORD=%s\nWAZUH_MANAGER_WUI_PASSWORD=%s\n' "$MGR" "$API" "$WUI" > credentials/manager.env
  printf 'WAZUH_INDEXER_KIBANASERVER_PASSWORD=%s\nWAZUH_MANAGER_WUI_PASSWORD=%s\n' "$KIB" "$WUI" > credentials/dashboard.env
  chmod 600 credentials/*.env
  echo "[gen-certs] Đã tạo mật khẩu ngẫu nhiên trong $OUT_DIR/credentials/"
fi
