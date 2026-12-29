#!/usr/bin/env bash
# Cài agent lên NHIỀU server Ubuntu qua SSH, từ máy quản lý (bao nhiêu server cũng được).
#
#   ./scripts/prod/deploy-agents.sh hosts.txt                 xem trước, không làm gì
#   ./scripts/prod/deploy-agents.sh --yes hosts.txt           thực hiện
#   ./scripts/prod/deploy-agents.sh --yes hosts.txt -- --mode observe --admin-ip 203.0.113.7
#
# hosts.txt, mỗi dòng một server (dòng bắt đầu bằng # bị bỏ qua):
#   <tên-agent>  <user@host>  [cổng-ssh]  [địa-chỉ-manager-mà-server-này-dùng]
#   web-01   ubuntu@203.0.113.21
#   db-01    admin@10.0.0.12   22   10.0.0.5      # server LAN gọi manager bằng IP LAN
#
# Yêu cầu: SSH bằng khoá tới từng server, user có sudo không cần mật khẩu (hoặc là root).
# Mỗi server nhận một enrollment token riêng (dùng 1 lần, hết hạn sau 1 giờ), truyền qua
# stdin của SSH nên không lộ trên dòng lệnh. Các tham số sau "--" được chuyển cho
# agent/ubuntu/install-agent.sh (xem --help của script đó).
# Tuỳ chọn: --jobs N (chạy song song N server, mặc định 1), --ssh-opt "OPT" (lặp lại được).
set -uo pipefail
cd "$(dirname "$0")/../.."
YES=false; JOBS=1; SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=15); HOSTS=""; EXTRA=()
while [ $# -gt 0 ]; do
  case "$1" in
    --yes) YES=true; shift ;;
    --jobs) JOBS="${2:?}"; shift 2 ;;
    --ssh-opt) SSH_OPTS+=(-o "${2:?}"); shift 2 ;;
    --) shift; EXTRA=("$@"); break ;;
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
    *) HOSTS="$1"; shift ;;
  esac
done
[ -f "$HOSTS" ] || { echo "Cần file danh sách server (xem --help)" >&2; exit 1; }
[ -f config/credentials/manager.env ] || { echo "Chạy trên máy quản lý, sau setup-manager.sh" >&2; exit 1; }
[ -f .env.prod ] && { set -a; . ./.env.prod; set +a; }
DEFAULT_ADDR=$(echo "${WAZUH_MANAGER_PUBLIC_ADDRESS:-}" | cut -d, -f1 | tr -d ' ')

# Gói cài đặt gửi lên server: agent/ubuntu + rule YARA (+ file gói nếu dùng --package)
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/pkg"; cp -a agent/ubuntu/. "$WORK/pkg/"; cp yara/rules.yar "$WORK/pkg/files/rules.yar"
for i in "${!EXTRA[@]}"; do
  if [ "${EXTRA[$i]}" = "--package" ]; then
    f="${EXTRA[$((i+1))]}"; [ -f "$f" ] || { echo "Không thấy $f" >&2; exit 1; }
    cp "$f" "$WORK/pkg/"; EXTRA[$((i+1))]="/opt/mini-soc-agent/$(basename "$f")"
  fi
done
tar -C "$WORK/pkg" -czf "$WORK/agent.tgz" .
REMOTE_ARGS=""; [ ${#EXTRA[@]} -gt 0 ] && REMOTE_ARGS=$(printf "%q " "${EXTRA[@]}")

deploy_one() {
  local name=$1 target=$2 port=$3 addr=$4 log="$WORK/$1.log" token
  {
    echo "== $name ($target, manager: $addr)"
    token=$(TOKEN_TTL=1h TOKEN_MAX_USES=1 TOKEN_DESCRIPTION="deploy $name" ./scripts/mint-token.sh "$addr") \
      || { echo "LỖI tạo token"; return 1; }
    ssh "${SSH_OPTS[@]}" -p "$port" "$target" \
      'sudo -n rm -rf /opt/mini-soc-agent && sudo -n mkdir -p /opt/mini-soc-agent && sudo -n tar -xzf - -C /opt/mini-soc-agent' \
      < "$WORK/agent.tgz" || { echo "LỖI gửi gói cài (SSH/sudo không mật khẩu?)"; return 1; }
    printf '%s\n' "$token" | ssh "${SSH_OPTS[@]}" -p "$port" "$target" \
      "sudo -n env SUDO_SSH_CLIENT=\"\$SSH_CLIENT\" /opt/mini-soc-agent/install-agent.sh --token-stdin --name $name $REMOTE_ARGS" \
      || { echo "LỖI cài agent"; return 1; }
  } > "$log" 2>&1
}

n=0; declare -a NAMES=()
while read -r name target port addr _; do
  [[ -z "${name:-}" || "$name" == \#* ]] && continue
  [[ "$name" =~ ^[A-Za-z0-9._-]+$ ]] || { echo "Tên agent không hợp lệ: $name" >&2; exit 1; }
  port="${port:-22}"; [[ "$port" =~ ^[0-9]+$ ]] || { addr="$port"; port=22; }
  addr="${addr:-$DEFAULT_ADDR}"
  [ -n "$addr" ] || { echo "Thiếu địa chỉ manager cho $name (WAZUH_MANAGER_PUBLIC_ADDRESS)" >&2; exit 1; }
  NAMES+=("$name|$target|$port|$addr"); n=$((n+1))
done < "$HOSTS"

echo "Sẽ cài agent lên $n server (tham số install-agent: ${REMOTE_ARGS:-<mặc định: observe>}):"
for e in "${NAMES[@]}"; do IFS='|' read -r a b c d <<< "$e"; printf '  %-20s %-30s ssh:%-5s manager:%s\n' "$a" "$b" "$c" "$d"; done
$YES || { echo; echo "Chưa làm gì. Thêm --yes để thực hiện."; exit 0; }

running=0
for e in "${NAMES[@]}"; do
  IFS='|' read -r a b c d <<< "$e"
  ( deploy_one "$a" "$b" "$c" "$d" && echo OK > "$WORK/$a.rc" || echo FAIL > "$WORK/$a.rc" ) &
  running=$((running+1))
  if [ "$running" -ge "$JOBS" ]; then wait -n; running=$((running-1)); fi
done
wait

fail=0; mkdir -p logs/deploy; ts=$(date +%Y%m%d-%H%M%S)
echo; echo "Kết quả (log đầy đủ: logs/deploy/$ts-*.log):"
for e in "${NAMES[@]}"; do
  IFS='|' read -r a _ <<< "$e"
  rc=$(cat "$WORK/$a.rc" 2>/dev/null || echo FAIL)
  cp "$WORK/$a.log" "logs/deploy/$ts-$a.log" 2>/dev/null
  printf '  %-5s %s\n' "$rc" "$a"
  [ "$rc" = OK ] || { fail=1; tail -3 "$WORK/$a.log" | sed 's/^/        /'; }
done
exit $fail
