#!/usr/bin/env bash
# mini-SOC chế độ NHẸ – xem cảnh báo từ dòng lệnh, thay cho dashboard (dashboard tốn RAM).
# Đọc trực tiếp từ Wazuh indexer. Chạy trên máy quản lý.
#
#   ./scripts/prod/soc-query.sh                 # 20 finding gần nhất (mọi mức)
#   ./scripts/prod/soc-query.sh --level high    # chỉ high + critical
#   ./scripts/prod/soc-query.sh --since 24h     # trong 24 giờ qua (phút m, giờ h, ngày d)
#   ./scripts/prod/soc-query.sh --top           # đếm theo tên luật (báo gì nhiều nhất)
#   ./scripts/prod/soc-query.sh --agents        # trạng thái agent đã kết nối
set -euo pipefail
cd "$(dirname "$0")/../.."

SINCE="24h"; LEVEL=""; MODE="list"; SIZE=20
while [ $# -gt 0 ]; do
  case "$1" in
    --since) SINCE="${2:?}"; shift 2 ;;
    --level) LEVEL="${2:?}"; shift 2 ;;
    --top) MODE="top"; shift ;;
    --agents) MODE="agents"; shift ;;
    --size) SIZE="${2:?}"; shift 2 ;;
    -h|--help) sed -n '2,10p' "$0"; exit 0 ;;
    *) echo "Tham số không hợp lệ: $1" >&2; exit 1 ;;
  esac
done

PASS=$(grep -s '^WAZUH_INDEXER_ADMIN_PASSWORD=' config/credentials/indexer.env | cut -d= -f2-)
[ -n "$PASS" ] || { echo "Không đọc được mật khẩu indexer (config/credentials/indexer.env)." >&2; exit 1; }
q() { docker exec -i wazuh.indexer curl -sk -u "admin:$PASS" -H 'Content-Type: application/json' \
        "https://localhost:9200/$1" --data-binary @-; }

if [ "$MODE" = agents ]; then
  echo "== Agent đã kết nối =="
  docker exec wazuh.manager /var/wazuh-manager/bin/wazuh-manager-control agent list 2>/dev/null \
    || docker exec wazuh.manager /var/ossec/bin/agent_control -l 2>/dev/null \
    || echo "(không lấy được danh sách agent; thử: docker exec wazuh.manager wazuh-manager-control agent list)"
  exit 0
fi

# Bậc mức: lọc medium trở lên / high trở lên
lvl_filter=""
case "$LEVEL" in
  medium) lvl_filter=',{"terms":{"wazuh.rule.level":["medium","high","critical"]}}' ;;
  high)   lvl_filter=',{"terms":{"wazuh.rule.level":["high","critical"]}}' ;;
  critical) lvl_filter=',{"term":{"wazuh.rule.level":"critical"}}' ;;
  "") ;;
  *) echo "--level phải là medium|high|critical" >&2; exit 1 ;;
esac
rng="{\"range\":{\"@timestamp\":{\"gte\":\"now-${SINCE}\"}}}"
filt="[$rng$lvl_filter]"

if [ "$MODE" = top ]; then
  echo "== Báo gì nhiều nhất trong ${SINCE} ${LEVEL:+(>= $LEVEL)} =="
  q 'wazuh-findings-v5-*/_search?ignore_unavailable=true' <<EOF | python3 -c '
import json,sys
d=json.load(sys.stdin)
for b in d.get("aggregations",{}).get("t",{}).get("buckets",[]):
    print(f"{b[\"doc_count\"]:>5}  {b[\"key\"]}")
'
{"size":0,"query":{"bool":{"filter":$filt}},"aggs":{"t":{"terms":{"field":"wazuh.rule.title","size":25}}}}
EOF
  exit 0
fi

echo "== $SIZE finding gần nhất trong ${SINCE} ${LEVEL:+(>= $LEVEL)} =="
q "wazuh-findings-v5-*/_search?ignore_unavailable=true" <<EOF | python3 -c '
import json,sys
d=json.load(sys.stdin)
hits=d.get("hits",{}).get("hits",[])
if not hits: print("(không có finding nào khớp)"); sys.exit()
for h in hits:
    s=h["_source"]; w=s.get("wazuh",{}); r=w.get("rule",{})
    ts=s.get("@timestamp","")[:19].replace("T"," ")
    ip=(s.get("source") or {}).get("ip","")
    ag=(w.get("agent") or {}).get("name","")
    print(f"{ts}  {r.get(\"level\",\"?\"):8}  {ag:14}  {r.get(\"title\",\"?\")}" + (f"  src={ip}" if ip else ""))
'
{"size":$SIZE,"sort":[{"@timestamp":"desc"}],
 "_source":["@timestamp","wazuh.rule.title","wazuh.rule.level","wazuh.agent.name","source.ip"],
 "query":{"bool":{"filter":$filt}}}
EOF
