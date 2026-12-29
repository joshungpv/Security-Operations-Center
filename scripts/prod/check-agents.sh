#!/usr/bin/env bash
# Xem nhanh tình trạng các server (agent) và cảnh báo gần đây, chạy trên máy quản lý.
#   ./scripts/prod/check-agents.sh                 danh sách agent + số finding 24h theo agent
#   ./scripts/prod/check-agents.sh --hours 6       đổi khoảng thời gian
#   ./scripts/prod/check-agents.sh --selftest web-01   kiểm tra kết quả agent/ubuntu/selftest.sh
set -euo pipefail
cd "$(dirname "$0")/../.."
HOURS=24; SELF=""
while [ $# -gt 0 ]; do
  case "$1" in
    --hours) HOURS="${2:?}"; shift 2 ;;
    --selftest) SELF="${2:?}"; shift 2 ;;
    *) echo "Dùng: $0 [--hours N] [--selftest TÊN-AGENT]"; exit 1 ;;
  esac
done
IDX_PASS=$(grep '^WAZUH_INDEXER_ADMIN_PASSWORD=' config/credentials/indexer.env | cut -d= -f2-)
API_PASS=$(grep '^WAZUH_MANAGER_API_PASSWORD=' config/credentials/manager.env | cut -d= -f2-)
API="https://127.0.0.1:55000"
q() { printf 'user = "admin:%s"\n' "$IDX_PASS" | docker exec -i wazuh.indexer curl -sk -K - -H 'Content-Type: application/json' "https://localhost:9200/$1" -d "$2"; }
JWT=$(printf 'user = "wazuh:%s"\n' "$API_PASS" | curl -sk -K - -X POST "$API/security/user/authenticate?raw=true")

if [ -z "$SELF" ]; then
  echo "== Agent (Wazuh API)"
  curl -sk -H "Authorization: Bearer $JWT" "$API/agents?limit=500&select=name,ip,status,version,lastKeepAlive&sort=name" \
  | python3 -c '
import json,sys
d=json.load(sys.stdin).get("data",{}).get("affected_items",[])
row="  {:<22}{:<18}{:<16}{:<16}{}"
print(row.format("TÊN","IP","TRẠNG THÁI","PHIÊN BẢN","LẦN CUỐI LIÊN LẠC"))
bad=0
for a in d:
    if a.get("id")=="000": continue
    st=a.get("status","?"); bad+= st!="active"
    print(row.format(a.get("name","?"),a.get("ip","?"),st,a.get("version","?"),a.get("lastKeepAlive","?")))
if bad: print("\n  CHÚ Ý: %d agent không ở trạng thái active" % bad)
'
  echo; echo "== Finding ${HOURS}h gần nhất theo agent và mức độ"
  q 'wazuh-findings-v5-*/_search' "{\"size\":0,\"query\":{\"range\":{\"@timestamp\":{\"gte\":\"now-${HOURS}h\"}}},
     \"aggs\":{\"a\":{\"terms\":{\"field\":\"wazuh.agent.name\",\"size\":500},\"aggs\":{\"l\":{\"terms\":{\"field\":\"wazuh.rule.level\"}},
     \"t\":{\"terms\":{\"field\":\"wazuh.rule.title\",\"size\":3}}}}}}" \
  | python3 -c '
import json,sys
r=json.load(sys.stdin)
if "error" in r: print("  lỗi truy vấn:", str(r["error"])[:300]); sys.exit()
b=r.get("aggregations",{}).get("a",{}).get("buckets",[])
if not b: print("  (không có finding)")
for x in b:
    lv=", ".join("%s=%d" % (y["key"], y["doc_count"]) for y in x["l"]["buckets"])
    print("  {:<22}{:>6}   {}".format(x["key"], x["doc_count"], lv))
    for t in x["t"]["buckets"]: print("  {:<22}{:>6}     - {} ({})".format("", "", t["key"], t["doc_count"]))
'
  exit 0
fi

echo "== Kết quả selftest của agent '$SELF' (30 phút gần nhất)"
fail=0
for label in "YARA|YARA - file độc hại" "FIM|File" "SSH|authentication" "Fail2Ban|Fail2Ban"; do
  name="${label%%|*}"; pat="${label#*|}"
  n=$(q 'wazuh-findings-v5-*/_count' "{\"query\":{\"bool\":{\"filter\":[{\"range\":{\"@timestamp\":{\"gte\":\"now-30m\"}}},
      {\"term\":{\"wazuh.agent.name\":\"$SELF\"}},{\"wildcard\":{\"wazuh.rule.title\":{\"value\":\"*$pat*\"}}}]}}}" | sed -n 's/.*"count":\([0-9]*\).*/\1/p')
  if [ "${n:-0}" -gt 0 ]; then printf '  PASS %4s  %s\n' "$n" "$name"; else printf '  FAIL %4s  %s\n' "${n:-0}" "$name"; fail=1; fi
done
[ $fail -eq 0 ] && echo "Đường đi cảnh báo của '$SELF' hoạt động." || echo "Có mục FAIL: chờ thêm 1-2 phút rồi chạy lại; nếu vẫn FAIL xem /var/ossec/logs/ossec.log trên server."
exit $fail
