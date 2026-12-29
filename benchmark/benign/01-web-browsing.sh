# id: benign-web-browsing
# name: Người dùng thật duyệt web: 150 request bình thường (có vài trang 404)
# executor: benign-client
UA="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
for i in $(seq 1 30); do
  for p in / /index.html /docs/report-1.txt /favicon.ico /about; do
    curl -s -o /dev/null -A "$UA" "http://$TARGET$p"
  done
  sleep 0.3
done
