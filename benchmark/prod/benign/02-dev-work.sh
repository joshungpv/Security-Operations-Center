# id: benign-prod-dev-work
# name: Lập trình viên: chạy script Python nhỏ, gọi web nội bộ, dùng git và tìm file
# executor: victim-user
printf 'import json,sys\nprint(json.dumps({"ok": True}))\n' > ~/devtool.py && python3 ~/devtool.py >/dev/null
curl -s -o /dev/null http://127.0.0.1/ || true
git --version >/dev/null 2>&1; find ~ -maxdepth 2 -name '*.py' >/dev/null; grep -c ok ~/devtool.py >/dev/null
