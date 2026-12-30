#!/usr/bin/env bash
# Chuẩn bị MÁY THỬ cho benchmark production (chạy bằng root trên máy thử, do bench_prod.py gọi qua SSH).
# Tạo user benchmark + 2 lệnh bọc cho sudo, thư mục web mẫu. Không cài gói, không sửa tường lửa.
# Gỡ hết bằng target-cleanup.sh --all.
set -euo pipefail
U="${BENCH_USER:-minisoc-bench}"
PUB="${1:?cần khoá công khai SSH của máy chạy benchmark}"
[ "$(id -u)" -eq 0 ] || { echo "Cần root" >&2; exit 1; }
[ -d /var/ossec ] || { echo "Máy này chưa cài agent mini-SOC (/var/ossec không có): không phải máy thử đã chuẩn bị" >&2; exit 1; }
id "$U" >/dev/null 2>&1 || useradd -m -s /bin/bash -c "mini-SOC benchmark (xoá được)" "$U"
passwd -l "$U" >/dev/null 2>&1 || true
install -d -m 700 -o "$U" -g "$U" "/home/$U/.ssh"
grep -qxF "$PUB" "/home/$U/.ssh/authorized_keys" 2>/dev/null || echo "$PUB" >> "/home/$U/.ssh/authorized_keys"
chown "$U:$U" "/home/$U/.ssh/authorized_keys"; chmod 600 "/home/$U/.ssh/authorized_keys"
# Lệnh bọc: chạy kỹ thuật với quyền root / www-data mà vẫn giữ auid của phiên SSH (như kẻ tấn công
# đã vào bằng user rồi leo quyền). Sudo chỉ cho phép đúng 2 file này, không NOPASSWD:ALL.
cat > /usr/local/sbin/minisoc-bench-root <<'W'
#!/bin/bash
exec /bin/bash -s
W
cat > /usr/local/sbin/minisoc-bench-www <<'W'
#!/bin/bash
# Tiến trình web thật không có phiên đăng nhập: bỏ auid nếu kernel cho phép
echo 4294967295 > /proc/self/loginuid 2>/dev/null || true
cd /tmp && exec setpriv --reuid=www-data --regid=www-data --init-groups /bin/bash -s
W
chmod 750 /usr/local/sbin/minisoc-bench-root /usr/local/sbin/minisoc-bench-www
printf '%s ALL=(root) NOPASSWD: /usr/local/sbin/minisoc-bench-root, /usr/local/sbin/minisoc-bench-www\n' "$U" > /etc/sudoers.d/minisoc-bench
chmod 440 /etc/sudoers.d/minisoc-bench
visudo -cf /etc/sudoers.d/minisoc-bench >/dev/null
id www-data >/dev/null 2>&1 || { echo "Thiếu user www-data" >&2; exit 1; }
mkdir -p /var/www/html/uploads /var/www/html/docs
[ -f /var/www/html/index.html ] || echo '<html><body>mini-SOC benchmark</body></html>' > /var/www/html/index.html
chown www-data:www-data /var/www/html/uploads
echo "ok"
