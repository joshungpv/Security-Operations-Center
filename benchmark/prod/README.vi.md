[English](README.md) | **Tiếng Việt** · [← Benchmark lab](../README.vi.md)

# Benchmark bản production: đo trên một máy Ubuntu thật

Benchmark lab (`benchmark/bench.py`) đo container `debian13`, nơi không có kernel riêng nên **auditd không
chạy được**. Thư mục này đo **bản production**: một máy Ubuntu cài agent bằng `agent/ubuntu/install-agent.sh`
(có hoặc không `--auditd`), nối về máy quản lý dựng bằng `docker-compose.prod.yml`.

> **Chỉ dùng với MÁY THỬ của bạn** (VM hay VPS dùng một lần, có snapshot), không chạy trên server đang phục
> vụ. Các kỹ thuật tạo user cửa hậu, cron, unit systemd, file SUID, xoá log... rồi được dọn lại, nhưng vẫn là
> thay đổi thật trên máy được đo. Script đòi cờ `--yes-test-server` và từ chối máy chưa cài agent mini-SOC.

## Khác benchmark lab ở đâu

| | Benchmark lab | Benchmark production |
|---|---|---|
| Máy được đo | Container `debian13` | Máy Ubuntu thật (kernel thật, có auditd) |
| Kỹ thuật | 28 kỹ thuật + 12 biến thể né | Chỉ các kỹ thuật **tại chỗ** của cùng bộ đó: 20 + 12 biến thể né (giả định kẻ tấn công đã có shell user / www-data / root, như Atomic Red Team) |
| Không chạy | | Quét mạng, brute force, tấn công web từ ngoài (bản production không có Suricata); tắt UFW (có thể khoá SSH của bạn, xem `skip.txt`) |
| Điều khiển | `docker exec` | SSH bằng user `minisoc-bench` riêng; quyền root / www-data qua 2 lệnh bọc trong sudo (giữ `auid` của phiên SSH như kẻ tấn công thật) |
| Finding | Cả lab | Lọc theo tên agent của máy thử |
| "RAM đỉnh" | Cả lab | Tiến trình agent trên máy thử (wazuh-*, auditd, fail2ban) |

Đầu kia của reverse shell và HTTP server chứa mẫu thử (EICAR) chạy trên máy chạy script (máy quản lý).

## Kết quả (Ubuntu 24.04, kernel thật)

Ba lượt trên cùng một máy, cùng bộ kỹ thuật (`catalogue 8d666012cdd1`), file kết quả trong `benchmark/reference/prod-*.json`:

| Chỉ số | Trước khi sửa (main `89d47ea`) + auditd | Sau khi sửa + auditd | Sau khi sửa, không auditd |
|---|---|---|---|
| Phủ kỹ thuật | 14/32 (43,8%) | **27/32 (84,4%)** | 15/32 (46,9%) |
| Phát hiện ở mức medium+ | 31,2% | **75,0%** | 40,6% |
| Gắn đúng mã ATT&CK | 12,5% | 56,2% | 25,0% |
| Độ trễ trung vị / p90 | 5,2 s / 7,4 s | 6,2 s / 9,8 s | 4,3 s / 7,8 s |
| Báo nhầm medium+ / tổng (hoạt động bình thường) | 4 / 15 | 4 / 15 | 1 / 11 |
| RAM agent đỉnh (wazuh-* + auditd + fail2ban) | 120 MB | 117 MB | 112 MB |
| Ghi `audit.log` | ~1,9 MB/phút | ~1,9 MB/phút | 0 |
| Sự kiện vào indexer cả lượt | 46.623 | 51.958 | 1.052 |

Không có auditd, bản sửa FIM một mình đã ngang main + auditd (15 so với 14 kỹ thuật): auditd cộng thêm luật mới đóng góp 12
kỹ thuật (reverse shell, payload base64, đọc shadow, dừng Fail2Ban, xoá log và lịch sử lệnh, đẩy dữ liệu...), đổi lại số sự
kiện vào indexer tăng khoảng 50 lần và 3 báo nhầm medium+ từ luật Sigma có sẵn cho auditd.

Bộ chính (20 kỹ thuật) sau khi sửa + auditd: 19/20; trượt duy nhất là DNS tunnel (cần IDS mạng, bản production không có).
Bộ né (12 biến thể, không bao giờ dùng để viết luật): 8/12. Trượt: đọc shadow kiểu `cd /etc; head shadow`, xoá log bằng
chuyển hướng `: > file`, giải mã bằng Python, `kill` theo PID Fail2Ban. Đây là giới hạn của luật theo dòng lệnh;
chủ ý không vá bằng cách nhìn bộ né.

4 báo nhầm medium+ đều đến từ luật có sẵn của Wazuh khi quản trị viên làm việc bình thường: *Archive created via tar*
(sao lưu web root, 2 lần), *Process discovery via ps* (`ps aux`), FIM sửa `index.html` trong web root (deploy).

### Những gì đã sửa (lỗi tìm thấy nhờ đo trên máy thật)

1. **Sự kiện auditd gần như không thành cảnh báo.** auditd ghi đủ (execve, reverse shell qua `connect`, sửa
   passwd...), nhưng bộ luật Sigma có sẵn của Wazuh chỉ bắt vài trường hợp. Thêm `wazuh/content/mini-soc-auditd.json`:
   19 luật (reverse shell bằng shell/netcat, trình thông dịch kết nối ra ngoài, chạy file từ thư mục tạm, ghi thẳng
   passwd/shadow/group, ld.so.preload, module kernel, và 13 mẫu dòng lệnh dùng chung với execmon của lab).
   `content-init.py` nạp chúng thành detector `mini-soc-auditd`.
2. **FIM theo từng file mất tác dụng sau lần sửa đầu.** Bản cũ theo dõi tức thời từng file `/etc/passwd`,
   `/etc/crontab`, `/etc/sudoers`...: `useradd`, `sed -i`, trình soạn thảo thay file bằng file mới nên inotify mất dấu,
   sửa lần sau không còn cảnh báo (đã thấy: ghi thêm vào `/etc/passwd`, `/etc/crontab` không sinh sự kiện FIM nào).
   Nay theo dõi tức thời cả `/etc` (như lab).
3. **`~/.bashrc` không được theo dõi**, và `authorized_keys` của user tạo **sau** khi cài agent cũng không. Nay
   theo dõi riêng file khởi động shell và `authorized_keys` trong `/home/*/` và `/root` (giới hạn độ sâu).
4. **Nhiễu FIM** từ file tạm của chính Wazuh agent (`/tmp/hc_*`) và của Docker mỗi lần healthcheck (`/tmp/runc-process*`).

## Đã thử trên gì, chưa thử gì

**Đã chạy thật:**
- Ubuntu 24.04.5 LTS, kernel 6.18 (máy ảo Firecracker, 4 vCPU, 16 GB RAM). auditd 3.1.2 chạy trên kernel thật,
  nạp đủ 36 luật của `install-agent.sh --auditd` (`--auditd-exec all`), sự kiện đi tới indexer qua integration auditd.
- `install-agent.sh --method bundle --auditd` + `--reconfigure`, agent 5.0.0 kết nối manager 5.0.0
  (`docker-compose.prod.yml` + `setup-manager.sh` + `mint-token.sh`).

**Khác máy thật / chưa kiểm chứng:**
- Máy thử **không có systemd** (PID 1 không phải systemd): các lệnh `systemctl` của script được thay bằng một shim
  khởi động thẳng `ExecStart` của unit; Fail2Ban dùng `backend = auto` vì không có journald. Unit systemd của agent,
  auditd, YARA watcher chưa được thử dưới systemd thật trong lượt đo này.
- Máy quản lý chạy **cùng máy** được đo, nên `audit.log` có cả tiến trình của các container (healthcheck): con số
  ~1,9 MB/phút là cao hơn một server chỉ chạy ứng dụng. Server bận (cron dày, CI, nhiều container) nên dùng
  `--auditd-exec users`.
- File tạm của công cụ thử nghiệm trên chính máy này được loại khỏi điểm bằng `BENCH_EXTRA_NOISE` (không nằm trong repo).
- Chưa thử: cài bằng `--method apt` (môi trường không tới được packages.wazuh.com), Ubuntu 22.04 / 26.04, máy vật lý
  hay VPS có lưu lượng Internet thật, độ ồn của auditd trên server chạy lâu ngày.

## Chạy

Trên máy quản lý, từ thư mục repo (cần `python3`, `ssh`; máy thử đã cài agent và có SSH):

```bash
# 1 lần: tạo user minisoc-bench + khoá SSH riêng trên máy thử (dùng root hoặc một user có sudo)
python3 benchmark/prod/bench_prod.py --target 10.0.0.21 --agent web-01 --setup --yes-test-server

# đo (~30 phút): mặc định bộ chính + bộ né, rồi so sánh
python3 benchmark/prod/bench_prod.py --target 10.0.0.21 --agent web-01 --label web01-auditd --yes-test-server
python3 benchmark/compare.py benchmark/reference/prod-pr-auditd.json benchmark/results/web01-auditd-*.json

# xong: dọn dấu vết, gỡ user benchmark, lệnh bọc và quy tắc sudo
python3 benchmark/prod/bench_prod.py --target 10.0.0.21 --agent web-01 --teardown --yes-test-server
```

- `--agent` là tên agent trên dashboard (finding của agent khác bị bỏ qua).
- `--attacker-ip`: IP của máy quản lý nhìn từ máy thử (mặc định lấy từ `SSH_CLIENT`). Máy thử cần gọi được cổng
  8000, 4444, 4445, 8001 của máy quản lý cho các kỹ thuật tải công cụ / reverse shell / đẩy dữ liệu.
- `--rescore FILE`: chấm lại một lượt khi dữ liệu còn trong indexer (VD sau khi sửa `noise-filters.txt`).
- `noise-filters.txt`: finding do chính benchmark sinh (lệnh sudo của user benchmark), không bao giờ tính là phát hiện.

Muốn đo phần auditd đóng góp: chạy một lượt có auditd, rồi dừng auditd (`auditctl -e 0; systemctl stop auditd`) và
chạy lượt nữa với `--label ...-noauditd`.
