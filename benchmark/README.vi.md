[English](README.md) | **Tiếng Việt**

# Benchmark mini-SOC: thước đo chung để so kiến trúc

Thư mục này đo lab mini-SOC bằng số liệu, để mọi bản fork so được với nhau trên cùng một thước đo:
cùng bộ kỹ thuật tấn công, cùng thao tác bình thường, cùng cách chấm, cùng định dạng file kết quả.

> **Chỉ dùng trong lab.** Mọi kỹ thuật chỉ nhắm vào container `debian13` của lab. Không trỏ
> benchmark vào máy thật. Kết quả lab cho biết cấu hình nào phát hiện tốt hơn, nhưng không
> thay cho việc kiểm tra trên máy thật (kernel thật, auditd, Windows + Sysmon).

> Server production (kernel thật, auditd): xem [`prod/`](prod/README.vi.md), chạy các kỹ thuật tại chỗ của bộ này
> qua SSH trên một máy Ubuntu thử đã cài agent mini-SOC.

## Đo những gì

| Chỉ số | Ý nghĩa | Tốt khi |
|---|---|---|
| Phủ kỹ thuật (%) | Số kỹ thuật ATT&CK sinh được ít nhất một finding (mức low trở lên) | cao |
| Phát hiện ở mức medium+ (%) | Kỹ thuật có finding đủ nặng để analyst để ý | cao |
| Gắn đúng mã ATT&CK (%) | Finding có mang đúng mã kỹ thuật (hoặc kỹ thuật cha) | cao |
| Độ trễ trung vị / p90 (s) | Từ lúc bắt đầu hành động tới lúc finding vào indexer | thấp |
| Báo nhầm medium+ / tổng | Finding sinh ra khi chỉ có hoạt động bình thường (duyệt web, admin SSH, deploy, ghi file) | thấp |
| Nhiễu khi nhàn rỗi | Finding khi lab không có hoạt động nào | thấp |
| Tổng finding, số sự kiện | Khối lượng analyst phải đọc, tải lên indexer | thấp |
| RAM đỉnh, dung lượng index, thời gian khởi động | Chi phí chạy | thấp |

Mỗi kỹ thuật được chạy, rồi chờ `--settle` giây (mặc định 50) trước kỹ thuật kế tiếp. Finding được
gán cho kỹ thuật theo thời điểm sự kiện (`event.start`, nếu không có thì `@timestamp`).

## Bộ kỹ thuật (catalogue)

- `techniques/` : 28 kỹ thuật Linux theo MITRE ATT&CK, chạy theo thứ tự tên file (brute force SSH chạy cuối
  vì Fail2Ban sẽ chặn attacker). Kiểu chạy (`executor`):
  `attacker` (từ container attacker), `victim-user` / `victim-www` / `victim-root` (chạy tại chỗ trên máy
  nạn nhân như Atomic Red Team, giả định kẻ tấn công đã vào được với quyền đó).
- `holdout/` : 15 **biến thể né** của cùng các kỹ thuật nhưng làm cách khác (reverse shell bằng Python, xoá log
  bằng chuyển hướng của shell thay vì `truncate`, `install -m 4755` thay vì `chmod`...). Không bao giờ viết luật
  bằng cách nhìn bộ này; chạy với `--catalogue holdout` để xem bộ luật có tổng quát hay chỉ học vẹt bộ chính.
- `noise-filters.txt` : finding do chính hệ thống giám sát tự sinh ra (ví dụ file tạm của Wazuh agent trong `/tmp`).
  Không bao giờ được tính là phát hiện, được đếm riêng ở `self_noise_findings`.
- `benign/` : 4 thao tác bình thường để đo báo nhầm (chạy trước phần tấn công).
- Mã `catalogue.hash` trong file kết quả là băm của toàn bộ script: **chỉ so các lượt có cùng hash**.
  Sửa hay thêm kỹ thuật thì hash đổi, `compare.py` sẽ cảnh báo.

Thêm kỹ thuật: tạo `techniques/NN-<mã>-<tên>.sh` với các dòng đầu:

```bash
# id: T1053.003-cron
# attack: T1053.003
# tactic: persistence
# name: Mô tả ngắn
# executor: victim-root
lệnh...
@attacker: lệnh chạy trên attacker (tuỳ chọn)
```

## Chạy

Cần lab đang chạy (xem README gốc) và `python3` trên máy chủ Docker (chỉ thư viện chuẩn).

```bash
python3 benchmark/bench.py --label baseline --fresh   # down -v, dựng lại, đo cả thời gian khởi động (~40 phút)
python3 benchmark/bench.py --label baseline           # đo trên lab đang chạy (~35 phút)
python3 benchmark/bench.py --label baseline-holdout --catalogue holdout   # biến thể né (~17 phút)
python3 benchmark/bench.py --rescore benchmark/results/<file>.json   # chấm lại khi dữ liệu lượt đó còn trong indexer
python3 benchmark/bench.py --label thu --only T1046-port-scan,T1190-sqli --skip-benign   # chạy thử nhanh

# AI agent tấn công (README mục 5): mỗi vòng agent chọn kỹ thuật tiếp theo; attacker chỉ chạm lab.
python3 benchmark/ai_attacker.py --scripted --response enforce   # playbook cố định, không cần key
AI_ATTACKER_MODEL=claude-haiku-5-5 python3 benchmark/ai_attacker.py --response enforce   # Claude tự lái (key trong .env)
```

Nếu lab chạy bằng nhiều file compose, đặt `COMPOSE` cho `--fresh`, ví dụ
`COMPOSE="docker compose -f docker-compose.yml -f tests/docker-compose.mock.yml"`.

Kết quả ghi vào `benchmark/results/<label>-<thời gian>.json` (thư mục này không lên git) và in bảng tóm tắt.

## So sánh

```bash
python3 benchmark/compare.py benchmark/reference/main-75670c4.json benchmark/results/phuong-an-cua-toi.json
python3 benchmark/compare.py --markdown a.json b.json c.json > so-sanh.md   # dán vào PR/issue
```

Cột đầu là mốc, các cột sau ghi chênh lệch (▲ tốt hơn, ▼ kém hơn) và bảng theo từng kỹ thuật.

## Quy trình cho bản fork (so kiến trúc giữa nhiều người)

1. Fork repo, dựng lab như README gốc.
2. Đo mốc trên máy của bạn: `python3 benchmark/bench.py --label baseline --fresh`.
   Đo mốc trên chính máy mình vì RAM, CPU và độ trễ phụ thuộc máy.
3. Mỗi lần chỉ đổi **một** thứ (bộ rule Suricata, phạm vi FIM, thêm cảm biến, heap...), đo lại với `--fresh`
   và `--label` mô tả thay đổi, `--notes` ghi chi tiết.
4. Chạy mỗi phương án ít nhất 2 lần; chênh lệch giữa 2 lần là độ nhiễu của phép đo.
5. Chia sẻ file JSON (kèm commit trong file) qua PR hoặc issue; người khác chạy `compare.py` với mốc của họ.
   So **tỉ lệ** (phủ, báo nhầm, kỹ thuật nào bắt được) giữa các máy; so **RAM/độ trễ** chỉ trên cùng máy.
6. Gộp các thay đổi thắng vào một PR và đo lại tổ hợp, vì hai thay đổi tốt riêng lẻ có thể ảnh hưởng nhau.

`reference/` giữ kết quả tham chiếu (cấu hình máy và commit nằm trong file): `main-75670c4*` là main trước khi có FIM `/etc` và giám sát dòng lệnh, `main-with-execmon*` là main có cả hai. `prod-*` là các lượt đo bản production trên máy Ubuntu thật ([`prod/`](prod/README.vi.md)). `decoy-*`: tác dụng của file mồi / tài khoản mồi (README mục 6.9) trên 3 biến thể né lục mật khẩu của `holdout/` (`decoy-on-holdout` 3/3 so với `decoy-off-holdout` 1/3) và một báo nhầm đã biết (`decoy-benign-fp`: job sao lưu tar cả thư mục có file mồi).
