# Chế độ production – giám sát server Ubuntu thật

[English](production.md) | **Tiếng Việt** · [← README](../README.vi.md)

Lab trong repo này chỉ để học và thử nghiệm. Tài liệu này hướng dẫn **tự triển khai** phần lõi
Wazuh 5 lên một **máy quản lý riêng**, rồi cài agent lên **bao nhiêu server Ubuntu cũng được**:
máy vật lý, VM trong LAN hay VPS trên Internet.

Nguyên tắc: **quan sát trước, chặn sau**. Mặc định không có gì tự chặn IP, active response tắt,
YARA chỉ báo không cách ly, UFW không bị đụng tới. Bạn bật dần từng thứ khi đã quen với cảnh báo.

---

## Mục lục

1. [Mô hình](#1-mô-hình)
2. [Khác gì so với lab](#2-khác-gì-so-với-lab)
3. [Chuẩn bị máy quản lý và mạng](#3-chuẩn-bị-máy-quản-lý-và-mạng)
4. [Bước 1 – Dựng máy quản lý](#4-bước-1--dựng-máy-quản-lý)
5. [Bước 2 – Tường lửa máy quản lý](#5-bước-2--tường-lửa-máy-quản-lý)
6. [Bước 3 – Cài agent lên server](#6-bước-3--cài-agent-lên-server)
7. [Bước 4 – Kiểm tra đường đi cảnh báo](#7-bước-4--kiểm-tra-đường-đi-cảnh-báo)
8. [Bước 5 – Từ quan sát sang chặn](#8-bước-5--từ-quan-sát-sang-chặn)
9. [Mỗi server được giám sát những gì](#9-mỗi-server-được-giám-sát-những-gì)
10. [Vận hành](#10-vận-hành)
11. [Mở rộng khi có nhiều server](#11-mở-rộng-khi-có-nhiều-server)
12. [Kết quả chạy thử và những gì chưa kiểm chứng](#12-kết-quả-chạy-thử-và-những-gì-chưa-kiểm-chứng)
13. [Xử lý sự cố](#13-xử-lý-sự-cố)

---

## 1. Mô hình

```mermaid
flowchart LR
    subgraph MGR["Máy quản lý (Docker)"]
        IDX[(wazuh.indexer)]
        MAN[wazuh.manager]
        DASH[wazuh.dashboard]
        MAN --> IDX
        DASH --> IDX
    end
    subgraph LAN["Server trong LAN"]
        A1["agent + Fail2Ban + YARA<br/>(+ auditd)"]
    end
    subgraph NET["VPS trên Internet"]
        A2["agent + Fail2Ban + YARA<br/>(+ auditd)"]
    end
    A1 -- "1517/tcp TLS<br/>IP LAN" --> MAN
    A2 -- "1517/tcp TLS<br/>IP công khai / tên miền" --> MAN
    ADMIN((Bạn)) -- "SSH tunnel / VPN<br/>dashboard 8443" --> DASH
```

- Server chỉ **gửi dữ liệu ra** máy quản lý qua cổng **1517/tcp** (HTTPS, CA riêng). Server không cần mở thêm cổng nào.
- Agent đăng ký bằng **enrollment token** dùng một lần, hết hạn sau 1 giờ. Token mang sẵn CA của máy quản lý
  nên agent kiểm tra chứng chỉ ngay từ lần kết nối đầu.
- Dashboard (8443) và Wazuh API (55000) chỉ nghe trên `127.0.0.1` của máy quản lý; indexer (9200) không publish.

## 2. Khác gì so với lab

| | Lab (`docker-compose.yml`) | Production (`docker-compose.prod.yml`) |
|---|---|---|
| Thành phần | Wazuh + Suricata + máy nạn nhân + attacker + Shuffle | Chỉ Wazuh (indexer, manager, dashboard) + nạp rule tuỳ chỉnh |
| Endpoint | Container `debian13` | Server Ubuntu thật, cài bằng `agent/ubuntu/install-agent.sh` |
| Dashboard | `0.0.0.0:443` | `127.0.0.1:8443` (SSH tunnel hoặc VPN) |
| Cổng agent | 1514, 1517, 55000 mở | Chỉ 1517, giới hạn IP nguồn bằng `manager-firewall.sh` |
| Fail2Ban | Chặn ngay | **observe**: chỉ báo `would_ban`; bật chặn bằng `--mode enforce` |
| YARA | Cách ly file | Chỉ báo; cách ly khi thêm `--yara-quarantine` |
| Active response Wazuh | Bật | Tắt (bật bằng `--allow-active-response`) |
| auditd | Không (container không chạy được) | Tuỳ chọn `--auditd` |
| Sao lưu | Không | `scripts/prod/backup.sh` / `restore.sh` |

## 3. Chuẩn bị máy quản lý và mạng

**Máy quản lý**: Ubuntu 22.04/24.04 LTS, đã cài Docker Engine + Compose v2. Nên là máy riêng, không chạy
chung với dịch vụ khác cần bảo vệ.

| Số server | vCPU | RAM | Đĩa | `INDEXER_HEAP_SIZE` |
|---|---|---|---|---|
| tới ~25 | 4 | 8 GB | 100 GB SSD | 4g |
| 25–100 | 8 | 16 GB | 200–500 GB SSD | 8g |
| trên 100 hoặc cần HA | xem [mục 11](#11-mở-rộng-khi-có-nhiều-server) | | | |

Đĩa phụ thuộc chủ yếu vào lượng log và số ngày bạn giữ dữ liệu; hãy theo dõi tuần đầu rồi điều chỉnh.

### Chế độ nhẹ cho MỘT VPS (2-4 GB RAM)

Phần tốn RAM nhất là **indexer (OpenSearch)** và **dashboard**. Nếu bạn chỉ có một VPS nhỏ, chạy chế độ nhẹ:
heap indexer 512m và **không chạy dashboard** (xem cảnh báo bằng dòng lệnh và/hoặc Telegram/email).

```bash
./scripts/prod/setup-manager.sh --lite --address soc.example.com     # heap 512m, không dashboard
./scripts/prod/lite-up.sh                                            # indexer + manager + nạp nội dung
./scripts/prod/lite-up.sh --enrich                                   # thêm: đẩy cảnh báo critical qua Telegram/email
./scripts/prod/soc-query.sh --level high --since 24h                 # xem cảnh báo (thay cho dashboard)
./scripts/prod/soc-query.sh --top                                    # báo gì nhiều nhất
./scripts/prod/soc-query.sh --agents                                 # agent đã kết nối
```

**RAM đo được** (Wazuh 5.0.0, một máy quản lý, đã nạp đủ nội dung mini-SOC, không có agent tải nặng):

| Cấu hình | RSS indexer | + manager | + dashboard | Tổng |
|---|---|---|---|---|
| Đầy đủ (heap 2g, có dashboard) | ~3,3 GB | ~0,8 GB | ~0,3-1 GB | ~4,5 GB |
| **Nhẹ (heap 512m, không dashboard)** | **~1,1 GB** | ~0,7 GB | 0 | **~1,9 GB** |

Vậy chế độ nhẹ chạy được trên VPS ~2 GB (nên có ít swap cho lúc khởi động), thoải mái ở 3-4 GB. Phần lớn RSS
của indexer là bộ nhớ ánh xạ file (mmap), kernel thu hồi được khi thiếu RAM, nên nhu cầu thực còn thấp hơn số trên.

**Chế độ nhẹ bỏ bớt gì, và MẤT phát hiện nào:**

- **Bỏ dashboard (giao diện web).** Đây là thứ duy nhất bị bỏ. **Không mất phát hiện nào**: agent và luật trên
  manager vẫn chạy y hệt bản đầy đủ; bạn chỉ mất màn hình điều tra trực quan. Thay bằng `soc-query.sh` (dòng lệnh)
  và cảnh báo critical qua Telegram/email (`--enrich`, README mục 7). Cần xem dashboard một lúc? Bật tạm:
  `docker compose -f docker-compose.prod.yml --env-file .env.prod up -d wazuh.dashboard` rồi tắt lại khi xong.
- **Heap indexer 512m**: đủ cho một VPS giám sát vài server (lượng ghi index thấp). Nếu agent nhiều hoặc log dày,
  truy vấn nặng sẽ chậm; khi đó tăng `INDEXER_HEAP_SIZE` trong `.env.prod` (và RAM máy) rồi `lite-up.sh` lại.
- Suricata (IDS mạng) và Shuffle **vốn đã không có** trong bản production (chỉ có trong lab), nên chế độ nhẹ không
  mất gì so với production thường. Suricata cần thêm CPU/RAM và chưa khuyến nghị cho một VPS nhỏ.

Giữ dữ liệu gọn trên VPS nhỏ: xem phần lưu trữ/ISM trong README để tự xoá index cũ.


**Mạng – chọn địa chỉ mà server dùng để gọi máy quản lý:**

- **Server trong LAN**: dùng IP LAN của máy quản lý (VD `10.0.0.5`).
- **VPS trên Internet**: dùng IP công khai hoặc tốt hơn là **tên miền** (VD `soc.example.com`) để đổi IP sau này không phải cài lại agent.
  Nếu máy quản lý nằm sau NAT/router, chuyển tiếp cổng `1517/tcp` về nó.
- **Có cả hai**: khai báo tất cả, VD `--address soc.example.com,10.0.0.5`. Mỗi server dùng địa chỉ phù hợp (cột 4 trong `hosts.txt`).
- **Muốn kín hơn**: đặt máy quản lý và các server trong một VPN (VD WireGuard), khai báo IP VPN, và đặt
  `AGENT_BIND_ADDRESS` = IP VPN của máy quản lý để cổng 1517 chỉ nghe trong VPN.

Mọi địa chỉ khai báo được ghi vào chứng chỉ TLS của manager. Agent gọi bằng địa chỉ không có trong
chứng chỉ sẽ bị từ chối.

## 4. Bước 1 – Dựng máy quản lý

Trên máy quản lý:

```bash
git clone https://github.com/joshungpv/Security-Operations-Center.git && cd Security-Operations-Center

# Tạo .env.prod, đặt vm.max_map_count, tính heap theo RAM, sinh CA + chứng chỉ + mật khẩu ngẫu nhiên
./scripts/prod/setup-manager.sh --address soc.example.com,10.0.0.5

# Khởi động (lần đầu tải khoảng 5 GB image)
docker compose -f docker-compose.prod.yml --env-file .env.prod up -d
docker compose -f docker-compose.prod.yml --env-file .env.prod ps     # chờ indexer/manager/dashboard "healthy"
docker logs -f wazuh.content-init                                     # chờ dòng "[content-init] xong"
```

Vào dashboard từ máy của bạn qua SSH tunnel:

```bash
ssh -L 8443:127.0.0.1:8443 user@soc.example.com
# mở https://localhost:8443 , user: admin
# mật khẩu (chạy trên máy quản lý): grep ADMIN config/credentials/indexer.env | cut -d= -f2-
```

Thư mục `config/` và file `.env.prod` chứa **khoá riêng và mật khẩu**: không commit, không chia sẻ, và sao lưu
chúng (xem [mục 10](#10-vận-hành)).

## 5. Bước 2 – Tường lửa máy quản lý

Docker publish cổng bằng iptables riêng nên **đi vòng qua UFW**: một luật `ufw deny 1517` không có tác dụng.
Script `manager-firewall.sh` lo cả hai lớp:

1. **UFW** cho chính máy quản lý: chặn mọi kết nối vào, chỉ cho SSH (từ `ADMIN_ALLOWED_SOURCES` nếu bạn khai báo; IP phiên SSH hiện tại luôn được thêm).
2. **Chuỗi `DOCKER-USER`**: cổng agent chỉ nhận kết nối từ `AGENT_ALLOWED_SOURCES`. Có service `mini-soc-docker-user` để áp lại sau mỗi lần khởi động Docker/máy.

```bash
nano .env.prod
#   AGENT_ALLOWED_SOURCES=203.0.113.21,203.0.113.22,10.0.0.0/24   # IP/CIDR các server
#   ADMIN_ALLOWED_SOURCES=198.51.100.7                            # IP nhà/văn phòng của bạn

sudo ./scripts/prod/manager-firewall.sh            # xem trước, không thay đổi gì
sudo ./scripts/prod/manager-firewall.sh --apply    # áp dụng
# Tường lửa máy do nhà cung cấp cloud quản lý (security group)?  thêm --skip-ufw
# Gỡ phần lọc cổng agent:  sudo ./scripts/prod/manager-firewall.sh --remove
```

Thêm server mới sau này: bổ sung IP vào `AGENT_ALLOWED_SOURCES` rồi chạy lại `--apply`.
Luôn giữ sẵn cách vào máy qua **console của nhà cung cấp** trước khi bật tường lửa lần đầu.

## 6. Bước 3 – Cài agent lên server

Script cài đặt nằm ở `agent/ubuntu/`. Có hai cách:

### Cách A – nhiều server một lúc qua SSH (khuyến nghị)

Yêu cầu: từ máy quản lý SSH được bằng khoá tới từng server, và user trên server có `sudo` không cần mật khẩu
(hoặc dùng `root`).

```bash
cat > hosts.txt <<'EOF'
# tên-agent   user@host               [cổng-ssh]  [địa-chỉ-manager-mà-server-này-dùng]
web-01        ubuntu@203.0.113.21
web-02        ubuntu@203.0.113.22     2222
db-01         admin@10.0.0.12         22          10.0.0.5
EOF

./scripts/prod/deploy-agents.sh hosts.txt                    # xem trước
./scripts/prod/deploy-agents.sh --yes --jobs 4 hosts.txt \
    -- --admin-ip 198.51.100.7                               # thực hiện, 4 server song song
```

Mỗi server nhận **một token riêng** (dùng 1 lần, hết hạn 1 giờ) qua stdin của SSH, nên token không hiện trên
dòng lệnh hay trong log. Tham số sau `--` được chuyển cho `install-agent.sh`. Log từng server ở `logs/deploy/`.
`hosts.txt` và `logs/` đã nằm trong `.gitignore`.

### Cách B – cài tay từng server

```bash
# Trên máy quản lý: tạo token cho server (địa chỉ là địa chỉ server dùng để gọi manager)
TOKEN_TTL=1h ./scripts/mint-token.sh soc.example.com > /tmp/web-01.token
scp -r agent/ubuntu yara/rules.yar /tmp/web-01.token ubuntu@203.0.113.21:/tmp/
rm /tmp/web-01.token

# Trên server
sudo cp /tmp/rules.yar /tmp/ubuntu/files/rules.yar
sudo /tmp/ubuntu/install-agent.sh --token-file /tmp/web-01.token --name web-01 --admin-ip 198.51.100.7
sudo rm /tmp/web-01.token
```

### Các tuỳ chọn hay dùng của `install-agent.sh`

| Tuỳ chọn | Ý nghĩa |
|---|---|
| `--mode observe` / `--mode enforce` | observe (mặc định): Fail2Ban chỉ báo; enforce: chặn IP thật |
| `--admin-ip CIDR` | IP không bao giờ bị chặn (lặp lại được, được nhớ ở `/etc/mini-soc/admin-ips`) |
| `--ufw` / `--allow-port 80/tcp` | Bật UFW (chỉ khi bạn muốn). Tự cho phép cổng SSH; **từ chối bật** nếu còn dịch vụ đang nghe mà bạn chưa liệt kê |
| `--auditd` / `--auditd-exec users` | Bật auditd với bộ luật mini-SOC (xem mục 9) |
| `--yara-quarantine` | Cách ly file khớp rule YARA vào `/var/quarantine` |
| `--no-fail2ban`, `--no-yara` | Bỏ thành phần tương ứng |
| `--method apt` / `deb` / `bundle` | Cách cài agent (xem dưới) |
| `--response off\|observe\|enforce` | Phản ứng tự động có giới hạn (mặc định off, xem mục 8) |
| `--decoys` / `--no-decoys` | File mồi + tài khoản mồi (mặc định tắt, xem mục 8) |
| `--reconfigure` | Chỉ cập nhật cấu hình (đổi mode, thêm auditd...) mà không cần token |

Chạy lại script bao nhiêu lần cũng được: lần sau chỉ cập nhật cấu hình, giữ nguyên danh tính agent.
Chế độ (observe/enforce), IP quản trị, thư mục YARA và auditd được nhớ trên server, nên khi chạy lại chỉ cần nêu thứ muốn đổi.

**Cách cài agent:**
- `apt` (mặc định): gói chính thức từ `packages.wazuh.com` (repo 5.x), gói được `apt-mark hold` để `apt upgrade` không tự nâng agent vượt manager.
- `deb`: file `.deb` bạn tải sẵn (`--package wazuh-agent_5.0.0-1_amd64.deb`).
- `bundle`: cho server **không ra được Internet**. Tạo trên máy quản lý bằng `./agent/ubuntu/make-bundle.sh` (lấy agent từ image Docker chính thức), rồi `--method bundle --package dist/wazuh-agent-5.0.0-bundle.tar.gz`. `deploy-agents.sh` tự gửi file kèm.

## 7. Bước 4 – Kiểm tra đường đi cảnh báo

```bash
# Trên server: tạo vài sự kiện vô hại (file EICAR, dòng SSH thất bại giả từ IP tài liệu 192.0.2.123,
# sự kiện Fail2Ban would_ban có đánh dấu selftest). Không chặn gì, không sửa cấu hình.
sudo /opt/mini-soc-agent/selftest.sh          # cài theo cách A; cách B: /tmp/ubuntu/selftest.sh

# Trên máy quản lý, sau 2–3 phút
./scripts/prod/check-agents.sh --selftest web-01
./scripts/prod/check-agents.sh                # mọi agent + số cảnh báo 24h theo server
```

Kết quả mong đợi: 4 dòng `PASS` (YARA, FIM, SSH, Fail2Ban).

## 8. Bước 5 – Từ quan sát sang chặn

1. **Tuần 1–2 (observe)**: xem cảnh báo trên dashboard. Đặc biệt là
   *"Fail2Ban - IP vượt ngưỡng ở chế độ quan sát (chưa chặn)"*: nếu trong đó có IP của bạn, đồng nghiệp,
   monitoring hay CI thì thêm vào `--admin-ip`.
2. **Bật chặn từng server** (bắt đầu từ server ít quan trọng):
   ```bash
   sudo /opt/mini-soc-agent/install-agent.sh --reconfigure --mode enforce
   ```
   Fail2Ban chặn IP bằng `iptables` (hoặc `ufw` nếu UFW đang bật) trong 1 giờ, tăng dần với IP tái phạm
   (tối đa 1 tuần), jail `recidive` bắt IP quay lại nhiều lần.
3. **UFW (tuỳ chọn)**: chỉ bật khi bạn đã biết server cần mở những cổng nào:
   ```bash
   sudo /opt/mini-soc-agent/install-agent.sh --reconfigure --mode enforce --ufw --allow-port 80/tcp --allow-port 443/tcp
   ```
4. Gỡ chặn nhầm: `sudo fail2ban-client unban <IP>` (hoặc `unban --all`).

Luôn giữ **console của nhà cung cấp** (hoặc KVM/iLO với máy vật lý) để vào được server nếu lỡ tự chặn mình.

### Phản ứng tự động có giới hạn (tuỳ chọn, mặc định tắt)

`install-agent.sh --response observe` cài `mini-soc-responder`: khi thấy reverse shell (cần `--auditd`) nó **ghi lại** việc
sẽ chặn IP đích và khoá phiên user; nhiều loại tín hiệu nghiêm trọng cùng lúc thì ghi việc sẽ cô lập máy. Xem các finding
*Phản ứng tự động - chỉ quan sát* vài tuần, rồi mới chuyển `--reconfigure --response enforce`. Danh sách loại trừ (IP trong
`/etc/mini-soc/admin-ips`, IP manager, localhost, root và quản trị viên), TTL tự hoàn tác, giới hạn số lần nằm trong
`/etc/mini-soc/response.conf`. Gỡ ngay mọi chặn/khoá: `sudo systemctl stop mini-soc-responder`. Chi tiết: [README mục 6.8](../README.vi.md).

### File mồi và tài khoản mồi (tuỳ chọn, mặc định tắt)

`install-agent.sh --decoys` tạo 3 file mồi (`/root/.aws/credentials`, `/var/www/html/.env.backup` nếu có web root,
`/var/backups/db-root.cnf`) và 2 tài khoản mồi không đăng nhập được (`svc-deploy`, `backup-adm`), chạy service
`mini-soc-decoy`, cho FIM bỏ qua file mồi và (nếu có `--auditd`) thêm luật audit `key=decoy`. Đọc file mồi: cảnh báo high;
thử đăng nhập bằng tài khoản mồi: critical. **Trước khi bật**, xem job sao lưu: sao lưu cả thư mục chứa file mồi sẽ báo
nhầm; loại file mồi khỏi bản sao lưu hoặc đổi chỗ bằng `DECOY_FILES` trong `/etc/mini-soc/decoy.conf`. Gỡ:
`--reconfigure --no-decoys`. Chi tiết: [README mục 6.9](../README.vi.md).

## 9. Mỗi server được giám sát những gì

| Nguồn | Phát hiện gì (ví dụ đã thấy khi chạy thử) |
|---|---|
| `/var/log/auth.log` | SSH/sudo thất bại, đăng nhập thành công, đổi mật khẩu |
| Log Apache / nginx (nếu có) | User-agent công cụ quét (sqlmap, Nikto), chuỗi SQL injection, path traversal |
| Fail2Ban (`fail2ban.log`, `fail2ban/fail2ban.json`) | IP vượt ngưỡng (`would_ban`), IP bị chặn (`ban`) |
| YARA watcher | File EICAR, webshell PHP, reverse shell một dòng trong `/tmp`, `/var/tmp`, `/dev/shm`, `/var/www` |
| FIM thời gian thực | Cả `/etc` (sudoers, passwd/group, PAM, cấu hình SSH, cron, unit systemd, `/etc/ld.so.preload`, `/etc/profile.d`, cấu hình Fail2Ban/UFW/YARA...), `/usr/lib/systemd/system`, `/var/spool/cron`, file khởi động shell (`~/.bashrc`, `~/.profile`...) và `authorized_keys` của mọi user trong `/home` và `/root` (kể cả user tạo sau), `/tmp`, `/var/tmp`, `/dev/shm`, web root. Có luật mức cao cho thay đổi authorized_keys, file khởi động shell / cron / systemd và sudoers |
| FIM định kỳ (12 giờ) | `/usr/bin`, `/usr/sbin`, `/bin`, `/sbin`, `/boot`, `/usr/local/bin`, `/usr/local/sbin` |
| Wazuh có sẵn | Kiểm kê gói/cổng/tiến trình, lỗ hổng (CVE), SCA, rootcheck, IOC theo hash |
| auditd (`--auditd`) | Mọi lệnh được chạy (execve), shell/python/perl/nc tự mở kết nối mạng (reverse shell không cần file), sudo/su/pkexec, setuid về root, nạp module kernel, thay đổi cron/systemd/ld.so.preload/sudoers/SSH. Ngoài rule Sigma có sẵn của Wazuh 5 cho auditd (*shell do user web chạy*, *netcat executed*...) còn có 19 luật mini-SOC (`wazuh/content/mini-soc-auditd.json`): reverse shell từ shell/netcat (high), trình thông dịch kết nối ra ngoài, chạy chương trình từ thư mục tạm, ghi thẳng passwd/shadow/group, ld.so.preload, module kernel, và các dòng lệnh như giải mã base64 rồi chạy, đọc `/etc/shadow`, xoá log hoặc lịch sử lệnh, dừng công cụ phòng thủ, setuid, tạo tài khoản, lục mật khẩu, đẩy dữ liệu bằng curl/wget, mã hoá bằng openssl |

Ghi chú về auditd: ghi mọi `execve` tạo nhiều log trên server bận (cron dày, CI). Khi đó dùng
`--auditd-exec users` (chỉ người dùng đăng nhập + user web `www-data`). Từ khoá trong luật (`exec`,
`shell_net`, `priv_esc`, `persist_cron`, `persist_systemd`, `preload`, `ssh_keys`, `identity`...) xuất hiện ở
trường `rule.name` của sự kiện, dùng để lọc trên dashboard.

Đo trên kernel Ubuntu 24.04 thật bằng benchmark production ([`benchmark/prod/`](../benchmark/prod/README.vi.md)):
cấu hình này phát hiện 27/32 kỹ thuật tại chỗ, 75% ở mức medium trở lên (trước khi thêm luật auditd và sửa FIM:
14/32 và 31%), báo nhầm medium+ khi quản trị viên làm việc bình thường vẫn là 4.

## 10. Vận hành

**Hằng ngày**: `./scripts/prod/check-agents.sh` – agent nào không `active`, server nào nhiều cảnh báo.

**Sao lưu** (chứng chỉ, mật khẩu, `.env.prod`, danh sách agent đã đăng ký, cấu hình manager):

```bash
sudo ./scripts/prod/backup.sh                     # -> /var/backups/mini-soc/mini-soc-<thời-gian>.tar.gz
# lịch hằng ngày, crontab của root:
30 2 * * * cd /opt/Security-Operations-Center && ./scripts/prod/backup.sh >> /var/log/mini-soc-backup.log 2>&1
sudo ./scripts/prod/restore.sh /var/backups/mini-soc/mini-soc-....tar.gz   # khôi phục (hỏi lại trước khi ghi đè)
```

Bản sao lưu chứa mật khẩu và khoá riêng: chép thêm một bản ra ngoài máy và cất kỹ. Dữ liệu cảnh báo trong
indexer không nằm trong bản sao lưu; nếu cần giữ lịch sử, dùng snapshot của OpenSearch hoặc sao lưu cả volume
`mini-soc-prod_wazuh-indexer-data` khi stack đang dừng.

**Đổi hoặc thêm địa chỉ máy quản lý** (đổi IP, thêm tên miền): agent cũ vẫn tin chứng chỉ mới vì cùng CA.

```bash
./scripts/prod/setup-manager.sh --address soc.example.com,10.0.0.5,soc-new.example.com --renew-manager-cert
```

**Nâng cấp Wazuh**: nâng **máy quản lý trước** (đổi `WAZUH_VERSION` trong `.env.prod`, `docker compose ... pull && up -d`),
sau đó mới nâng agent (`apt-mark unhold wazuh-agent && apt install wazuh-agent=<bản> && apt-mark hold wazuh-agent`).
Agent không được mới hơn manager.

**Bỏ một server**: trên server `sudo /opt/mini-soc-agent/uninstall-agent.sh` (giữ UFW để không mở toang server),
rồi xoá agent trên dashboard (Agents) và bỏ IP khỏi `AGENT_ALLOWED_SOURCES`.

**Làm giàu cảnh báo (tuỳ chọn)**: điền key VirusTotal/OTX vào `.env.prod`, chạy thêm `--profile enrich`.
VirusTotal Public API giới hạn 4 request/phút, 500/ngày và không dùng cho mục đích thương mại. Với LLM, nên dùng
mô hình chạy nội bộ vì nội dung cảnh báo (IP, user, đường dẫn) sẽ được gửi đi.

**Báo cảnh báo nghiêm trọng qua Telegram/email (tuỳ chọn)**: điền `TELEGRAM_BOT_TOKEN` + `TELEGRAM_CHAT_ID` và/hoặc `SMTP_*` + `EMAIL_TO` trong `.env.prod`, chạy với `--profile enrich`, rồi `docker exec soc-enricher python3 /app/enricher.py --test-notify`. Mặc định chỉ gửi mức critical, tối đa 20 tin/giờ (xem [README mục 7](../README.vi.md#7-tích-hợp-virustotal-otx-llm-telegramemail-shuffle--jira)).

## 11. Mở rộng khi có nhiều server

- **Tới khoảng 100 server**: một máy quản lý mạnh hơn (bảng ở mục 3) là đủ. Tăng `INDEXER_HEAP_SIZE` (tối đa khoảng 1/2 RAM, không quá 31g), theo dõi dung lượng đĩa.
- **Triển khai hàng loạt**: `deploy-agents.sh --jobs N` chạy song song; với hạ tầng đã có Ansible, có thể gọi
  `install-agent.sh --token-stdin` từ playbook theo đúng cách script làm.
- **Hơn 100 server hoặc cần chịu lỗi**: tách indexer thành cụm nhiều node và thêm manager worker sau một load balancer
  cho cổng 1517. Repo này chưa tự động hoá phần đó; xem hướng dẫn triển khai nhiều node của Wazuh 5.

## 12. Kết quả chạy thử và những gì chưa kiểm chứng

Chạy trong môi trường giả lập: máy quản lý (compose production) và **2 server Ubuntu 24.04 có systemd** đặt ở một
mạng Docker riêng, gọi manager qua địa chỉ của host (một server dùng tên miền, một server dùng IP), giống VPS gọi qua Internet.

| Kiểm tra | Kết quả |
|---|---|
| `deploy-agents.sh` qua SSH, 2 server song song, mỗi server một token | Cả 2 kết nối, trạng thái `active` |
| `selftest.sh` + `check-agents.sh --selftest` | 4/4 PASS trên cả 2 server |
| Brute force SSH ở chế độ observe | Có cảnh báo *would_ban*, IP **không** bị chặn |
| Chuyển `--mode enforce`, brute force từ IP khác | IP bị chặn thật (iptables), IP khác vẫn vào được; cảnh báo *Fail2Ban - IP bị chặn* |
| `--ufw` khi nginx đang nghe cổng 80 mà chưa khai báo | Script từ chối bật UFW; thêm `--allow-port 80/tcp` thì bật, SSH và web vẫn vào được |
| sqlmap / Nikto / SQL injection vào nginx | *Suspicious user-agents related to recon tools*, *SQL injection strings in URI* |
| Thêm khoá vào `authorized_keys`, file trong `/etc/cron.d`, unit systemd lạ | Cảnh báo FIM tương ứng |
| Thả webshell PHP vào web root | *YARA - webshell PHP trên web server* (critical) |
| `manager-firewall.sh --apply` với 1 IP được phép | Server ngoài danh sách không tới được cổng 1517 |
| `backup.sh` → `restore.sh` | Agent giữ nguyên đăng ký và kết nối lại |
| `--renew-manager-cert` thêm tên miền | Agent kết nối lại bình thường |
| Bản ghi audit (execve) đưa vào `audit.log` | Wazuh giải mã bằng integration auditd và bật 4 rule: *Shell or interpreter started by a web server user*, *Netcat-like network tool started by a web server user*, *Netcat executed*, *Shell history file read* |
| auditd trên **kernel thật** (Ubuntu 24.04.5, kernel 6.18, máy ảo), `install-agent.sh --method bundle --auditd`, 32 kỹ thuật tại chỗ | Nạp đủ 36 luật audit; phát hiện 27/32, 75% ở mức medium+ (chi tiết và lưu ý: [`benchmark/prod/`](../benchmark/prod/README.vi.md)) |

**Chưa kiểm chứng được** (môi trường thử không cho phép):
- Cài agent bằng `--method apt` từ `packages.wazuh.com` (môi trường thử không tới được trang này; đã thử bằng `--method bundle`).
- auditd dưới **systemd** thật: auditd đã chạy trên kernel thật, nhưng máy thử không có systemd nên các bước `systemctl` được thay bằng một shim (xem [`benchmark/prod/`](../benchmark/prod/README.vi.md)).
- Ubuntu 22.04 và 26.04 (mới chạy thử Ubuntu 24.04).
- UFW trên chính máy quản lý và service `mini-soc-docker-user` khi máy có systemd (mới thử phần luật `DOCKER-USER`).

Nên chạy thử trên **một server ít quan trọng** trước khi cài hàng loạt.

## 13. Xử lý sự cố

| Triệu chứng | Cách xử lý |
|---|---|
| `install-agent.sh` báo agent chưa kết nối | `tail -50 /var/ossec/logs/ossec.log` trên server. Kiểm tra server tới được `<manager>:1517` (`curl -k https://soc.example.com:1517/` trả 404 là thông), IP server có trong `AGENT_ALLOWED_SOURCES`, địa chỉ có trong chứng chỉ (`setup-manager.sh` cảnh báo nếu thiếu) |
| Token bị từ chối / hết hạn | Token dùng một lần, sống 1 giờ: tạo token mới bằng `mint-token.sh` |
| Agent `disconnected` | `systemctl status wazuh-agent` trên server; tường lửa đường ra của server/nhà cung cấp có chặn 1517 không |
| Lỡ tự chặn mình | Vào bằng console nhà cung cấp: `fail2ban-client unban --all`, `ufw disable`; thêm IP vào `--admin-ip` |
| Không thấy cảnh báo SSH | Server thiếu `/var/log/auth.log` (chưa cài rsyslog): `apt install rsyslog` rồi chạy lại script với `--reconfigure` |
| auditd không nạp được luật | `systemctl status auditd`, `auditctl -l`; một số VPS dạng container (OpenVZ/LXC) không hỗ trợ audit |
| Indexer không khởi động | `vm.max_map_count`, RAM, đĩa trống; `docker logs wazuh.indexer` |
