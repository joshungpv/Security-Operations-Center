# Production mode – monitoring real Ubuntu servers

**English** | [Tiếng Việt](production.vi.md) · [← README](../README.md)

The lab in this repo is for learning and experiments. This guide shows how to **deploy it yourself**:
the Wazuh 5 core on a **dedicated manager host**, and the agent on **any number of Ubuntu servers** –
physical machines, VMs on a LAN, or VPSes on the Internet.

Principle: **observe first, block later**. By default nothing blocks IPs automatically, Wazuh active response
is off, YARA only reports (no quarantine) and UFW is left alone. You switch each piece on once you know the alerts.

---

## Contents

1. [Layout](#1-layout)
2. [How it differs from the lab](#2-how-it-differs-from-the-lab)
3. [Manager host and network](#3-manager-host-and-network)
4. [Step 1 – Build the manager](#4-step-1--build-the-manager)
5. [Step 2 – Manager firewall](#5-step-2--manager-firewall)
6. [Step 3 – Install agents](#6-step-3--install-agents)
7. [Step 4 – Check the alert path](#7-step-4--check-the-alert-path)
8. [Step 5 – From observing to blocking](#8-step-5--from-observing-to-blocking)
9. [What is monitored on each server](#9-what-is-monitored-on-each-server)
10. [Operations](#10-operations)
11. [Scaling to many servers](#11-scaling-to-many-servers)
12. [Test results and what is not verified](#12-test-results-and-what-is-not-verified)
13. [Troubleshooting](#13-troubleshooting)

---

## 1. Layout

```mermaid
flowchart LR
    subgraph MGR["Manager host (Docker)"]
        IDX[(wazuh.indexer)]
        MAN[wazuh.manager]
        DASH[wazuh.dashboard]
        MAN --> IDX
        DASH --> IDX
    end
    subgraph LAN["Servers on a LAN"]
        A1["agent + Fail2Ban + YARA<br/>(+ auditd)"]
    end
    subgraph NET["VPSes on the Internet"]
        A2["agent + Fail2Ban + YARA<br/>(+ auditd)"]
    end
    A1 -- "1517/tcp TLS<br/>LAN IP" --> MAN
    A2 -- "1517/tcp TLS<br/>public IP / DNS name" --> MAN
    ADMIN((You)) -- "SSH tunnel / VPN<br/>dashboard 8443" --> DASH
```

- Servers only **send outbound** to the manager on **1517/tcp** (HTTPS, private CA). No extra inbound port on the servers.
- Agents enroll with a single-use **enrollment token** that expires after 1 hour. The token embeds the manager's CA,
  so the agent verifies the manager's certificate from the very first connection.
- Dashboard (8443) and Wazuh API (55000) listen on the manager's `127.0.0.1` only; the indexer (9200) is not published.

## 2. How it differs from the lab

| | Lab (`docker-compose.yml`) | Production (`docker-compose.prod.yml`) |
|---|---|---|
| Components | Wazuh + Suricata + victim + attacker + Shuffle | Wazuh only (indexer, manager, dashboard) + custom content loader |
| Endpoints | `debian13` container | Real Ubuntu servers, installed with `agent/ubuntu/install-agent.sh` |
| Dashboard | `0.0.0.0:443` | `127.0.0.1:8443` (SSH tunnel or VPN) |
| Agent ports | 1514, 1517, 55000 open | 1517 only, source-restricted by `manager-firewall.sh` |
| Fail2Ban | Blocks right away | **observe**: reports `would_ban` only; enable blocking with `--mode enforce` |
| YARA | Quarantines | Reports only; quarantine with `--yara-quarantine` |
| Wazuh active response | On | Off (enable with `--allow-active-response`) |
| auditd | No (cannot run in containers) | Optional `--auditd` |
| Backup | No | `scripts/prod/backup.sh` / `restore.sh` |

## 3. Manager host and network

**Manager host**: Ubuntu 22.04/24.04 LTS with Docker Engine + Compose v2. Use a dedicated machine, not one that runs the
services you are protecting.

| Servers | vCPU | RAM | Disk | `INDEXER_HEAP_SIZE` |
|---|---|---|---|---|
| up to ~25 | 4 | 8 GB | 100 GB SSD | 4g |
| 25–100 | 8 | 16 GB | 200–500 GB SSD | 8g |
| over 100 or HA needed | see [section 11](#11-scaling-to-many-servers) | | | |

Disk mostly depends on log volume and how many days you keep; watch the first week and adjust.

### Lite mode for ONE VPS (2-4 GB RAM)

The RAM hogs are the **indexer (OpenSearch)** and the **dashboard**. On a single small VPS, run lite mode: a 512m
indexer heap and **no dashboard** (view alerts from the command line and/or Telegram/email).

```bash
./scripts/prod/setup-manager.sh --lite --address soc.example.com     # heap 512m, no dashboard
./scripts/prod/lite-up.sh                                            # indexer + manager + content load
./scripts/prod/lite-up.sh --enrich                                   # also: push critical alerts to Telegram/email
./scripts/prod/soc-query.sh --level high --since 24h                 # view alerts (instead of the dashboard)
./scripts/prod/soc-query.sh --top                                    # what fires most
./scripts/prod/soc-query.sh --agents                                 # connected agents
```

**Measured RAM** (Wazuh 5.0.0, one manager host, full mini-SOC content loaded, no heavy agent load):

| Config | indexer RSS | + manager | + dashboard | Total |
|---|---|---|---|---|
| Full (heap 2g, with dashboard) | ~3.3 GB | ~0.8 GB | ~0.3-1 GB | ~4.5 GB |
| **Lite (heap 512m, no dashboard)** | **~1.1 GB** | ~0.7 GB | 0 | **~1.9 GB** |

So lite mode runs on a ~2 GB VPS (keep a little swap for startup) and is comfortable at 3-4 GB. Most of the indexer
RSS is memory-mapped files the kernel reclaims under pressure, so the real need is lower than the figure.

**What lite mode drops, and which detections are LOST:**

- **Drops the dashboard (web UI).** That is the only thing dropped. **No detection is lost**: the agents and the
  manager rules run exactly as in the full build; you only lose the visual investigation screen. Replace it with
  `soc-query.sh` (CLI) and critical alerts over Telegram/email (`--enrich`, README section 7). Need the dashboard
  briefly? Start it on demand: `docker compose -f docker-compose.prod.yml --env-file .env.prod up -d wazuh.dashboard`,
  then stop it again.
- **512m indexer heap**: enough for one VPS watching a few servers (low index write rate). With many agents or heavy
  logs, big queries get slow; then raise `INDEXER_HEAP_SIZE` in `.env.prod` (and the host RAM) and re-run `lite-up.sh`.
- Suricata (network IDS) and Shuffle **were never in the production build** (lab only), so lite loses nothing versus
  normal production. Suricata needs extra CPU/RAM and is not recommended on a small single VPS.

Keep data small on a tiny VPS: see the storage/ISM notes in the README to auto-delete old indices.


**Network – pick the address each server uses to reach the manager:**

- **LAN servers**: the manager's LAN IP (e.g. `10.0.0.5`).
- **Internet VPSes**: the public IP, or better a **DNS name** (e.g. `soc.example.com`) so an IP change does not mean
  reinstalling agents. If the manager is behind NAT, forward `1517/tcp` to it.
- **Both**: declare all of them, e.g. `--address soc.example.com,10.0.0.5`; each server uses the right one (column 4 of `hosts.txt`).
- **Tighter**: put the manager and servers in a VPN (e.g. WireGuard), declare the VPN IPs and set
  `AGENT_BIND_ADDRESS` to the manager's VPN IP so 1517 only listens inside the VPN.

Every declared address goes into the manager's TLS certificate. An agent calling an address that is not in the
certificate is refused.

## 4. Step 1 – Build the manager

On the manager host:

```bash
git clone https://github.com/joshungpv/Security-Operations-Center.git && cd Security-Operations-Center

# Creates .env.prod, sets vm.max_map_count, sizes the heap from RAM, generates CA + certificates + random passwords
./scripts/prod/setup-manager.sh --address soc.example.com,10.0.0.5

# Start (first pull is about 5 GB of images)
docker compose -f docker-compose.prod.yml --env-file .env.prod up -d
docker compose -f docker-compose.prod.yml --env-file .env.prod ps     # wait for indexer/manager/dashboard "healthy"
docker logs -f wazuh.content-init                                     # wait for "[content-init] xong"
```

Open the dashboard from your machine through an SSH tunnel:

```bash
ssh -L 8443:127.0.0.1:8443 user@soc.example.com
# open https://localhost:8443 , user: admin
# password (run on the manager): grep ADMIN config/credentials/indexer.env | cut -d= -f2-
```

`config/` and `.env.prod` hold **private keys and passwords**: never commit or share them, and back them up
(see [section 10](#10-operations)).

## 5. Step 2 – Manager firewall

Docker publishes ports with its own iptables rules, so they **bypass UFW**: a `ufw deny 1517` rule does nothing.
`manager-firewall.sh` handles both layers:

1. **UFW** for the manager itself: deny inbound, allow SSH only (from `ADMIN_ALLOWED_SOURCES` if set; your current SSH session's IP is always added).
2. **`DOCKER-USER` chain**: the agent port only accepts `AGENT_ALLOWED_SOURCES`. A `mini-soc-docker-user` service re-applies it whenever Docker or the host starts.

```bash
nano .env.prod
#   AGENT_ALLOWED_SOURCES=203.0.113.21,203.0.113.22,10.0.0.0/24   # server IPs/CIDRs
#   ADMIN_ALLOWED_SOURCES=198.51.100.7                            # your home/office IP

sudo ./scripts/prod/manager-firewall.sh            # preview, changes nothing
sudo ./scripts/prod/manager-firewall.sh --apply    # apply
# Host firewall managed by your cloud provider (security group)?  add --skip-ufw
# Remove the agent-port filter:  sudo ./scripts/prod/manager-firewall.sh --remove
```

Adding a server later: add its IP to `AGENT_ALLOWED_SOURCES` and run `--apply` again.
Make sure you can reach the host through your **provider's console** before enabling a firewall for the first time.

## 6. Step 3 – Install agents

The installer lives in `agent/ubuntu/`. Two ways:

### Option A – many servers at once over SSH (recommended)

Requirements: the manager can SSH with a key to each server, and the user has passwordless `sudo` (or is `root`).

```bash
cat > hosts.txt <<'EOF'
# agent-name   user@host               [ssh-port]  [manager-address-this-server-uses]
web-01        ubuntu@203.0.113.21
web-02        ubuntu@203.0.113.22     2222
db-01         admin@10.0.0.12         22          10.0.0.5
EOF

./scripts/prod/deploy-agents.sh hosts.txt                    # preview
./scripts/prod/deploy-agents.sh --yes --jobs 4 hosts.txt \
    -- --admin-ip 198.51.100.7                               # run, 4 servers in parallel
```

Each server gets **its own token** (single use, 1 hour) through SSH stdin, so it never shows on a command line or in
logs. Arguments after `--` go to `install-agent.sh`. Per-server logs are in `logs/deploy/`. `hosts.txt` and `logs/`
are git-ignored.

### Option B – one server by hand

```bash
# On the manager: create a token (the address is the one this server uses to reach the manager)
TOKEN_TTL=1h ./scripts/mint-token.sh soc.example.com > /tmp/web-01.token
scp -r agent/ubuntu yara/rules.yar /tmp/web-01.token ubuntu@203.0.113.21:/tmp/
rm /tmp/web-01.token

# On the server
sudo cp /tmp/rules.yar /tmp/ubuntu/files/rules.yar
sudo /tmp/ubuntu/install-agent.sh --token-file /tmp/web-01.token --name web-01 --admin-ip 198.51.100.7
sudo rm /tmp/web-01.token
```

### Common `install-agent.sh` options

| Option | Meaning |
|---|---|
| `--mode observe` / `--mode enforce` | observe (default): Fail2Ban only reports; enforce: really blocks IPs |
| `--admin-ip CIDR` | Never blocked (repeatable, remembered in `/etc/mini-soc/admin-ips`) |
| `--ufw` / `--allow-port 80/tcp` | Enable UFW (only if you want it). Allows the SSH port; **refuses** if a listening service is not in your list |
| `--auditd` / `--auditd-exec users` | Enable auditd with the mini-SOC rules (see section 9) |
| `--yara-quarantine` | Move YARA matches to `/var/quarantine` |
| `--no-fail2ban`, `--no-yara` | Skip that component |
| `--method apt` / `deb` / `bundle` | How the agent is installed (below) |
| `--response off\|observe\|enforce` | Bounded automated response (default off, see section 8) |
| `--decoys` / `--no-decoys` | Decoy files + decoy accounts (default off, see section 8) |
| `--reconfigure` | Update configuration only (change mode, add auditd...), no token needed |

The script is idempotent: later runs only update the configuration and keep the agent's identity.
The mode (observe/enforce), admin IPs, YARA folders and auditd are remembered on the server, so a rerun only needs what you want to change.

**Agent install methods:**
- `apt` (default): official package from `packages.wazuh.com` (5.x repo), held with `apt-mark hold` so `apt upgrade` never moves the agent past the manager.
- `deb`: a `.deb` you downloaded (`--package wazuh-agent_5.0.0-1_amd64.deb`).
- `bundle`: for servers **without Internet access**. Build it on the manager with `./agent/ubuntu/make-bundle.sh` (takes the agent from the official Docker image), then `--method bundle --package dist/wazuh-agent-5.0.0-bundle.tar.gz`. `deploy-agents.sh` ships the file automatically.

## 7. Step 4 – Check the alert path

```bash
# On the server: harmless test events (EICAR file, a fake failed SSH line from documentation IP 192.0.2.123,
# a Fail2Ban would_ban event marked selftest). Blocks nothing, changes no configuration.
sudo /opt/mini-soc-agent/selftest.sh          # option A path; option B: /tmp/ubuntu/selftest.sh

# On the manager, 2–3 minutes later
./scripts/prod/check-agents.sh --selftest web-01
./scripts/prod/check-agents.sh                # all agents + 24h alert counts per server
```

Expected: 4 `PASS` lines (YARA, FIM, SSH, Fail2Ban).

## 8. Step 5 – From observing to blocking

1. **Weeks 1–2 (observe)**: review alerts on the dashboard, especially
   *"Fail2Ban - IP vượt ngưỡng ở chế độ quan sát (chưa chặn)"* (IP over threshold, not blocked yet). If it lists your
   own, a colleague's, monitoring or CI IPs, add them with `--admin-ip`.
2. **Enable blocking per server** (start with a less important one):
   ```bash
   sudo /opt/mini-soc-agent/install-agent.sh --reconfigure --mode enforce
   ```
   Fail2Ban blocks with `iptables` (or `ufw` when UFW is active) for 1 hour, growing for repeat offenders (up to
   1 week); the `recidive` jail catches IPs that keep coming back.
3. **UFW (optional)**: only once you know which ports the server must expose:
   ```bash
   sudo /opt/mini-soc-agent/install-agent.sh --reconfigure --mode enforce --ufw --allow-port 80/tcp --allow-port 443/tcp
   ```
4. Unblock a mistake: `sudo fail2ban-client unban <IP>` (or `unban --all`).

Always keep your **provider's console** (or KVM/iLO for physical machines) at hand in case you lock yourself out.

### Bounded automated response (optional, off by default)

`install-agent.sh --response observe` installs `mini-soc-responder`: on a reverse shell (needs `--auditd`) it **logs** that it
would block the destination IP and lock the user's session; on several kinds of severe signal at once it logs that it would
isolate the host. Watch the *Phản ứng tự động - chỉ quan sát* findings for a few weeks before switching to
`--reconfigure --response enforce`. The exclusion list (IPs in `/etc/mini-soc/admin-ips`, the manager, localhost, root and
admins), automatic-undo TTLs and rate limits live in `/etc/mini-soc/response.conf`. Undo every block/lock at once:
`sudo systemctl stop mini-soc-responder`. Details: [README section 6.8](../README.md).

### Decoy files and decoy accounts (optional, off by default)

`install-agent.sh --decoys` creates 3 decoy files (`/root/.aws/credentials`, `/var/www/html/.env.backup` if there is a web
root, `/var/backups/db-root.cnf`) and 2 decoy accounts that cannot log in (`svc-deploy`, `backup-adm`), runs the
`mini-soc-decoy` service, makes FIM ignore the decoys and (with `--auditd`) adds a `key=decoy` audit rule. Reading a decoy
file: high alert; trying a decoy account: critical. **Before enabling it**, check your backup jobs: backing up a whole
directory that holds a decoy will alert; exclude the decoy from the backup or move it with `DECOY_FILES` in
`/etc/mini-soc/decoy.conf`. Remove: `--reconfigure --no-decoys`. Details: [README section 6.9](../README.md).

## 9. What is monitored on each server

| Source | Detects (examples seen during testing) |
|---|---|
| `/var/log/auth.log` | Failed SSH/sudo, successful logins, password changes |
| Apache / nginx logs (if present) | Scanner user-agents (sqlmap, Nikto), SQL injection strings, path traversal |
| Fail2Ban (`fail2ban.log`, `fail2ban/fail2ban.json`) | IP over threshold (`would_ban`), IP blocked (`ban`) |
| YARA watcher | EICAR, PHP webshells, one-line reverse shells in `/tmp`, `/var/tmp`, `/dev/shm`, `/var/www` |
| Real-time FIM | All of `/etc` (sudoers, passwd/group, PAM, SSH config, cron, systemd units, `/etc/ld.so.preload`, `/etc/profile.d`, Fail2Ban/UFW/YARA config...), `/usr/lib/systemd/system`, `/var/spool/cron`, shell start-up files (`~/.bashrc`, `~/.profile`...) and `authorized_keys` of every user under `/home` and `/root` (including users created later), `/tmp`, `/var/tmp`, `/dev/shm`, web root. High-level rules for authorized_keys, shell start-up / cron / systemd and sudoers changes |
| Scheduled FIM (12 h) | `/usr/bin`, `/usr/sbin`, `/bin`, `/sbin`, `/boot`, `/usr/local/bin`, `/usr/local/sbin` |
| Built into Wazuh | Package/port/process inventory, vulnerabilities (CVE), SCA, rootcheck, hash IOCs |
| auditd (`--auditd`) | Every executed command (execve), shells/python/perl/nc opening network connections (fileless reverse shells), sudo/su/pkexec, setuid to root, kernel module loads, changes to cron/systemd/ld.so.preload/sudoers/SSH. Wazuh 5's stock Sigma rules for auditd (*shell started by a web server user*, *netcat executed*...) plus 19 mini-SOC rules (`wazuh/content/mini-soc-auditd.json`): reverse shell from a shell/netcat (high), interpreter connecting out, programs run from temp dirs, direct writes to passwd/shadow/group, ld.so.preload, kernel modules, and command lines such as base64-decode-and-run, reading `/etc/shadow`, wiping logs or history, stopping defences, setuid, new accounts, recursive password hunting, curl/wget upload, openssl encryption |

auditd note: logging every `execve` is chatty on busy servers (frequent cron, CI). Use `--auditd-exec users` there
(logged-in users + the `www-data` web user only). Rule keys (`exec`, `shell_net`, `priv_esc`, `persist_cron`,
`persist_systemd`, `preload`, `ssh_keys`, `identity`...) show up in the event's `rule.name` field for filtering.

Measured on a real Ubuntu 24.04 kernel with the production benchmark ([`benchmark/prod/`](../benchmark/prod/README.md)):
this setup detects 27 of 32 on-host techniques, 75% at medium or above (14/32 and 31% before the auditd rules and
the FIM changes), with the same 4 medium+ false positives on normal admin work.

## 10. Operations

**Daily**: `./scripts/prod/check-agents.sh` – which agents are not `active`, which servers have many alerts.

**Backup** (certificates, passwords, `.env.prod`, enrolled agents, manager configuration):

```bash
sudo ./scripts/prod/backup.sh                     # -> /var/backups/mini-soc/mini-soc-<timestamp>.tar.gz
# daily, root's crontab:
30 2 * * * cd /opt/Security-Operations-Center && ./scripts/prod/backup.sh >> /var/log/mini-soc-backup.log 2>&1
sudo ./scripts/prod/restore.sh /var/backups/mini-soc/mini-soc-....tar.gz   # restore (asks before overwriting)
```

Backups contain passwords and private keys: keep an off-host copy somewhere safe. Alert history in the indexer is not
included; to keep it, use OpenSearch snapshots or back up the `mini-soc-prod_wazuh-indexer-data` volume with the stack stopped.

**Changing or adding a manager address** (new IP, extra DNS name): existing agents keep trusting the new certificate (same CA).

```bash
./scripts/prod/setup-manager.sh --address soc.example.com,10.0.0.5,soc-new.example.com --renew-manager-cert
```

**Upgrading Wazuh**: upgrade the **manager first** (change `WAZUH_VERSION` in `.env.prod`, `docker compose ... pull && up -d`),
then agents (`apt-mark unhold wazuh-agent && apt install wazuh-agent=<version> && apt-mark hold wazuh-agent`).
Agents must never be newer than the manager.

**Removing a server**: on the server `sudo /opt/mini-soc-agent/uninstall-agent.sh` (UFW is left as is so the server is
not opened up), then delete the agent in the dashboard (Agents) and drop its IP from `AGENT_ALLOWED_SOURCES`.

**Enrichment (optional)**: put VirusTotal/OTX keys in `.env.prod` and add `--profile enrich`. The VirusTotal Public API
allows 4 requests/minute, 500/day and no commercial use. For an LLM, prefer a locally hosted model, since alert
content (IPs, users, paths) is sent to it.

**Critical alerts via Telegram/email (optional)**: set `TELEGRAM_BOT_TOKEN` + `TELEGRAM_CHAT_ID` and/or `SMTP_*` + `EMAIL_TO` in `.env.prod`, run with `--profile enrich`, then `docker exec soc-enricher python3 /app/enricher.py --test-notify`. Only critical findings by default, at most 20 messages per hour (see [README section 7](../README.md#7-integrations-virustotal-otx-llm-telegramemail-shuffle--jira)).

## 11. Scaling to many servers

- **Up to roughly 100 servers**: one bigger manager host (table in section 3) is enough. Raise `INDEXER_HEAP_SIZE` (about half of RAM, never above 31g) and watch disk space.
- **Mass rollout**: `deploy-agents.sh --jobs N` runs in parallel; if you already use Ansible, call
  `install-agent.sh --token-stdin` from a playbook the same way the script does.
- **Over 100 servers or fault tolerance**: split the indexer into a multi-node cluster and add manager workers behind a load
  balancer for port 1517. This repo does not automate that yet; follow Wazuh 5's multi-node deployment guide.

## 12. Test results and what is not verified

Run in a simulated setup: the production manager compose plus **two Ubuntu 24.04 servers with systemd** on a separate
Docker network, reaching the manager through the host's address (one by DNS name, one by IP), like VPSes over the Internet.

| Check | Result |
|---|---|
| `deploy-agents.sh` over SSH, 2 servers in parallel, one token each | Both connected, status `active` |
| `selftest.sh` + `check-agents.sh --selftest` | 4/4 PASS on both servers |
| SSH brute force in observe mode | *would_ban* alert, IP **not** blocked |
| Switch to `--mode enforce`, brute force from another IP | IP really blocked (iptables), other IPs still connect; *Fail2Ban - IP bị chặn* alert |
| `--ufw` while nginx listens on 80 and it is not listed | Script refuses to enable UFW; with `--allow-port 80/tcp` it enables it and SSH + web still work |
| sqlmap / Nikto / SQL injection against nginx | *Suspicious user-agents related to recon tools*, *SQL injection strings in URI* |
| Key added to `authorized_keys`, file in `/etc/cron.d`, rogue systemd unit | Matching FIM alerts |
| PHP webshell dropped in the web root | *YARA - webshell PHP trên web server* (critical) |
| `manager-firewall.sh --apply` with one allowed IP | A server not on the list can no longer reach 1517 |
| `backup.sh` → `restore.sh` | Agents keep their enrollment and reconnect |
| `--renew-manager-cert` adding a DNS name | Agents reconnect normally |
| Audit (execve) records written to `audit.log` | Decoded by Wazuh's auditd integration, 4 rules fired: *Shell or interpreter started by a web server user*, *Netcat-like network tool started by a web server user*, *Netcat executed*, *Shell history file read* |
| auditd on a **real kernel** (Ubuntu 24.04.5, kernel 6.18 VM), `install-agent.sh --method bundle --auditd`, 32 on-host techniques | 36 audit rules loaded; 27/32 detected, 75% at medium+ (details and caveats: [`benchmark/prod/`](../benchmark/prod/README.md)) |

**Not verified** (the test environment did not allow it):
- Installing the agent with `--method apt` from `packages.wazuh.com` (unreachable from the test environment; tested with `--method bundle`).
- auditd under real **systemd**: auditd was run on a real kernel, but the test VM had no systemd, so the `systemctl` steps were replaced by a shim (see [`benchmark/prod/`](../benchmark/prod/README.md)).
- Ubuntu 22.04 and 26.04 (only Ubuntu 24.04 was tested).
- UFW on the manager itself and the `mini-soc-docker-user` service on a systemd host (only the `DOCKER-USER` rules were tested).

Try it on **one less important server** before rolling out widely.

## 13. Troubleshooting

| Symptom | Fix |
|---|---|
| `install-agent.sh` says the agent is not connected | `tail -50 /var/ossec/logs/ossec.log` on the server. Check the server reaches `<manager>:1517` (`curl -k https://soc.example.com:1517/` returning 404 means it does), its IP is in `AGENT_ALLOWED_SOURCES`, and the address is in the certificate (`setup-manager.sh` warns if not) |
| Token refused / expired | Tokens are single use and live 1 hour: create a new one with `mint-token.sh` |
| Agent `disconnected` | `systemctl status wazuh-agent` on the server; check outbound firewalls (server or provider) for 1517 |
| Locked yourself out | Use the provider console: `fail2ban-client unban --all`, `ufw disable`; add your IP with `--admin-ip` |
| No SSH alerts | No `/var/log/auth.log` (rsyslog missing): `apt install rsyslog`, then rerun the script with `--reconfigure` |
| auditd rules do not load | `systemctl status auditd`, `auditctl -l`; some container-based VPSes (OpenVZ/LXC) do not support auditing |
| Indexer does not start | `vm.max_map_count`, RAM, free disk; `docker logs wazuh.indexer` |
