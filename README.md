# mini-SOC – Blue Team lab on Docker

**English** | [Tiếng Việt](README.vi.md)

A small SOC lab that runs entirely on **Docker Compose**: the **Wazuh 5.0.0** SIEM/XDR, the **Suricata** IDS,
**YARA**, **Fail2Ban**, **UFW**, a **Debian 13** web server as the target, an **attacker** machine for simulated
attacks, and an integration layer for **VirusTotal / AlienVault OTX / LLM / Shuffle SOAR → Jira Service Management**.

One command to build it, one command to attack it and check that Wazuh detected everything:

```bash
./scripts/setup.sh && docker compose up -d --build   # build the lab
./tests/run-e2e.sh                                   # simulated attacks + alert checks
```

> [!WARNING]
> **Lab use only, never expose it to the Internet.** The lab ships a deliberately vulnerable victim and simulated
> attack scripts. By default every port listens on `127.0.0.1` only, all passwords (including the `victim` account) are
> randomly generated, and the attack scripts refuse any target outside the lab network `172.30.30.0/24`. Don't change
> these defaults on a machine with a public IP, and only attack machines you own.

> **Monitoring real Ubuntu servers?** Use **production mode**: just the Wazuh core on a dedicated manager host,
> with agent + Fail2Ban + YARA (+ auditd) on any number of servers (LAN or VPS), observing first and blocking later.
> Step-by-step self-deployment guide: **[docs/production.md](docs/production.md)**.

---

## Table of contents

1. [Architecture](#1-architecture)
2. [Purpose and limits](#2-purpose-and-limits)
3. [Repository layout](#3-repository-layout)
4. [Quick start](#4-quick-start)
5. [Attack simulation and test results](#5-attack-simulation-and-test-results)
6. [How the components work](#6-how-the-components-work)
7. [Integrations: VirusTotal, OTX, LLM, Telegram/email, Shuffle → Jira](#7-integrations-virustotal-otx-llm-telegramemail-shuffle--jira)
8. [Connecting Windows 11 + Sysmon](#8-connecting-windows-11--sysmon)
9. [Environment variables](#9-environment-variables)
10. [Day-to-day operations](#10-day-to-day-operations)
11. [Troubleshooting](#11-troubleshooting)
12. [References](#12-references)
- [Production mode: monitoring real Ubuntu servers](docs/production.md) (separate guide)

---

## 1. Architecture

```mermaid
flowchart LR
    subgraph HOST["Docker host (Linux)"]
        direction LR
        subgraph LAB["lab-net · 172.30.30.0/24 (attacker ↔ endpoint only)"]
            direction TB
            ATT["🕵️ attacker<br/>172.30.30.100<br/>nmap · hydra · nikto · sqlmap"]

            subgraph DEB["debian13 · agent-net .20 + lab-net .20"]
                direction TB
                APACHE["Apache :80"]
                SSH["OpenSSH :22"]
                UFW["UFW"]
                F2B["Fail2Ban"]
                YARA["YARA watcher"]
                AGENT["Wazuh agent 5.0.0"]
                SURI["Suricata IDS<br/>(shared netns, sniffs all NICs)"]
            end
        end

        subgraph BACK["soc-net backend · 172.30.10.0/24 (SIEM core, isolated from the endpoint)"]
            direction TB
            subgraph WAZUH["SIEM / XDR · Wazuh 5.0.0"]
                direction TB
                MGR["wazuh.manager<br/>soc-net .10 · agent-net .10<br/>:1517 agents · :55000 API"]
                IDX["wazuh.indexer<br/>172.30.10.11<br/>Sigma rules · detectors · findings"]
                DASH["wazuh.dashboard<br/>172.30.10.12 · :443"]
            end

            ENR["soc-enricher<br/>172.30.10.40"]
            SHUF["Shuffle SOAR (optional)<br/>172.30.10.50-53 · :3001"]
        end
    end

    WIN["🪟 Windows 11 VM<br/>Sysmon + Wazuh agent<br/>(DHCP on your network)"]
    ANALYST["👤 Analyst"]
    VT["VirusTotal"]
    OTX["AlienVault OTX"]
    LLM["LLM API"]
    JIRA["Jira Service Management"]

    ATT -- "scan / brute force / web attack / malware drop" --> DEB
    AGENT -- "logs + telemetry (agent-net, HTTPS :1517)" --> MGR
    WIN -- "logs + telemetry (HTTPS :1517 via host IP)" --> MGR
    MGR --> IDX --> DASH
    IDX -- "findings" --> ENR
    ENR -- "hash" --> VT
    ENR -- "IP" --> OTX
    ENR -- "summary" --> LLM
    ENR -- "webhook" --> SHUF
    SHUF -- "Basic auth / API" --> JIRA
    ENR -. "or create ticket directly" .-> JIRA
    ANALYST -- "HTTPS :443" --> DASH
    ANALYST -- "SSH :2222" --> DEB
```

| Component | Container | IP (default) | Port published on host | Role |
|---|---|---|---|---|
| Wazuh manager | `wazuh.manager` | soc-net .10 + agent-net .10 | 1514, 1517, 55000 | Receives agent logs, Engine decodes/normalizes events, Server API |
| Wazuh indexer | `wazuh.indexer` | 172.30.10.11 | – | Stores events, runs Sigma rules (Ruleset Management), creates *findings* |
| Wazuh dashboard | `wazuh.dashboard` | 172.30.10.12 | 443 | Analyst UI |
| Debian 13 target | `debian13` | agent-net .20 + lab-net .20 | 8080→80, 2222→22 | Apache, SSH, UFW, Fail2Ban, YARA, Wazuh agent |
| Suricata IDS | `suricata` | shares the IP of `debian13` | – | Listens directly on the `debian13` interface, writes `eve.json` |
| soc-enricher | `soc-enricher` | 172.30.10.40 | – | Enriches findings (VT/OTX/LLM) and forwards them to Shuffle/Jira |
| Attacker | `attacker` | lab-net .100 | – | Attack simulation tools |
| Shuffle (optional) | `shuffle-*` | 172.30.10.50–53 | 3001, 3443 | SOAR: webhook → Jira workflow |
| Windows 11 | external VM | an IP on your network | – | Sysmon + Wazuh agent, connects to the Docker host's IP |

The lab uses three isolated Docker networks so a compromised endpoint cannot reach the SIEM core:
`soc-net` (backend: indexer, manager, dashboard, soc-enricher), `agent-net` (manager ↔ debian13, agent ports only),
and `lab-net` (attacker ↔ debian13). `debian13` sits on `agent-net` + `lab-net`; the attacker is only on `lab-net`,
so it can reach the target but not the indexer, dashboard or API. Change the subnets with `SOC_NET_PREFIX`,
`SOC_AGENT_NET_PREFIX` and `SOC_LAB_NET_PREFIX` in `.env` (for example if one clashes with an existing network).

Two services run once at startup and then exit: `wazuh.content-init` (turns on the Suricata/iptables integrations and
loads the custom rules into Wazuh 5) and `wazuh.enroll` (creates an enrollment token so `debian13` enrolls its agent
by itself).

---

## 2. Purpose and limits

A small Blue Team lab for **learning, writing and testing detection rules, trying the response flow
(Shuffle → Jira), and demos**. The lab itself is not meant to monitor real systems; for real Ubuntu servers use
[production mode](docs/production.md) (different configuration and defaults).

**Before you run it**
- **Hardware:** Wazuh single-node alone needs at least 4 CPUs, 8 GB RAM and 50 GB of disk; Shuffle needs ≥ 4 GB RAM more.
  ≥ 16 GB RAM and ≥ 100 GB SSD are recommended.
  **Only a 2-4 GB VPS?** Use [lite mode](docs/production.md#lite-mode-for-one-vps-2-4-gb-ram): 512m heap, no dashboard, ~1.9 GB total (no detection lost, only the web UI).
  In testing (indexer heap 2 GB, Shuffle off), all containers used about **4.5 GB RAM** (indexer ~3.2 GB, manager ~0.8 GB,
  dashboard ~0.3 GB); images take about **7.5 GB** of disk, Shuffle adds ~3.2 GB. An indexer heap below 2 GB makes
  Wazuh 5 fail while downloading the IOC feed.
- **Kernel:** set `vm.max_map_count` ≥ 262144 on the host, otherwise the Wazuh indexer won't run properly
  (`scripts/setup.sh` does this for you):
  ```bash
  sudo sysctl -w vm.max_map_count=262144
  echo 'vm.max_map_count=262144' | sudo tee /etc/sysctl.d/99-wazuh.conf
  ```

**Limits**
- **Windows 11 + Sysmon can't run in Docker** on a Linux host; use a VM or a real machine and connect its agent to the
  manager (section 8).
- **Suricata runs in IDS mode.** Inline IPS needs NFQUEUE or AF_PACKET with two NICs, so put it on a separate VM if you
  want to try it.
- **Containers share the host kernel**, so kernel-level monitoring and UFW/Fail2Ban behave differently from a real machine.
- **Wazuh 5.0** changes a lot compared with 4.x: rules/decoders and active response scripts written for 4.x don't work
  as-is; check older tutorials against the 5.x docs (see section 6.1).
- **Single node, no HA, no backups.** `docker compose down -v` deletes all data.
- **Not hardened:** self-signed certificates, generated passwords in `config/`, secrets in `.env` (including the randomly
  generated `VICTIM_PASSWORD` of the `victim` account). The victim is vulnerable on purpose (writable upload folder, SSH
  password login). Don't commit `.env`/`config/`, and don't expose ports to the Internet: lab ports listen on `127.0.0.1`
  by default (`LAB_BIND_ADDRESS`, `AGENT_BIND_ADDRESS`, `API_BIND_ADDRESS`).
- **External services:** the VirusTotal Public API allows 500 requests/day, 4 requests/minute and forbids commercial use.
  LLM enrichment sends alert content to the LLM provider, so don't use it with real logs that hold sensitive data
  (a local LLM such as Ollama works too).

**Lawful use:** only run the attack tools against machines and networks you own or have written permission to test.
Use the EICAR test file instead of real malware.

---

## 3. Repository layout

```text
.
├── docker-compose.yml              # The whole lab
├── docker-compose.prod.yml         # Production mode: Wazuh core only, for the manager host
├── .env.example                    # Sample environment variables (copy to .env)
├── .env.prod.example               # Sample production variables (copy to .env.prod)
├── scripts/
│   ├── setup.sh                    # First-time setup: .env, vm.max_map_count, certificates, passwords
│   ├── gen-certs.sh                # Creates the CA, TLS certificates and passwords (runs in a container)
│   ├── mint-token.sh               # Enrollment token for agents outside Docker (Windows 11, real servers)
│   └── prod/                       # Production: setup-manager, manager-firewall, deploy-agents,
│                                   #   check-agents, backup, restore
├── agent/ubuntu/                   # Install agent + Fail2Ban + YARA (+ auditd) on real Ubuntu servers,
│                                   #   selftest, uninstall, offline bundle builder
├── wazuh/
│   ├── content/
│   │   ├── content-init.py         # Turns on standard integrations + loads custom decoders/rules into Wazuh 5
│   │   └── mini-soc.json           # Decoders + Sigma rules for YARA and Fail2Ban
│   └── enroll/mint-token.sh        # Enrollment token for the debian13 agent
├── endpoints/
│   ├── debian13/                   # Target: Dockerfile, Apache/SSH/Fail2Ban/UFW/YARA config, ossec.conf
│   ├── attacker/                   # Attacker + attacks/01..04 scenarios
│   └── windows11/                  # install-agent.ps1, simulate-attacks.ps1
├── suricata/                       # start.sh + rules/local.rules
├── yara/rules.yar                  # YARA rules (mounted into debian13)
├── integrations/soc-enricher/      # enricher.py: VT / OTX / LLM → Shuffle / Jira
├── soar/docker-compose.shuffle.yml # Shuffle SOAR (optional)
├── benchmark/                      # ATT&CK benchmark: bench.py, compare.py, techniques/, holdout/, benign/
├── tests/
│   ├── run-e2e.sh                  # End-to-end test
│   ├── docker-compose.mock.yml     # Mock VT/OTX/LLM/Shuffle/Jira to test integrations without keys
│   └── mock-services/mock.py
└── docs/
    ├── production.md               # Production mode guide (production.vi.md: Vietnamese)
    └── images/                     # Screenshots of the results
```

---

## 4. Quick start

Requirements: Linux (or WSL2), Docker Engine ≥ 24 and Docker Compose v2, `sudo` to set `vm.max_map_count`.

```bash
git clone https://github.com/joshungpv/Security-Operations-Center.git
cd Security-Operations-Center

# 1) Prepare: create .env (with a random password for the victim account), TLS certificates and passwords in config/
#    (with a Windows agent, set WAZUH_MANAGER_PUBLIC_ADDRESS in .env to this machine's IP BEFORE running it)
./scripts/setup.sh

# 2) Build the lab (the first run pulls ~7.5 GB of images and builds 2 images, a few minutes)
docker compose up -d --build

# 3) Wait until every service is healthy (about 3–4 minutes)
docker compose ps
```

After `debian13` is healthy, wait another 1–2 minutes for the manager to load the custom rules (YARA, Fail2Ban) from
the indexer (the manager log shows `Successfully synchronized space 'custom'`). `tests/run-e2e.sh` waits for this by itself.

Open **https://localhost** on the Docker host itself, accept the self-signed certificate and log in. Ports listen on
`127.0.0.1` only; to reach the dashboard from another LAN machine set `LAB_BIND_ADDRESS=<host LAN IP>` in `.env` (never
`0.0.0.0` on a machine with a public IP), or use an SSH tunnel `ssh -L 8443:127.0.0.1:443 <host>`.

- User: `admin`
- Password: `grep '^WAZUH_INDEXER_ADMIN_PASSWORD=' config/credentials/indexer.env | cut -d= -f2-`

Check that the agent is connected:

```bash
docker compose logs enroll content-init      # token + detection content loaded
docker compose exec debian13 /var/ossec/bin/wazuh-control status
```

Turn on Shuffle SOAR as well:

```bash
docker compose -f docker-compose.yml -f soar/docker-compose.shuffle.yml up -d
# UI: http://localhost:3001
```

---

## 5. Attack simulation and test results

The scenarios in `endpoints/attacker/attacks/` follow the kill chain:

| Step | Script | Action | Defensive response |
|---|---|---|---|
| 1 | `01-recon.sh` | `nmap -sS` + `-sV --script http-title` | Suricata: *Nmap SYN scan*, *port scan*; Apache Sigma: *Nmap Scripting Engine UA* |
| 2 | `02-web-scan.sh` | SQLi, path traversal and webshell probe payloads, sqlmap UA, 60 s of Nikto | Apache Sigma: *SQL injection*, *Path traversal*, *recon tool UA*; Fail2Ban `apache-badbots` |
| 3 | `03-malware-drop.sh` | SSH with a leaked password, drops EICAR, a PHP webshell and a reverse shell script | YARA detects + **quarantines automatically** to `/var/quarantine`; Wazuh FIM; VirusTotal hash lookup |
| 4 | `04-ssh-bruteforce.sh` | Hydra SSH brute force | Failed SSH logins → Wazuh; **Fail2Ban bans** the attacker IP with iptables; Suricata *SSH connection burst* |
| 5 | `05-persistence.sh` | Adds the attacker's key to `~/.ssh/authorized_keys` + drops a `/tmp` script | FIM `high` *authorized_keys added/changed* (T1098.004) |
| 6 | `06-reverse-shell.sh` | Fileless `bash` reverse shell back to the attacker | Reverse-shell watcher `critical` (T1059); Suricata *C2 outbound to suspect port* |
| 7 | `07-exfiltration.sh` | Sends `/etc/passwd` out over HTTP + connects to a C2 port | Suricata egress *EXFIL /etc/passwd* + *C2 port* (T1048) |
| 8 | `08-privesc.sh` | sudo attempts, SUID enumeration, tries to edit `/etc/passwd` | Blocked (victim has no sudo / can't write `/etc`); shown as a negative control |
| 9 | `09-web-exploits.sh` | Command injection (`;id`), LFI / PHP wrapper (`php://filter`), Log4Shell (`${jndi:…}`), double-encoded path traversal | Suricata *WEB Command injection / LFI / Log4Shell / Path traversal (encoded)* (T1190, T1059) |

Note: `04-ssh-bruteforce.sh` runs **last** in `run-all.sh`, because its Fail2Ban ban would otherwise block the SSH-based stages 5–8. `run-e2e.sh` also checks network segmentation (the attacker cannot reach the Wazuh core) and reports the fileless reverse-shell process catch as informational — it depends on the 10 s watcher cycle overlapping the short-lived shell, while the shell's outbound C2 connection is always caught.

Run one step or all of them:

```bash
docker compose exec attacker bash /opt/attacks/01-recon.sh
docker compose exec attacker bash /opt/attacks/run-all.sh
```

The scripts only run inside the lab: `common.sh` refuses any `TARGET` that does not resolve to an IP in
`SOC_LAB_NET_PREFIX` (default `172.30.30.0/24`), and the SSH steps read the `victim` password from `VICTIM_PASSWORD` in
`.env`. `benchmark/bench.py` runs the same check before it starts.

Or use the automated test (runs every scenario, waits for the detectors, counts findings):

```bash
./tests/run-e2e.sh
# test the integration layer too, with mock services (no real API keys needed):
docker compose -f docker-compose.yml -f tests/docker-compose.mock.yml up -d
COMPOSE="docker compose -f docker-compose.yml -f tests/docker-compose.mock.yml" ./tests/run-e2e.sh
```

### Actual test results

Run on 29 Dec 2026 on a 4 vCPU, 16 GB RAM machine, Docker 29.10 + Compose v5.8, **from a completely fresh deploy**
(`docker compose down -v`, `setup.sh`, `up -d --build`, then `tests/run-e2e.sh` with the integration mocks). The lab was
ready after about 3 minutes 45 seconds; all 9 checks passed:

| Result | Findings | Check |
|---|---|---|
| PASS | 1 | Apache/Sigma: SQL injection |
| PASS | 107 | Apache/Sigma: attack tool user-agent (Nikto, sqlmap, Nmap NSE) |
| PASS | 1 | FIM: new file in the web root |
| PASS | 1 | Fail2Ban: attacker IP banned (custom rule; the standard *Fail2Ban banned an address* rule fires too) |
| PASS | 12 | SSH: failed logins |
| PASS | 2 | Suricata: SSH brute force |
| PASS | 2 | Suricata: Nmap port scan |
| PASS | 3 | YARA: malicious files (EICAR, reverse shell...) quarantined |
| PASS | 1 | YARA: PHP webshell (critical) |

At the same time, `soc-enricher` (running with `tests/docker-compose.mock.yml`) looked up the YARA file hashes on
VirusTotal and the attacker IP on OTX, asked the LLM for a summary, then sent the Shuffle webhook and created a Jira
ticket for each `high`/`critical` alert.

**What was and wasn't tested**

- The whole flow above ran for real in Docker; only the integration layer was tested against **mock services**
  (`tests/mock-services`), since no real API keys were used. With real keys, just fill in `.env`.
- Shuffle: built and its UI opens; the Webhook → Jira workflow has **not run for real**, because it needs Internet access
  to download the Jira app and a real Jira site.
- Windows 11 + Sysmon: the `endpoints/windows11/*.ps1` scripts were not run on a real Windows machine in this test.
- The test environment couldn't reach the Debian mirrors, so the `debian13` image was built with
  `TARGET_BASE_IMAGE=ubuntu:26.04` (same Dockerfile, same package names). The repo default is still `debian:13`.
- The test environment limits `nofile=20000` and doesn't allow `memlock`, so the indexer ran with a separate override
  file (`discovery.type=single-node`, memory lock off). On your machine, the default compose file uses the same settings
  as wazuh-docker.

### Benchmark: measuring detection by MITRE ATT&CK

`tests/run-e2e.sh` checks that the lab works. `benchmark/` measures **how well** it detects, with numbers, so
architectures (and forks of this repo) can be compared on the same yardstick: 28 Linux ATT&CK techniques in
12 tactics, 4 benign activities to count false positives, one JSON result file per run, and a compare script.

```bash
python3 benchmark/bench.py --label baseline --fresh     # ~40 min, result in benchmark/results/
python3 benchmark/compare.py benchmark/reference/main-75670c4.json benchmark/results/baseline-*.json
```

Reference results (29 Dec 2026, 4 vCPU / 16 GB, files in `benchmark/reference/`). The right-hand column is main
with real-time FIM on the whole of `/etc` and command-line monitoring (snoopy, section 6.7).

| Metric | main `75670c4` | With `/etc` FIM + command-line monitoring |
|---|---|---|
| Main catalogue caught (28 techniques) | 17 (61%) | 26 (93%) |
| Caught at medium or above | 54% | 89% |
| Finding carries the right ATT&CK ID | 29% | 68% |
| Evasion variants caught (`holdout/`, 12) | 4 (33%) | 7 (58%) |
| False positives from benign activity (medium+ / total) | 2 / 13 | 2 / 13 |
| Findings the monitoring stack raises about itself | 56 | 0 |
| Events indexed per run | 1,743 | about 4,300 |
| Peak RAM of the whole lab | 5.3 GB | 5.3–5.8 GB (varies between runs) |

Details, metrics and the workflow for forks: [benchmark/README.md](benchmark/README.md).

**AI agent attacking in the isolated lab:** [`benchmark/ai_attacker.py`](benchmark/ai_attacker.py) lets an agent
(Claude, or a fixed playbook when no API key) play the attacker: each round it reads the previous step's output and
picks the next step from the lab's existing technique menu. **Safety:** the attacker container is lab-net only with
no Internet path, every command still goes through the lab-target guard; the "brain" (LLM calls) runs on the host and
the API key never enters the attacker container; the agent only chooses from a fixed menu and never writes new attack
code.

```bash
python3 benchmark/ai_attacker.py --scripted --response enforce     # fixed playbook, no API key needed
AI_ATTACKER_MODEL=claude-haiku-5-5 python3 benchmark/ai_attacker.py --response enforce   # let Claude drive
```

One reference run (fixed playbook, responder `enforce`, `benchmark/reference/ai-attacker-enforce.json`):

| Metric | Result |
|---|---|
| Steps the agent ran | 9 (recon → web → malware drop → persistence → reverse shell → exfil → privesc → SSH brute) |
| Detected (a finding in the step's time window) | 9/9 (100%) |
| Findings carrying the matching ATT&CK id | 6/9 (67%) — some Suricata rules carry no id, so this is lower |
| Time to containment (block IP + lock session after the reverse shell) | 7.1s |

To let Claude drive, put `ANTHROPIC_API_KEY` in `.env`; the live-LLM path was not exercised in this build.

**Production on a real Ubuntu host (with auditd):** [benchmark/prod/](benchmark/prod/README.md) measures 32 on-host techniques on a
test host: 27/32 detected, 75% at medium or above (real kernel, real auditd; the test host had no systemd, see the caveats there).

### Screenshots

**Wazuh 5 overview after running the scenarios** – 1 active agent, findings by severity, MITRE ATT&CK:

![Wazuh overview](docs/images/01-overview.png)

**YARA, Fail2Ban (custom rules) and Suricata findings**, with MITRE tactics/techniques:

![Findings YARA Suricata Fail2Ban](docs/images/02-findings-yara-suricata-fail2ban.png)

**All findings (MITRE ATT&CK → Findings)**:

![MITRE findings](docs/images/03-mitre-findings.png)

**Output of `tests/run-e2e.sh`** (labels in Vietnamese):

![E2E result](docs/images/04-e2e-result.png)

---

## 6. How the components work

### 6.1 Wazuh 5.0.0 – what changed from 4.x

The lab uses the official `wazuh/wazuh-manager|indexer|dashboard:5.0.0` images. The changes that affect configuration:

- **Agents enroll with an enrollment token** over port **1517/HTTPS** (no more password enrollment on 1515).
  The `enroll` service calls `POST /agents/enrollment-tokens` on the Server API and hands the token to `debian13`.
- **Rules are Sigma**, stored in the wazuh-indexer **Content Manager** and split into *spaces*: `standard` (from Wazuh CTI,
  read-only) and `draft → test → custom` (your content). There is no `local_rules.xml`/`local_decoder.xml` any more.
- **Detection runs on the indexer**: each integration has a *detector* that runs every 1–2 minutes over `wazuh-events-v5-*`
  and writes **findings** to `wazuh-findings-v5-*` (with `wazuh.rule.title`, `level` and MITRE ATT&CK). Alerts therefore
  show up about 1–2 minutes after the event.
- Some built-in integrations are **off by default** (Suricata, iptables...). `content-init` turns them on through
  `PUT /_plugins/_content_manager/integrations/{id}`, checks them with logtest, and makes sure their detector is running.
- The indexer ships a ruleset snapshot, so it works without Internet access; with Internet access it updates from Wazuh CTI.

The lab's custom content lives in `wazuh/content/mini-soc.json`:

| Type | Name | Purpose |
|---|---|---|
| Integration | `mini-soc` (category `security`) | Groups the lab's decoders + rules |
| Decoder | `decoder/mini-soc-json/0` | Root: only takes `/var/log/yara/*.json` and `/var/log/fail2ban/*.json`, parses JSON |
| Decoder | `decoder/mini-soc-yara/0` | Maps YARA results to standard fields (`file.*`, `rule.name`, `event.*`) |
| Decoder | `decoder/mini-soc-fail2ban/0` | Maps ban/unban events (`source.ip`, `rule.name` = jail) |
| Rule | YARA – file độc hại bị phát hiện và cách ly (malicious file detected and quarantined) | `high`, MITRE T1105 |
| Rule | YARA – webshell PHP trên web server (PHP webshell on the web server) | `critical`, MITRE T1505.003 |
| Rule | Fail2Ban – IP bị chặn do brute force (IP banned for brute force) | `high`, MITRE T1110 |
| Rule | Reverse shell – tiến trình kết nối ngược ra ngoài (reverse shell process) | `critical`, MITRE T1059 |

Rule titles are in Vietnamese, as they appear on the dashboard. Edit the JSON file and run it again with
`docker compose up content-init` (the script is idempotent; to reload from scratch, delete the integration in the
dashboard's *Ruleset* or call `DELETE /_plugins/_content_manager/space/draft`). The custom rules are attached to the
`mini-soc-custom` detector.

**High-severity FIM rules (`wazuh/content/mini-soc-fim.json`).** Wazuh's standard FIM finding for a new/changed file
is only `low`, which is too quiet for a persistence attempt. The standard `wazuh-fim` detector cannot take custom
rules, so `content-init` creates a separate `wazuh-fim` custom integration and a dedicated **`mini-soc-fim`** detector
(over `wazuh-events-v5-system-activity`) for higher-severity FIM rules:

| Type | Name | Purpose |
|---|---|---|
| Rule | Persistence – khóa SSH authorized_keys bị thêm/sửa (SSH authorized_keys added/changed) | `high`, MITRE T1098.004 |
| Rule | Persistence – sửa file khởi động shell/cron/dịch vụ (shell/cron/service startup file changed) | `high`, MITRE T1546.004 / T1053.003 |
| Rule | Privilege escalation – cấu hình sudo bị sửa (sudoers changed) | `high`, MITRE T1548.003 |
| Rule | Persistence – tài khoản/nhóm hệ thống thay đổi (`/etc/passwd`, `shadow`, `group`, `gshadow` changed) | `medium`, MITRE T1136.001 |
| Rule | Defense evasion – cấu hình tường lửa UFW thay đổi (UFW config changed) | `high`, MITRE T1562.004 |
| Rule | Defense evasion – ld.so.preload bị tạo hoặc sửa (`/etc/ld.so.preload` created/changed) | `critical`, MITRE T1574.006 |

A change to any `~/.ssh/authorized_keys` then raises a `high` finding (which also reaches `soc-enricher` → Jira)
alongside the standard `low` "File created". The second rule does the same for common persistence spots: shell startup
files (`~/.bashrc`, `~/.bash_profile`, `~/.profile`, `~/.zshrc`…), `/etc/profile*`, cron (`/etc/cron*`), `/etc/rc.local`
and systemd unit paths. It closes a gap where editing `~/.bashrc` only raised a `medium` "File modified". Realtime FIM on
`/home`, `/root`, the whole of `/etc` and `/var/spool/cron` makes all of these fire within seconds. `/etc` is watched as a
directory on purpose: watching single files such as `/etc/passwd` or `/etc/crontab` stops working after the first time the
file is replaced by a new one, which `useradd`, `sed -i` and most editors do (the benchmark's evasion set showed this).
Add more sensitive-path rules to the same file.

Test a log line against the rules with logtest:

```bash
PASS=$(grep ADMIN config/credentials/indexer.env | cut -d= -f2-)
docker compose exec wazuh.indexer curl -sk -u "admin:$PASS" -H 'Content-Type: application/json' \
  -X POST https://localhost:9200/_plugins/_content_manager/logtest/normalization -d '{
  "space":"custom","queue":49,"location":"/var/log/yara/yara.json",
  "event":"{\"program\":\"yara\",\"host\":\"debian13\",\"yara\":{\"rules\":\"EICAR_Test_File\",\"file\":\"/tmp/x\",\"sha256\":\"abc\",\"md5\":\"def\",\"size\":68,\"action\":\"quarantined\"}}"}'
```

### 6.2 The `debian13` target

- Built from `debian:13`; the Wazuh 5.0.0 agent is **copied from the official `wazuh/wazuh-agent:5.0.0` image**, so the
  build doesn't need Wazuh's apt repository.
- Services: Apache (`/var/www/html`, with an `uploads/` folder that is writable on purpose), OpenSSH (a `victim` account
  with password login for the simulation; the password comes from `VICTIM_PASSWORD`, never baked into the image), rsyslog, UFW (deny incoming, only 22/80 open), Fail2Ban, the YARA watcher.
- The agent collects `auth.log`, Apache logs, `fail2ban.log` + `fail2ban/fail2ban.json`, `suricata/eve.json`,
  `yara/yara.json`, real-time FIM on `/var/www/html`, the whole of `/etc` (cron, systemd, sudoers, accounts, firewall),
  `/var/spool/cron`, `/home`, `/root` (catches SSH `authorized_keys` persistence) and `/tmp`, `/var/tmp`, `/dev/shm`
  (dropped payloads; the Wazuh agent's own `/tmp/hc_*` temp files are ignored, they caused 56–153 false findings per run), plus
  every executed command (execmon, see 6.7), syscollector, SCA and rootcheck. Configuration is in `endpoints/debian13/wazuh/ossec.conf`.
- `endpoints/debian13/rootfs/` holds the configuration copied into the image (Fail2Ban jails + `wazuh-json` action,
  YARA watcher, entrypoint).

### 6.3 Suricata

- The `suricata` container uses `network_mode: service:debian13`, so it sees exactly the traffic in and out of the target
  (like Suricata installed on the host). It runs as an AF_PACKET IDS and, by default, sniffs **all** of the endpoint's
  network interfaces (debian13 is on `agent-net` + `lab-net`), so attack traffic is caught whichever NIC it arrives on;
  pin one with `SURICATA_IFACE`.
- Local rules in `suricata/rules/local.rules` (sid 9000001+): Nmap SYN scan, port scan, Nikto/sqlmap/NSE user-agents,
  SQLi, path traversal, webshell, EICAR over HTTP, SSH connection burst.
- Egress / exfiltration rules (sid 9000031+): `/etc/passwd` or `/etc/shadow` contents sent out over HTTP, possible DNS
  tunnelling (over-long query labels), and outbound connections to suspect C2 ports (4444, 1337, 9001…). These watch
  `$HOME_NET -> any` so they fire on data leaving the endpoint (MITRE T1048 / T1041).
- Web application-attack rules (sid 9000035+): command injection (a shell metacharacter `;` `|` `` ` `` or `$()` followed
  by a command in the URI — the old rule only matched `cmd=` style parameter names), LFI / PHP wrappers (`php://`,
  `data://`, `phar://`…), Log4Shell `${jndi:…}` lookups in request headers, and double-encoded / overlong path traversal
  (`%252e%252e`, `%c0%ae`) that slips past the single-decode traversal rule (MITRE T1190, T1059).
- Set `SURICATA_UPDATE=yes` to also download the ET Open ruleset with `suricata-update` (needs Internet access).
- `eve.json` only keeps `alert, http, ssh, fileinfo, anomaly, drop` so Wazuh isn't flooded; Wazuh decodes it with the
  standard `suricata` integration.

### 6.4 YARA

`yara-watch.sh` uses `inotifywait` to watch `/var/www/html/uploads`, `/tmp` and `/home`. A new file that matches a rule in
`yara/rules.yar` (EICAR, PHP webshell, reverse shell) is written as one JSON line to `/var/log/yara/yara.json` and
**moved to `/var/quarantine`** (turn this off with `YARA_QUARANTINE=false`). To add rules, edit `yara/rules.yar` and run
`docker compose restart debian13`.

Besides the literal `PHP_Webshell_Generic` rule, `PHP_Webshell_Obfuscated` catches **disguised** webshells that the literal
rule misses: a function name built with `chr()` concatenation, a variable function called on HTTP input (`$f($_GET[...])`),
`call_user_func` on HTTP input, `preg_replace` with the `/e` flag, nested decode-then-execute, and variable-variables. Its
name contains `Webshell`, so a match still raises the **critical** *YARA – webshell PHP trên web server* finding. (This closes
a gap where an attacker who merely obfuscated the payload bypassed the content rule and only triggered a low FIM alert.)

Both webshell rules anchor on `<?php` **or** `<?=` (the always-enabled short-echo tag), so `<?= system($_GET[0]) ?>` is
caught like a classic `<?php` shell; a normal template such as `<?= $title ?>` does not match, because the exec pattern must
also be present.

### 6.5 Fail2Ban and UFW

- Jails: `sshd`, `apache-auth`, `apache-badbots`, `apache-noscript`; `maxretry=5`, `bantime=10m`, `polling` backend.
- On a ban: blocks with iptables **and** writes JSON through the `wazuh-json` action → the *Fail2Ban – IP bị chặn do
  brute force* rule. (Wazuh 5 also has a standard *Fail2Ban banned an address* rule that reads `fail2ban.log`.)
- Unban: `docker compose exec debian13 fail2ban-client unban --all`.
- UFW is turned on at startup (needs `NET_ADMIN`, already granted). Turn it off with `ENABLE_UFW=false`.

### 6.6 Reverse shell detection (fileless)

YARA and FIM are file-based, so a reverse shell run entirely in memory (e.g. `bash -i >& /dev/tcp/host/port 0>&1`
or `nc host port -e /bin/sh`) leaves nothing on disk and slips past them. `revshell-watch.sh` polls `/proc` every
`REVSHELL_INTERVAL` seconds (default 10) for interpreter processes (`bash`, `sh`, `python`, `nc`, `socat`…) whose
stdin/stdout/stderr is a **socket** with an established outbound connection — the signature of a reverse shell —
and writes one JSON line to `/var/log/revshell/revshell.json`. The Wazuh agent reads it; the custom rule
*Reverse shell – tiến trình kết nối ngược ra ngoài* raises a `critical` finding (MITRE T1059) with the process and
the destination IP/port.

> In Docker, Linux `auditd` can't monitor `execve` (no host audit subsystem, no `CAP_AUDIT_CONTROL`), so this
> `/proc` watcher is the container-friendly approach. On real Ubuntu servers, use the auditd ruleset shipped with
> production mode (`agent/ubuntu/files/auditd-mini-soc.rules.tpl`, see `docs/production.md`) for execve-level coverage.

### 6.7 Command-line monitoring (execmon)

Many post-exploitation steps leave no file and no network trace: reading `/etc/shadow`, `base64 -d` payloads, stopping
Fail2Ban, `ufw disable`, wiping logs or shell history, setting the SUID bit, `grep -r password`, sending files out with
`curl --data-binary @…`, encrypting files with `openssl enc`. `debian13` therefore records **every command that is
executed**: [snoopy](https://github.com/a2o/snoopy) is loaded through `/etc/ld.so.preload`, logs each `execve` to syslog,
rsyslog writes it to `/var/log/snoopy.log` (`/etc/rsyslog.d/30-snoopy.conf`), and `execmon.py` turns each line into JSON in
`/var/log/execmon/exec.json` (Docker healthcheck and Wazuh agent commands are skipped). The custom decoder maps it to
`process.command_line`, `process.executable`, `user.name`, and 13 Sigma rules named *Lệnh - …* raise findings with the
right ATT&CK ID (T1059.004, T1140, T1003.008, T1070.002, T1070.003, T1562.001, T1562.004, T1548.001, T1136.001,
T1552.001, T1048.003, T1486, T1105).

Measured with `benchmark/` (main catalogue, together with the real-time `/etc` FIM): 26 of 28 techniques caught instead
of 17, no extra false positives from the benign activity, the same RAM; the number of events indexed per run grows about
2.5×. Limits, also measured (`benchmark/holdout/`): rules match the command line, so shell built-ins and redirections
(`: > /var/log/auth.log`, `unset HISTFILE`), Python one-liners and statically linked binaries are not seen, and anyone with
root can remove `/etc/ld.so.preload`.

> snoopy is the container-friendly choice for the lab. On real servers prefer kernel-level `execve` auditing with
> auditd (production mode ships `agent/ubuntu/files/auditd-mini-soc.rules.tpl`), which a user-space preload cannot
> hide from.

### 6.8 Bounded automated response (mini-soc-responder)

`agent/ubuntu/files/mini-soc-responder.py` runs on the monitored host itself (lab: `debian13`; real servers: installed with
`install-agent.sh --response`). It reads high-confidence signals **written on that host** and acts within seconds,
without waiting for the manager:

| Signal | Source | Action |
|---|---|---|
| Reverse shell (shell/netcat/python with an outbound socket) | `revshell-watch.sh` (lab), auditd `key=shell_net` (servers with `--auditd`) | **Block** the destination IP (in + out) and **lock the session** of the user running it (kill its processes, expire the account: also blocks SSH key logins) |
| Webshell / malware | YARA watcher | Recorded for correlation |
| Decoy file / decoy account (section 6.9) | `mini-soc-decoy`, auditd `key=decoy` | Decoy-account attempt: **block** the source IP. Decoy-file read: **lock** the user's session if auditd knows for sure who read it |
| ≥ 2 different kinds of severe signal within 10 minutes | | **Isolate the host**: keep only localhost, the Wazuh manager and admin IPs |

Guardrails are always on:

- **Exclusion list**: IPs in `/etc/mini-soc/admin-ips` (install-agent.sh adds the installing SSH session's IP and every
  `--admin-ip`), `EXCLUDE_IPS`, the manager, localhost, the host's own IPs; `root`, system accounts and admins
  (`sudo`/`admin`/`wheel` groups, unless `LOCK_ADMINS=yes`) are never locked.
- **Automatic undo** after a TTL (defaults: block 15 min, lock 15 min, isolate 10 min), even across responder restarts;
  `systemctl stop mini-soc-responder` or `mini-soc-responder --revert-all` removes everything at once.
- **Rate limits**: at most `MAX_ACTIONS_PER_HOUR` (10) actions per hour, at most `MAX_ISOLATE_PER_DAY` (1) isolation per day.
- **Every decision is logged** (done, observe only, skipped with the reason, undone, failed) to `/var/log/mini-soc/response.json`;
  Wazuh turns them into *Phản ứng tự động - …* findings (isolate: critical; block / lock: high), so Telegram/email get them too.
- **Modes**: `off` | `observe` (log what it would do) | `enforce`. The lab defaults to `observe` (`LAB_RESPONSE_MODE` in
  `.env`) so later attack scenarios are not cut off; real servers default to `off`.

```bash
docker compose exec debian13 python3 /usr/local/sbin/mini-soc-responder --status       # what is blocked/locked now
docker compose exec debian13 python3 /usr/local/sbin/mini-soc-responder --revert-all   # undo everything now
# try one action (still goes through exclusions + limits):
docker compose exec -e MINISOC_MODE=enforce debian13 python3 /usr/local/sbin/mini-soc-responder --test block_ip 172.30.30.100 --ttl 60
```

`tests/run-e2e.sh` has a dedicated stage: switch to `enforce` with a 45 s TTL, run a reverse shell, check that the attacker
IP is blocked and victim locked, that the manager IP is excluded, that everything is undone after the TTL, that isolation cuts
the attacker but keeps the path to the manager, then put the responder back in its previous mode.

> Limits: the signals are what that host sees by itself; a reverse shell over a legitimate service port or through a relay in
> the exclusion list is not blocked. IP blocking does little against attackers rotating IPs. Session locking relies on PAM
> (`usermod --expiredate`), so services that bypass PAM may still let someone in.

### 6.9 Decoy files and decoy accounts (mini-soc-decoy)

`agent/ubuntu/files/mini-soc-decoy.py` plants a few things **no legitimate user needs to touch** and watches them. Every touch
is therefore an alert with few false positives, and it does not depend on how the attacker writes the command (`cat`,
`grep -r`, `tar`, a Python script, a web download… all hit the same file):

| Decoy | Default | Alert |
|---|---|---|
| Decoy files | `/root/.aws/credentials`, `<web root>/.env.backup`, `/var/backups/db-root.cnf` (fake AWS key / DB password with a unique canary marker) | *Mồi - file mồi bị mở hoặc đọc* (high) |
| Decoy accounts | `svc-deploy`, `backup-adm`: expired, password locked, `nologin` shell, so **real logins are impossible** | *Mồi - đăng nhập bằng tài khoản mồi* (critical) |

The decoy files point at the decoy accounts: an attacker who tries the "found password" reveals themselves and their source IP.
The script never overwrites an existing file; `--remove` removes exactly what it created.

- **Watching**: inotify on the decoy files, `auth.log` for the decoy accounts, the Apache/nginx access log for a decoy in the
  web root (gives the downloader's IP). Without auditd the user who read a file is only **guessed** (a process still holding
  the file, or a just-run command naming it); if it can't be guessed it stays empty. With `--auditd`, a
  `-w <decoy> -p rwa -k decoy` rule records the exact user (auid) and program, plus an *auditd - file mồi bị đụng tới* finding.
- **Response** (when the responder is in `enforce`): a decoy-account login attempt **blocks the source IP**; a decoy-file read
  **locks the user's session**, but only when auditd says for sure who read it. A web download of a decoy does **not** block
  the IP automatically (behind a reverse proxy / CDN that IP may be the proxy). Every decoy signal still counts toward the
  isolation correlation.
- **Lab**: `debian13` creates the decoys at start (`LAB_DECOYS=yes` in `.env`); FIM is configured to ignore them.

```bash
docker compose exec debian13 python3 /usr/local/sbin/mini-soc-decoy --list
docker compose exec debian13 tail -f /var/log/mini-soc/decoy.json
```

Measured with the benchmark (`benchmark/reference/decoy-*.json`), the `holdout/` evasion set has 3 ways to hunt for passwords that command-line rules struggle with:

| Evasion technique | Decoys OFF | Decoys ON |
|---|---|---|
| Python script hunting passwords (no keyword in the command line) | missed | **caught (high)** |
| `find -exec cat` collecting config files | caught | caught |
| SSH with a service account found in a file | missed | **caught (critical)** |
| **Total** | **1/3** | **3/3** |

The decoys catch the two cases command-line monitoring misses, because the signal is touching the decoy, not the wording of the command.

`tests/run-e2e.sh` has a dedicated stage: user victim runs `grep -ri password /var/backups`, the attacker downloads
`/.env.backup` over the web and tries SSH as `svc-deploy`. It checks that the victim user and the attacker IP are recorded,
that the responder proposes blocking the attacker IP, and that both decoy findings reach the indexer.

> Known false positive: **backing up a whole directory** that holds a decoy (e.g. `tar` of the web root, rsync of `/root`)
> also reads it. On servers with a backup job, exclude the decoy from the backup (`tar --exclude=.env.backup`) or move the
> decoys with `DECOY_FILES` in `/etc/mini-soc/decoy.conf`. Listing commands (`ls`, `find -name`) do not open files and do not
> alert. An attacker who knows about the decoys can avoid them; decoys are an extra detection layer, not a replacement.

---

## 7. Integrations: VirusTotal, OTX, LLM, Telegram/email, Shuffle → Jira

`soc-enricher` (`integrations/soc-enricher/enricher.py`, Python standard library only) reads new findings from
`wazuh-findings-v5-*` at level ≥ `MIN_LEVEL`, groups duplicates within `DEDUP_WINDOW_MINUTES`, then:

| Step | Turned on by | What it does |
|---|---|---|
| AlienVault OTX | `OTX_API_KEY` | Looks up the reputation of `source.ip` (skips private IPs unless `OTX_CHECK_PRIVATE_IPS=true`) |
| VirusTotal | `VIRUSTOTAL_API_KEY` | Looks up `file.hash.sha256` (YARA/FIM findings), limits itself to 4 requests/minute, with a cache |
| LLM | `LLM_PROVIDER` + `LLM_API_KEY` + `LLM_MODEL` | Summarizes the alert: what happened, how severe, the first 2 response steps (language set by `LLM_LANGUAGE`) |
| Store the result | always on | Index `soc-enriched-alerts` on wazuh-indexer (view it in Discover) |
| Shuffle | `SHUFFLE_WEBHOOK_URL` | POSTs the alert JSON to the workflow's webhook |
| Jira directly | `JIRA_DIRECT=true` + `JIRA_*` | Creates an issue through REST API v3 (Basic auth: email + API token) |

With no keys at all, the service still runs and only writes `soc-enriched-alerts`. Put the keys in `.env`, then run
`docker compose up -d soc-enricher`.

**LLM:** `LLM_PROVIDER=openai` works with any OpenAI-compatible API (OpenAI, OpenRouter, vLLM, LM Studio, **Ollama**:
`LLM_BASE_URL=http://<ollama-host>:11434/v1`, `LLM_API_KEY=ollama`). `LLM_PROVIDER=anthropic` calls the Messages API.
Set `LLM_MODEL` to the model name of the provider you use. Set `LLM_LANGUAGE=English` for English summaries
(default: Vietnamese).

### Critical alert notifications via Telegram / email

**Off** by default. Once you fill in a Telegram token and/or an SMTP server in `.env`, `soc-enricher` sends a short
message for every finding at `NOTIFY_MIN_LEVEL` or above (default `critical`): alert name, host, source/destination IP,
file, MITRE IDs, time, VirusTotal detections and the LLM summary when present.

```bash
# .env
TELEGRAM_BOT_TOKEN=123456:ABC...      # create a bot with @BotFather
TELEGRAM_CHAT_ID=-1001234567890       # your chat or the on-call group (groups are usually negative)
SMTP_HOST=smtp.example.com            # email is optional and can be used together with Telegram
SMTP_USER=soc@example.com
SMTP_PASSWORD=...                     # use an app password for Gmail / Microsoft 365
EMAIL_TO=oncall@example.com,lead@example.com

docker compose up -d soc-enricher                                     # production: add --profile enrich
docker compose exec soc-enricher python3 /app/enricher.py --test-notify   # send one test message
```

| Variable | Default | Meaning |
|---|---|---|
| `NOTIFY_MIN_LEVEL` | `critical` | Lowest level sent. Use `high` to get more |
| `NOTIFY_MAX_PER_HOUR` | `20` | Messages per hour; above that, alerts are folded into **one summary message** when there is room, so a noisy attack does not flood your phone |
| `SMTP_SECURITY` | `starttls` | `starttls` (587), `ssl` (465), `none` (internal networks only) |
| `DASHBOARD_URL` | empty | Dashboard link added to each message |
| `TELEGRAM_API_URL` | `https://api.telegram.org` | Only change it to test against the mock service |

The same alert (same rule, host, IP, file) is sent once per `DEDUP_WINDOW_MINUTES`. Messages leave your network:
they contain host names, IPs and file paths. Tested against a mock Telegram Bot API and a mock SMTP server
(`python3 tests/test-notify.py`, and `tests/run-e2e.sh` with `tests/docker-compose.mock.yml`); not yet tested with a real
Telegram bot or mailbox.

### Shuffle → Jira Service Management

1. Turn on Shuffle (section 4), open `http://<host>:3001` and create the admin account.
2. **Workflows → New workflow** `Wazuh → Jira`. Add a **Webhook** trigger, click *Start* and copy the webhook URL.
   In `.env`, set `SHUFFLE_WEBHOOK_URL` to that URL but replace the host with `http://shuffle-backend:5001`
   (soc-enricher calls it from inside the Docker network), then run `docker compose up -d soc-enricher`.
3. Add the **Jira** app (Shuffle downloads apps from Docker Hub/GitHub the first time, so it needs Internet access).
   Authentication: `url` = `https://<site>.atlassian.net`, `username` = your Atlassian email, `password` = an API token
   (create one at id.atlassian.com → Security → API tokens).
4. **Create issue** action: project key (e.g. `SOC`), issue type, summary = `$exec.rule`,
   description = `$exec.description`, labels = `$exec.level`.
5. Run `docker compose exec attacker bash /opt/attacks/03-malware-drop.sh` and watch the workflow's *Executions* tab.

Payload sent to the webhook (shortened):

```json
{
  "rule": "YARA - webshell PHP trên web server", "level": "critical",
  "mitre": {"tactic": ["Persistence"], "technique": ["T1505"]},
  "agent": "debian13", "source_ip": null,
  "file": {"path": "/var/www/html/uploads/shell.php", "sha256": "ac5b09..."},
  "threat_intel": {"virustotal": {"malicious": 61, "link": "https://www.virustotal.com/gui/file/ac5b09..."}},
  "llm_summary": "- ...", "description": "Rule: ...\nAgent: ...\n..."
}
```

---

## 8. Connecting Windows 11 + Sysmon

Windows 11 can't run in Docker on a Linux host, so use a **VM** (KVM/VirtualBox/Hyper-V) or a real machine on the same
network as the Docker host.

1. Before running `setup.sh`, set `WAZUH_MANAGER_PUBLIC_ADDRESS=<Docker host IP>` in `.env` so this IP is in the
   manager's certificate (if you already ran it, delete `config/`, run `setup.sh` again and
   `docker compose up -d --force-recreate`).
2. Let the VM reach the manager: set `AGENT_BIND_ADDRESS` and `API_BIND_ADDRESS` (and `LAB_BIND_ADDRESS` if you run
   `simulate-attacks.ps1`) in `.env` to the host IP on the VM's network, e.g. `192.168.122.1` on the default KVM/libvirt
   network, then `docker compose up -d`. Open ports 1517 and 55000 on the host firewall for the Windows VM.
3. Create a token: `./scripts/mint-token.sh <Docker host IP>`
4. On Windows (PowerShell as Administrator), copy the `endpoints/windows11/` folder over and run:

   ```powershell
   Set-ExecutionPolicy -Scope Process Bypass
   .\install-agent.ps1 -EnrollmentToken "<token>" -AgentMsi "C:\Users\you\Downloads\wazuh-agent-5.0.0-1.msi"
   ```

   The script installs Sysmon (SwiftOnSecurity config), installs the agent with `WAZUH_ENROLLMENT_TOKEN`, and adds the
   `Microsoft-Windows-Sysmon/Operational` and `Microsoft-Windows-PowerShell/Operational` channels. Get the MSI from the
   Wazuh download page or from **Deploy new agent** in the dashboard.
5. Generate safe test events: `.\simulate-attacks.ps1 -LabUrl http://<Docker host IP>:8080/`
   (account discovery, PowerShell `-EncodedCommand`, `certutil` download, scheduled task). The Wazuh 5 `windows-sysmon`,
   `windows-powershell` and `windows-security` integrations are on by default.

---

## 9. Environment variables

See `.env.example` for the full list (comments in Vietnamese). The common ones:

| Variable | Default | Meaning |
|---|---|---|
| `WAZUH_VERSION` | `5.0.0` | Wazuh image tag |
| `INDEXER_HEAP_SIZE` | `2g` | wazuh-indexer heap. Don't go below `2g` (see section 11) |
| `SOC_NET_PREFIX` / `SOC_AGENT_NET_PREFIX` / `SOC_LAB_NET_PREFIX` | `172.30.10` / `172.30.20` / `172.30.30` | Docker subnets: backend / agent / lab |
| `SURICATA_IFACE` | *(all NICs)* | Pin Suricata to one interface instead of sniffing all |
| `WAZUH_MANAGER_PUBLIC_ADDRESS` | auto-detected | IP/DNS that agents outside Docker use to reach the manager |
| `DASHBOARD_PORT` / `TARGET_HTTP_PORT` / `TARGET_SSH_PORT` | `443` / `8080` / `2222` | Published ports |
| `LAB_BIND_ADDRESS` / `AGENT_BIND_ADDRESS` / `API_BIND_ADDRESS` | `127.0.0.1` | Listen address for dashboard + debian13 / agent 1514-1517 / API 55000. Never `0.0.0.0` on a machine with a public IP |
| `VICTIM_PASSWORD` | *(random, from setup.sh)* | SSH password of the `victim` account on debian13, used by the attack scripts |
| `TARGET_BASE_IMAGE` | `debian:13` | Base image of the target |
| `ENABLE_UFW`, `YARA_QUARANTINE` | `true` | Turn on UFW / quarantine YARA matches |
| `SURICATA_UPDATE` | `no` | Download the ET Open ruleset at startup |
| `ENABLE_STANDARD_INTEGRATIONS` | `suricata,iptables` | Standard Wazuh 5 integrations to turn on |
| `MIN_LEVEL` | `high` | Minimum finding level soc-enricher handles |
| `VIRUSTOTAL_API_KEY`, `OTX_API_KEY` | empty | Turn on threat intel lookups |
| `LLM_PROVIDER`, `LLM_API_KEY`, `LLM_BASE_URL`, `LLM_MODEL`, `LLM_LANGUAGE` | empty / `Vietnamese` | Turn on LLM summaries |
| `SHUFFLE_WEBHOOK_URL` | empty | Send alerts to Shuffle |
| `JIRA_DIRECT`, `JIRA_URL`, `JIRA_EMAIL`, `JIRA_API_TOKEN`, `JIRA_PROJECT_KEY` | `false` / empty | Create Jira tickets directly |
| `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`, `SMTP_*`, `EMAIL_TO`, `NOTIFY_MIN_LEVEL` | empty / `critical` | Send critical alerts via Telegram / email (section 7) |

---

## 10. Day-to-day operations

```bash
docker compose ps                          # status
docker compose logs -f wazuh.manager       # manager log
docker compose logs -f soc-enricher        # enriched / forwarded alerts
docker compose exec debian13 tail -f /var/log/suricata/fast.log
docker compose exec debian13 fail2ban-client status sshd
docker compose stop                        # stop, keep data
docker compose down                        # remove containers, keep volumes
docker compose down -v && rm -rf config/   # wipe everything (data + certificates + passwords)
```

- **Change passwords** after the first start: use `password-tool.sh` in the indexer container as described in the
  Wazuh 5 docs (editing the files in `config/credentials/` after the first start has no effect).
- **Quick findings query** (no dashboard needed):
  ```bash
  PASS=$(grep ADMIN config/credentials/indexer.env | cut -d= -f2-)
  docker compose exec wazuh.indexer curl -sk -u "admin:$PASS" -H 'Content-Type: application/json' \
    "https://localhost:9200/wazuh-findings-v5-*/_search?size=0" \
    -d '{"aggs":{"r":{"terms":{"field":"wazuh.rule.title","size":20}}}}'
  ```

---

## 11. Troubleshooting

| Symptom | Fix |
|---|---|
| `wazuh.indexer` keeps restarting, log says `max virtual memory areas vm.max_map_count` | `sudo sysctl -w vm.max_map_count=262144` |
| Log says `max file descriptors [...] too low` | The Docker daemon has a low `nofile` limit; raise `LimitNOFILE` for the docker service (systemd) |
| `bind source path does not exist: ./config/...` | `./scripts/setup.sh` hasn't been run |
| `Pool overlaps with other one on this address space` | a lab subnet clashes with another network → change `SOC_NET_PREFIX`, `SOC_AGENT_NET_PREFIX` or `SOC_LAB_NET_PREFIX` |
| `content-init` exits with an error | `docker compose logs content-init`; run `docker compose up content-init` again (idempotent) |
| No Suricata alerts | Check that `docker compose logs content-init` shows *integration 'suricata' đã bật, Engine decode được, detector đang chạy* (enabled, decoded, detector running) |
| Windows agent fails with `no alternative certificate subject name matches target` | The host IP isn't in the certificate → section 8 step 1 |
| Manager log shows `circuit_breaking_exception: [parent] Data too large`, events/findings missing | Indexer heap too small: set `INDEXER_HEAP_SIZE=2g` or more, then `docker compose up -d wazuh.indexer` |
| Alerts show up late | Normal: Wazuh 5 detectors run every 1–2 minutes |
| The attacker is blocked and the scenarios stop | `docker compose exec debian13 fail2ban-client unban --all` |

---

## 12. References

[Wazuh Docker deployment](https://documentation.wazuh.com/current/docker/wazuh-container.html) ·
[Wazuh 5.0.0 release notes](https://documentation.wazuh.com/current/release-notes/release-5-0-0.html) ·
[wazuh-docker](https://github.com/wazuh/wazuh-docker) ·
[Wazuh indexer Content Manager API](https://github.com/wazuh/wazuh-indexer-plugins/tree/main/docs/ref/modules/content-manager) ·
[Suricata IPS/inline](https://docs.suricata.io/en/latest/setting-up-ipsinline-for-linux.html) ·
[YARA](https://virustotal.github.io/yara/) ·
[Fail2Ban](https://github.com/fail2ban/fail2ban) ·
[Shuffle install guide](https://github.com/frikky/shuffle/blob/master/.github/install-guide.md) ·
[VirusTotal Public vs Premium API](https://docs.virustotal.com/reference/public-vs-premium-api) ·
[AlienVault OTX API](https://otx.alienvault.com/api) ·
[Jira Cloud REST API – create issue](https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-issues/#api-rest-api-3-issue-post) ·
[Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon) ·
[SwiftOnSecurity sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config)
