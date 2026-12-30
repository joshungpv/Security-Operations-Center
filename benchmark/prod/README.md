**English** | [Tiếng Việt](README.vi.md) · [← Lab benchmark](../README.md)

# Production benchmark: measuring a real Ubuntu host

The lab benchmark (`benchmark/bench.py`) measures the `debian13` container, which has no kernel of its own, so
**auditd cannot run there**. This folder measures the **production setup**: an Ubuntu host with the agent installed by
`agent/ubuntu/install-agent.sh` (with or without `--auditd`), reporting to a manager built from `docker-compose.prod.yml`.

> **Only use it on YOUR TEST machine** (a throwaway VM or VPS with a snapshot), never on a server in service. The
> techniques create a backdoor user, cron jobs, systemd units, SUID files, wipe logs... and are cleaned up afterwards,
> but they are real changes on the measured host. The script requires `--yes-test-server` and refuses a host without
> the mini-SOC agent.

## How it differs from the lab benchmark

| | Lab benchmark | Production benchmark |
|---|---|---|
| Measured host | `debian13` container | Real Ubuntu host (real kernel, auditd available) |
| Techniques | 28 techniques + 12 evasive variants | Only the **on-host** techniques of the same set: 20 + 12 evasive variants (assumes the attacker already has a user / www-data / root shell, Atomic Red Team style) |
| Not run | | Network scans, brute force, web attacks from outside (production has no Suricata); disabling UFW (could lock you out of SSH, see `skip.txt`) |
| Control | `docker exec` | SSH as a dedicated `minisoc-bench` user; root / www-data through 2 sudo wrappers (keeps the SSH session's `auid`, like a real attacker) |
| Findings | Whole lab | Filtered by the test host's agent name |
| "Peak RAM" | Whole lab | Agent processes on the test host (wazuh-*, auditd, fail2ban) |

The other end of the reverse shells and the HTTP server holding the test sample (EICAR) run on the machine running the script (the manager).

## Results (Ubuntu 24.04, real kernel)

Three runs on the same host with the same technique set (`catalogue 8d666012cdd1`); result files are in `benchmark/reference/prod-*.json`:

| Metric | Before the fixes (main `89d47ea`) + auditd | After the fixes + auditd | After the fixes, no auditd |
|---|---|---|---|
| Technique coverage | 14/32 (43.8%) | **27/32 (84.4%)** | 15/32 (46.9%) |
| Detected at medium+ | 31.2% | **75.0%** | 40.6% |
| Correct ATT&CK tag | 12.5% | 56.2% | 25.0% |
| Median / p90 latency | 5.2 s / 7.4 s | 6.2 s / 9.8 s | 4.3 s / 7.8 s |
| False positives medium+ / total (benign activity) | 4 / 15 | 4 / 15 | 1 / 11 |
| Peak agent RAM (wazuh-* + auditd + fail2ban) | 120 MB | 117 MB | 112 MB |
| `audit.log` written | ~1.9 MB/min | ~1.9 MB/min | 0 |
| Events ingested per run | 46,623 | 51,958 | 1,052 |

Without auditd, the FIM fixes alone already match main + auditd (15 vs 14 techniques): auditd plus the new rules adds 12
techniques (reverse shell, base64 payload, reading shadow, stopping Fail2Ban, wiping logs and history, exfiltration...), at the
cost of ~50x more events in the indexer and 3 medium+ false positives from Wazuh's stock auditd Sigma rules.

Main set (20 techniques) after the fixes + auditd: 19/20; the only miss is DNS tunnelling (needs a network IDS, which
production does not have). Evasive set (12 variants, never used to write rules): 8/12. Misses: reading shadow as
`cd /etc; head shadow`, wiping logs with a `: > file` redirect, decoding with Python, `kill` of Fail2Ban by PID. That is
the limit of command-line rules; deliberately not patched by looking at the evasive set.

The 4 medium+ false positives all come from stock Wazuh rules firing on normal admin work: *Archive created via tar*
(web root backup, twice), *Process discovery via ps* (`ps aux`), and FIM on `index.html` in the web root (a deploy).

### What was fixed (bugs found by measuring on a real host)

1. **auditd events barely became alerts.** auditd recorded everything (execve, reverse shell `connect`, passwd edits...),
   but Wazuh's stock Sigma rules caught only a few cases. Added `wazuh/content/mini-soc-auditd.json`: 19 rules (shell /
   netcat reverse shell, interpreter connecting out, running files from temp dirs, direct writes to passwd/shadow/group,
   ld.so.preload, kernel modules, and 13 command-line patterns shared with the lab's execmon). `content-init.py` loads
   them as the `mini-soc-auditd` detector.
2. **Per-file FIM stopped working after the first edit.** The old config watched `/etc/passwd`, `/etc/crontab`,
   `/etc/sudoers`... one file at a time; `useradd`, `sed -i` and editors replace the file, inotify loses it, and later
   edits raise nothing (seen: appending to `/etc/passwd` and `/etc/crontab` produced no FIM event). It now watches all
   of `/etc` in real time (as the lab does).
3. **`~/.bashrc` was not watched**, nor the `authorized_keys` of users created **after** the agent install. Shell start-up
   files and `authorized_keys` under `/home/*/` and `/root` are now watched (limited depth).
4. **FIM noise** from the agent's own temp files (`/tmp/hc_*`) and from Docker on every healthcheck (`/tmp/runc-process*`).

## What was tested, what was not

**Run for real:**
- Ubuntu 24.04.5 LTS, kernel 6.18 (Firecracker VM, 4 vCPU, 16 GB RAM). auditd 3.1.2 on the real kernel, all 36 rules of
  `install-agent.sh --auditd` loaded (`--auditd-exec all`), events reaching the indexer through the auditd integration.
- `install-agent.sh --method bundle --auditd` and `--reconfigure`, agent 5.0.0 connected to manager 5.0.0
  (`docker-compose.prod.yml` + `setup-manager.sh` + `mint-token.sh`).

**Different from a real server / not verified:**
- The test host has **no systemd** (PID 1 is not systemd): the script's `systemctl` calls were replaced by a shim that
  starts each unit's `ExecStart` directly, and Fail2Ban used `backend = auto` because there is no journald. The agent,
  auditd and YARA watcher units were not exercised under real systemd in these runs.
- The manager ran **on the same host** being measured, so `audit.log` includes the containers' processes (healthchecks):
  ~1.9 MB/min is higher than a host running only applications. Busy hosts (frequent cron, CI, many containers) should
  use `--auditd-exec users`.
- Temp files of the test tooling on this host were excluded from scoring with `BENCH_EXTRA_NOISE` (not in the repo).
- Not tested: `--method apt` (packages.wazuh.com unreachable from the test environment), Ubuntu 22.04 / 26.04, a
  physical host or a VPS with real Internet traffic, auditd noise on a long-running server.

## Running it

On the manager, from the repo folder (needs `python3`, `ssh`; the test host has the agent and SSH):

```bash
# once: create the minisoc-bench user + a dedicated SSH key on the test host (as root or a sudo user)
python3 benchmark/prod/bench_prod.py --target 10.0.0.21 --agent web-01 --setup --yes-test-server

# measure (~30 min): main + evasive sets by default, then compare
python3 benchmark/prod/bench_prod.py --target 10.0.0.21 --agent web-01 --label web01-auditd --yes-test-server
python3 benchmark/compare.py benchmark/reference/prod-pr-auditd.json benchmark/results/web01-auditd-*.json

# done: clean up traces, remove the benchmark user, wrappers and sudo rule
python3 benchmark/prod/bench_prod.py --target 10.0.0.21 --agent web-01 --teardown --yes-test-server
```

- `--agent` is the agent name on the dashboard (findings of other agents are ignored).
- `--attacker-ip`: the manager's IP as seen from the test host (default: taken from `SSH_CLIENT`). The test host must
  reach the manager's ports 8000, 4444, 4445 and 8001 for the tool transfer / reverse shell / exfiltration techniques.
- `--rescore FILE`: rescore a run while its data is still in the indexer (e.g. after editing `noise-filters.txt`).
- `noise-filters.txt`: findings produced by the benchmark itself (the benchmark user's sudo calls), never counted as detections.

To measure what auditd adds: run once with auditd, then stop it (`auditctl -e 0; systemctl stop auditd`) and run
again with `--label ...-noauditd`.
