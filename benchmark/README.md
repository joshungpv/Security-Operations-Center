**English** | [Tiếng Việt](README.vi.md)

# mini-SOC benchmark: a shared yardstick for comparing architectures

This folder measures the mini-SOC lab with numbers, so every fork can be compared on the same yardstick:
same attack techniques, same benign activity, same scoring, same result file format.

> **Lab only.** Every technique targets only the lab's `debian13` container. Never point the
> benchmark at a real machine. Lab results tell you which configuration detects better; they do not
> replace testing on real hosts (real kernel, auditd, Windows + Sysmon).

> Production servers (real kernel, auditd): see [`prod/`](prod/README.md), which runs the on-host techniques of this
> catalogue over SSH against a test Ubuntu host with the mini-SOC agent installed.

## What it measures

| Metric | Meaning | Better when |
|---|---|---|
| Technique coverage (%) | ATT&CK techniques that produced at least one finding (level low or above) | higher |
| Detected at medium+ (%) | Techniques with a finding severe enough for an analyst to notice | higher |
| Correct ATT&CK tag (%) | A finding carries the technique's ID (or its parent) | higher |
| Median / p90 latency (s) | From the start of the action to the finding landing in the indexer | lower |
| False positives medium+ / total | Findings raised by benign activity only (browsing, admin SSH, deploy, file edits) | lower |
| Idle noise | Findings while the lab does nothing | lower |
| Total findings, events | Analyst workload, indexer load | lower |
| Peak RAM, index size, startup time | Running cost | lower |

Each technique runs, then the harness waits `--settle` seconds (default 50) before the next one.
Findings are attributed to a technique by event time (`event.start`, falling back to `@timestamp`).

## The catalogue

- `techniques/`: 28 Linux techniques mapped to MITRE ATT&CK, run in file-name order (SSH brute force runs last
  because Fail2Ban bans the attacker). Executors: `attacker` (from the attacker container),
  `victim-user` / `victim-www` / `victim-root` (run locally on the victim, Atomic Red Team style, assuming the
  attacker already has that level of access).
- `holdout/`: 15 **evasion variants** of the same techniques done another way (Python reverse shell, shell
  redirection instead of `truncate`, `install -m 4755` instead of `chmod`...). Rules must never be written by
  looking at these; run them with `--catalogue holdout` to check whether a rule set generalises or only memorises
  the main catalogue.
- `noise-filters.txt`: findings that the monitoring stack generates about itself (e.g. Wazuh agent temp files in
  `/tmp`). They never count as a detection and are reported separately as `self_noise_findings`.
- `benign/`: 4 benign activities used to count false positives (run before the attacks).
- `catalogue.hash` in the result file is a hash of all scripts: **only compare runs with the same hash**.
  Editing or adding a technique changes the hash, and `compare.py` warns about it.

To add a technique, create `techniques/NN-<id>-<name>.sh` starting with:

```bash
# id: T1053.003-cron
# attack: T1053.003
# tactic: persistence
# name: Short description
# executor: victim-root
commands...
@attacker: command run on the attacker (optional)
```

## Running

You need the lab running (see the main README) and `python3` on the Docker host (standard library only).

```bash
python3 benchmark/bench.py --label baseline --fresh   # down -v, rebuild, also measures startup (~40 min)
python3 benchmark/bench.py --label baseline           # measure the running lab (~35 min)
python3 benchmark/bench.py --label baseline-holdout --catalogue holdout   # evasion variants (~17 min)
python3 benchmark/bench.py --rescore benchmark/results/<file>.json   # re-score a run while its data is still in the indexer
python3 benchmark/bench.py --label try --only T1046-port-scan,T1190-sqli --skip-benign   # quick check

# AI agent attacker (README section 5): agent picks the next technique each round; attacker stays lab-only.
python3 benchmark/ai_attacker.py --scripted --response enforce   # fixed playbook, no API key
AI_ATTACKER_MODEL=claude-haiku-5-5 python3 benchmark/ai_attacker.py --response enforce   # Claude drives (key in .env)
```

If the lab runs with several compose files, set `COMPOSE` for `--fresh`, e.g.
`COMPOSE="docker compose -f docker-compose.yml -f tests/docker-compose.mock.yml"`.

Results go to `benchmark/results/<label>-<time>.json` (git-ignored) and a summary table is printed.

## Comparing

```bash
python3 benchmark/compare.py benchmark/reference/main-75670c4.json benchmark/results/my-variant.json
python3 benchmark/compare.py --markdown a.json b.json c.json > comparison.md   # paste into a PR/issue
```

The first column is the baseline; the others show the difference (▲ better, ▼ worse), followed by a
per-technique table.

## Workflow for forks (comparing architectures across people)

1. Fork the repo and bring the lab up as in the main README.
2. Measure a baseline on your own machine: `python3 benchmark/bench.py --label baseline --fresh`.
   Baseline on your own machine, because RAM, CPU and latency depend on the host.
3. Change **one** thing at a time (Suricata ruleset, FIM scope, an extra sensor, heap size...), measure again
   with `--fresh`, a `--label` naming the change and `--notes` with details.
4. Run each variant at least twice; the difference between two runs is the measurement noise.
5. Share the JSON file (it records the commit) in a PR or issue; others run `compare.py` against their baseline.
   Compare **rates** (coverage, false positives, which techniques are caught) across machines; compare
   **RAM/latency** only on the same machine.
6. Combine the winning changes into one PR and measure the combination again, since two good changes can interact.

`reference/` keeps reference results (host specs and commit are inside each file): `main-75670c4*` is main before the `/etc` FIM and command-line monitoring changes, `main-with-execmon*` is main with both. `prod-*` are production-mode runs on a real Ubuntu host ([`prod/`](prod/README.md)). `decoy-*` show the decoy files/accounts (README section 6.9): `decoy-on-holdout` vs `decoy-off-holdout` on the 3 `holdout/` credential-hunt evasions (3/3 vs 1/3), and `decoy-benign-fp` captures the one known benign false positive (a backup job that tars a directory holding a decoy).
