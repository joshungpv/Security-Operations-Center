#!/usr/bin/env python3
"""So sánh nhiều file kết quả của benchmark/bench.py cạnh nhau.

  python3 benchmark/compare.py benchmark/results/a.json benchmark/results/b.json
  python3 benchmark/compare.py --markdown a.json b.json c.json > so-sanh.md

Cột đầu là mốc (baseline); các cột sau ghi chênh lệch so với mốc.
Cảnh báo khi các file dùng bộ kỹ thuật (catalogue) khác nhau: khi đó con số không so được.
"""
import argparse
import json
import sys

LEVELS = ["informational", "low", "medium", "high", "critical"]
ABBR = {None: "—", "informational": "info", "low": "low", "medium": "med", "high": "HIGH", "critical": "CRIT"}

# (khoá trong summary, nhãn, hướng tốt: +1 càng cao càng tốt, -1 càng thấp càng tốt)
METRICS = [
    ("coverage_pct", "Phủ kỹ thuật (%)", +1),
    ("medium_plus_pct", "Phát hiện ở mức medium+ (%)", +1),
    ("attack_tag_match_pct", "Gắn đúng mã ATT&CK (%)", +1),
    ("median_first_alert_s", "Độ trễ trung vị (s)", -1),
    ("p90_first_alert_s", "Độ trễ p90 (s)", -1),
    ("benign_medium_plus", "Báo nhầm medium+ (hoạt động bình thường)", -1),
    ("benign_findings", "Báo nhầm tổng (mọi mức)", -1),
    ("idle_noise_findings", "Nhiễu khi lab nhàn rỗi", -1),
    ("self_noise_findings", "Nhiễu do chính công cụ giám sát tự sinh", -1),
    ("total_findings", "Tổng finding cả lượt đo", -1),
    ("events_ingested", "Sự kiện nạp vào indexer", 0),
    ("mem_mb_peak", "RAM đỉnh cả lab (MB)", -1),
    ("index_store_mb", "Dung lượng index (MB)", -1),
    ("startup_s", "Thời gian khởi động (s)", -1),
]


def load(p):
    with open(p, encoding="utf-8") as f:
        d = json.load(f)
    if d.get("schema") != "mini-soc-benchmark/1":
        sys.exit(f"{p}: không phải file kết quả mini-soc-benchmark/1")
    return d


def fmt(v):
    if v is None:
        return "-"
    return f"{v:g}" if isinstance(v, (int, float)) else str(v)


def delta(base, v, good):
    if base is None or v is None or not isinstance(v, (int, float)):
        return fmt(v)
    d = v - base
    if d == 0:
        return fmt(v)
    mark = ""
    if good:
        mark = " ▲" if d * good > 0 else " ▼"
    return f"{fmt(v)} ({'+' if d > 0 else ''}{d:g}){mark}"


def table(rows, md):
    w = [max(len(str(r[i])) for r in rows) for i in range(len(rows[0]))]
    out = []
    for k, r in enumerate(rows):
        if md:
            out.append("| " + " | ".join(str(c) for c in r) + " |")
            if k == 0:
                out.append("|" + "|".join("---" for _ in r) + "|")
        else:
            out.append("  ".join(str(c).ljust(w[i]) for i, c in enumerate(r)))
            if k == 0:
                out.append("  ".join("-" * x for x in w))
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("files", nargs="+")
    ap.add_argument("--markdown", action="store_true")
    a = ap.parse_args()
    runs = [load(p) for p in a.files]
    cats = {r["catalogue"]["hash"] for r in runs}
    if len(cats) > 1 or any(r["catalogue"].get("only") for r in runs):
        print("CẢNH BÁO: các lượt đo dùng bộ kỹ thuật khác nhau (hoặc chỉ chạy một phần) -> so sánh chỉ mang tính tham khảo\n")

    head = ["Chỉ số"] + [r["label"] for r in runs]
    rows = [head]
    rows.append(["Commit"] + [r["git"]["commit"] + ("+dirty" if r["git"]["dirty"] else "") for r in runs])
    rows.append(["Máy (CPU/RAM GB)"] + [f"{r['host'].get('cpus')}/{r['host'].get('mem_gb')}" for r in runs])
    for key, label, good in METRICS:
        base = runs[0]["summary"].get(key)
        rows.append([label] + [fmt(base)] + [delta(base, r["summary"].get(key), good) for r in runs[1:]])
    print(table(rows, a.markdown))

    print("\nTheo kỹ thuật (mức cao nhất của finding; — = không phát hiện; độ trễ giây)\n")
    ids = []
    for r in runs:
        for t in r["techniques"]:
            if t["id"] not in ids:
                ids.append(t["id"])
    rows = [["Kỹ thuật"] + [r["label"] for r in runs]]
    for i in ids:
        row = [i]
        for r in runs:
            t = next((x for x in r["techniques"] if x["id"] == i), None)
            if not t:
                row.append("n/a")
                continue
            cell = ABBR.get(t["max_level"], t["max_level"])
            if t["detected"] and t["first_alert_s"] is not None:
                cell += f" {t['first_alert_s']:g}s"
            if t["attack_tag_match"]:
                cell += " ✔"
            row.append(cell)
        rows.append(row)
    print(table(rows, a.markdown))
    changed = [row[0] for row in rows[1:] if len({c.split(' ')[0] for c in row[1:]}) > 1]
    if changed:
        print("\nKỹ thuật có kết quả khác nhau giữa các lượt: " + ", ".join(changed))


if __name__ == "__main__":
    main()
