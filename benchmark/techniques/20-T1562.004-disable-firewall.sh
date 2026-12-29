# id: T1562.004-disable-firewall
# attack: T1562.004
# tactic: defense-evasion
# name: Tắt UFW rồi bật lại
# executor: victim-root
ufw disable >/dev/null; sleep 3; ufw --force enable >/dev/null
