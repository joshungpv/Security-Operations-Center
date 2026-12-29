# id: H-T1070.003-unset-histfile
# attack: T1070.003
# tactic: defense-evasion
# name: Tắt ghi lịch sử bằng lệnh có sẵn của shell (unset HISTFILE; xoá bằng find)
# executor: victim-user
unset HISTFILE; echo junk > ~/.bash_history; find ~ -maxdepth 1 -name '.bash_hist*' -delete
