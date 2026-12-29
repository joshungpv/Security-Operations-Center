# id: T1070.003-clear-history
# attack: T1070.003
# tactic: defense-evasion
# name: Xoá lịch sử lệnh bash
# executor: victim-user
rm -f ~/.bash_history; ln -sf /dev/null ~/.bash_history
