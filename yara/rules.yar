/*
  Bộ rule YARA mẫu cho lab mini-SOC.
  Thêm rule của bạn vào thư mục yara/ hoặc thay file này (mount qua docker-compose).
*/
rule EICAR_Test_File
{
    meta:
        description = "Chuỗi kiểm thử EICAR (không độc hại, dùng để test AV)"
        severity = "high"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}

rule PHP_Webshell_Generic
{
    meta:
        description = "Webshell PHP: thực thi lệnh từ tham số HTTP"
        severity = "critical"
    strings:
        $php = "<?php" nocase
        $f1 = /(system|shell_exec|passthru|exec|popen|proc_open)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)/ nocase
        $f2 = /eval\s*\(\s*(base64_decode|gzinflate|str_rot13)\s*\(/ nocase
        $f3 = /assert\s*\(\s*\$_(GET|POST|REQUEST)/ nocase
    condition:
        $php and any of ($f*)
}

rule Linux_Reverse_Shell_Oneliner
{
    meta:
        description = "Script chứa reverse shell một dòng phổ biến"
        severity = "high"
    strings:
        $a = /bash\s+-i\s+>&\s*\/dev\/tcp\/[0-9.]+\/[0-9]+/
        $b = /nc(at)?\s+(-e|-c)\s+\/bin\/(ba)?sh/
        $c = "socket.socket(socket.AF_INET" ascii
        $d = "pty.spawn(" ascii
    condition:
        $a or $b or ($c and $d)
}
