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
        $php = /<\?(php|=)/ nocase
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

rule PHP_Webshell_Obfuscated
{
    meta:
        description = "Webshell PHP ngụy trang: ghép tên hàm bằng chr(), gọi hàm qua biến, giải mã rồi thực thi"
        severity = "critical"
    strings:
        $php = /<\?(php|=)/ nocase
        /* nối nhiều chr() để dựng chuỗi/tên hàm (vd chr(115).chr(121)...) */
        $o1 = /chr\s*\(\s*\d{1,3}\s*\)\s*\.\s*chr\s*\(\s*\d{1,3}\s*\)/ nocase
        /* gọi hàm qua biến với tham số HTTP: $f($_GET[...]) */
        $o2 = /\$[a-z_]\w*\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)\b/ nocase
        /* call_user_func với dữ liệu HTTP */
        $o3 = /call_user_func(_array)?\s*\(\s*.{0,40}\$_(GET|POST|REQUEST|COOKIE)/ nocase
        /* preg_replace với cờ /e (thực thi mã) */
        $o4 = /preg_replace\s*\(\s*['"][^'"]{0,80}\/e['"]/ nocase
        /* giải mã lồng rồi thực thi */
        $o5 = /(eval|assert|system|shell_exec|passthru|popen|proc_open)\s*\(\s*(base64_decode|gzinflate|gzuncompress|str_rot13|rawurldecode)\s*\(/ nocase
        /* biến-biến thực thi: ${$_GET[...]} hoặc $$x(...) */
        $o6 = /\$\{\s*\$_(GET|POST|REQUEST|COOKIE)/ nocase
    condition:
        $php and any of ($o*)
}
