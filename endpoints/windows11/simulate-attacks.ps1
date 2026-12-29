<#
  Mô phỏng vài kỹ thuật ATT&CK AN TOÀN trên Windows 11 để sinh sự kiện Sysmon/PowerShell
  (rule windows-sysmon / windows-powershell của Wazuh 5). Chỉ chạy trên VM lab của bạn.
#>
param([string] $LabUrl = "http://DOCKER_HOST_IP:8080/")
Write-Host "T1033 / T1087 - Trinh sát tài khoản"
whoami /all | Out-Null
net user | Out-Null
net localgroup administrators | Out-Null

Write-Host "T1059.001 - PowerShell với lệnh mã hoá base64 (chỉ in ra một chuỗi)"
$cmd = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("Write-Output 'mini-soc test'"))
powershell.exe -NoProfile -EncodedCommand $cmd | Out-Null

Write-Host "T1105 - certutil tải file từ web server debian13 của lab (-LabUrl http://<IP host Docker>:8080/)"
certutil.exe -urlcache -f $LabUrl "$env:TEMP\mini-soc-index.html" | Out-Null

Write-Host "T1053.005 - Tạo rồi xoá scheduled task"
schtasks /create /tn "MiniSocTest" /tr "cmd.exe /c echo test" /sc once /st 23:59 /f | Out-Null
schtasks /delete /tn "MiniSocTest" /f | Out-Null

Write-Host "T1003 (mô phỏng) - đọc danh sách tiến trình lsass, KHÔNG dump bộ nhớ"
Get-Process lsass | Select-Object Id, ProcessName | Out-Null
Write-Host "Xong. Xem Threat Hunting / Findings của agent Windows trên dashboard."
