<#
  Cài Sysmon + Wazuh agent 5.0.0 cho Windows 11 (chạy trên VM/máy thật, KHÔNG phải Docker).
  Chạy PowerShell bằng quyền Administrator:

    Set-ExecutionPolicy -Scope Process Bypass
    .\install-agent.ps1 -EnrollmentToken "<token từ scripts/mint-token.sh>" -AgentMsi "C:\path\wazuh-agent-5.0.0-1.msi"

  Lấy file MSI của agent 5.0.0 từ trang tải chính thức của Wazuh, hoặc dùng mục
  "Deploy new agent" trên Wazuh Dashboard để sinh lệnh cài đặt tương ứng.
#>
param(
  [Parameter(Mandatory = $true)] [string] $EnrollmentToken,
  [Parameter(Mandatory = $true)] [string] $AgentMsi,
  [string] $AgentName = $env:COMPUTERNAME,
  [string] $SysmonConfigUrl = "https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml"
)
$ErrorActionPreference = "Stop"
$work = Join-Path $env:TEMP "mini-soc"
New-Item -ItemType Directory -Force -Path $work | Out-Null

Write-Host "[1/4] Tải và cài Sysmon (Sysinternals)..."
Invoke-WebRequest "https://download.sysinternals.com/files/Sysmon.zip" -OutFile "$work\Sysmon.zip"
Expand-Archive "$work\Sysmon.zip" -DestinationPath "$work\Sysmon" -Force
Invoke-WebRequest $SysmonConfigUrl -OutFile "$work\sysmonconfig.xml"
& "$work\Sysmon\Sysmon64.exe" -accepteula -i "$work\sysmonconfig.xml"

Write-Host "[2/4] Cài Wazuh agent và đăng ký bằng enrollment token..."
Start-Process msiexec.exe -Wait -ArgumentList @(
  "/i", "`"$AgentMsi`"", "/q",
  "WAZUH_ENROLLMENT_TOKEN=$EnrollmentToken",
  "WAZUH_AGENT_NAME=$AgentName"
)

Write-Host "[3/4] Thêm kênh Sysmon + PowerShell vào ossec.conf..."
$conf = "${env:ProgramFiles(x86)}\ossec-agent\ossec.conf"
$block = @"

<ossec_config>
  <localfile>
    <location>Microsoft-Windows-Sysmon/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>
  <localfile>
    <location>Microsoft-Windows-PowerShell/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>
</ossec_config>
"@
if (-not (Select-String -Path $conf -Pattern "Microsoft-Windows-Sysmon/Operational" -Quiet)) {
  Add-Content -Path $conf -Value $block
}

Write-Host "[4/4] Khởi động dịch vụ Wazuh..."
Restart-Service -Name WazuhSvc
Get-Service WazuhSvc
Write-Host "Xong. Kiểm tra agent '$AgentName' trên Wazuh Dashboard > Agents."
