<#
.SYNOPSIS
    Khoa DNS card mang ve 127.0.0.1 va chan truy van DNS/DoT/DoH chieu ra tren Windows VM.
.DESCRIPTION
    Sao luu cau hinh DNS goc (schema v2: InterfaceGuid, che do Automatic/Static rieng cho
    IPv4 va IPv6, danh sach va thu tu dia chi) theo tung card mang bang co che hop nhat va
    ghi nguyen tu co kiem tra lai truoc khi thay doi DNS hoac Windows Defender Firewall.
    Trong Windows Defender Firewall, luat Block luon uu tien hon luat Allow.
    Vi vay che do mac dinh SystemServiceOnly dung bo loc -LocalUser SDDL de chan moi tien trinh
    tru tai khoan LocalSystem (noi chay Windows Service cua OGK-Agent).
.EXAMPLE
    .\lock_dns_firewall.ps1 -BlockKnownDoHIps
.EXAMPLE
    .\lock_dns_firewall.ps1 -WhatIf
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$DnsAddress = "127.0.0.1",
    [string]$BackupPath = (Join-Path $env:ProgramData "OGK\dns_backup.json"),
    [string[]]$InterfaceAlias = @(),
    [ValidateSet("SystemServiceOnly", "AllNonLoopback")]
    [string]$BlockMode = "SystemServiceOnly",
    [switch]$BlockKnownDoHIps,
    [switch]$ForceBackup
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if (-not (Get-Command Get-OgkDnsBackupSchemaVersion -ErrorAction SilentlyContinue)) {
    . (Join-Path $PSScriptRoot "dns_backup_common.ps1")
}

$RuleGroup = "OGK-DNS-Guard"
$NonLoopbackIPv4Ranges = @("0.0.0.0-126.255.255.255", "128.0.0.0-255.255.255.255")
# SDDL: Deny (khong ap dung Block rule) cho LocalSystem (SY), Apply (ap dung Block rule) cho moi user khac (WD).
$ExcludeLocalSystemSddl = "O:LSD:(D;;CC;;;SY)(A;;CC;;;WD)"
$KnownDoHResolverIps = @(
    "1.1.1.1", "1.0.0.1",
    "8.8.8.8", "8.8.4.4",
    "9.9.9.9", "149.112.112.112",
    "208.67.222.222", "208.67.220.220"
)

if (-not (Test-OgkIsAdministrator)) {
    throw "Can chay script nay voi quyen Administrator (Run as Administrator)."
}

$parsedIp = $null
if (-not [System.Net.IPAddress]::TryParse($DnsAddress, [ref]$parsedIp)) {
    throw "Dia chi DnsAddress khong hop le: $DnsAddress"
}

$allAdapters = @(Get-OgkNetAdapters)
if ($InterfaceAlias.Count -gt 0) {
    $targetAdapters = @($allAdapters | Where-Object { $_.Status -eq "Up" -and $InterfaceAlias -contains $_.Name })
} else {
    $targetAdapters = @($allAdapters | Where-Object { $_.Status -eq "Up" -and $_.InterfaceDescription -notmatch "Loopback" })
}

if ($targetAdapters.Count -eq 0) {
    throw "Khong tim thay card mang nao dang hoat dong (Up) de khoa DNS."
}

$existingByGuid = @{}
$existingOrder = @()
$backupExists = Test-Path -Path $BackupPath
$backupModified = $false

if ($backupExists) {
    $existingBackup = Read-OgkDnsBackup -BackupPath $BackupPath
    if ($existingBackup.HasLegacyEntries) {
        Write-Warning "[OGK] Tep sao luu hien co o dinh dang cu (v1) thieu che do Automatic/Static hoac InterfaceGuid."
    }
    foreach ($entry in $existingBackup.Entries) {
        if ([string]::IsNullOrWhiteSpace([string]$entry.InterfaceGuid)) {
            throw "Tep sao luu DNS cu '$BackupPath' thieu InterfaceGuid; vui long khoi phuc hoac dung -ForceBackup voi card moi."
        }
        $normGuid = Normalize-OgkInterfaceGuid -Guid ([string]$entry.InterfaceGuid)
        if (-not $existingByGuid.ContainsKey($normGuid)) {
            $existingOrder += $normGuid
        }
        $existingByGuid[$normGuid] = $entry
    }
}

$expectedGuids = @()
foreach ($adapter in $targetAdapters) {
    $normGuid = Normalize-OgkInterfaceGuid -Guid ([string]$adapter.InterfaceGuid)
    if ([string]::IsNullOrWhiteSpace($normGuid)) {
        throw "Card mang '$($adapter.Name)' khong co InterfaceGuid hop le de sao luu an toan."
    }
    $expectedGuids += $normGuid

    $alreadySaved = $existingByGuid.ContainsKey($normGuid)
    if ($alreadySaved -and (-not $ForceBackup)) {
        Write-Host "[OGK] Giu nguyen cau hinh DNS goc da luu cho card '$($adapter.Name)' ($normGuid)."
        continue
    }

    $v4Config = Get-OgkAdapterDnsFamilyConfig -Adapter $adapter -AddressFamily "IPv4"
    $v6Config = Get-OgkAdapterDnsFamilyConfig -Adapter $adapter -AddressFamily "IPv6"

    if ((Test-OgkIsLoopbackDnsList -Servers $v4Config.Servers -LockDnsAddress $DnsAddress) -or
        (Test-OgkIsLoopbackDnsList -Servers $v6Config.Servers -LockDnsAddress $DnsAddress)) {
        Write-Warning "[OGK] Card mang '$($adapter.Name)' ($normGuid) dang co DNS tinh tro ve loopback ($DnsAddress/127.0.0.1/::1); ban sao co nguy co luu lai DNS da bi khoa."
    }

    $newEntry = [PSCustomObject]@{
        InterfaceGuid  = $normGuid
        InterfaceAlias = [string]$adapter.Name
        InterfaceIndex = [int]$adapter.ifIndex
        IPv4           = $v4Config
        IPv6           = $v6Config
        CapturedAtUtc  = (Get-Date).ToUniversalTime().ToString("o")
        IsLegacy       = $false
    }

    if (-not $alreadySaved) {
        $existingOrder += $normGuid
    }
    $existingByGuid[$normGuid] = $newEntry
    $backupModified = $true
}

$isWhatIf = [bool]$WhatIfPreference
$mergedEntries = @($existingOrder | ForEach-Object { $existingByGuid[$_] })
if ($backupModified -or (-not $backupExists)) {
    $backupDir = Split-Path -Path $BackupPath -Parent
    if ($backupDir -and -not (Test-Path -Path $backupDir)) {
        if (Confirm-OgkAction -Cmdlet $PSCmdlet -Target $backupDir -Action "Tao thu muc luu tru ban sao DNS") {
            New-Item -Path $backupDir -ItemType Directory -Force | Out-Null
        } elseif (-not $isWhatIf) {
            Write-Warning "[OGK] Da huy khoa DNS va Windows Firewall vi buoc tao thu muc sao luu bat buoc bi tu choi: $backupDir"
            return
        }
    }
    if (Confirm-OgkAction -Cmdlet $PSCmdlet -Target $BackupPath -Action "Ghi nguyen tu va xac minh ban sao cau hinh DNS v2") {
        Write-OgkDnsBackupAtomic -BackupPath $BackupPath -Entries $mergedEntries -ExpectedGuids $expectedGuids
        Write-Host "[OGK] Da luu va xac minh ban sao DNS v2 tai: $BackupPath ($($mergedEntries.Count) card)."
    } elseif (-not $isWhatIf) {
        Write-Warning "[OGK] Da huy khoa DNS va Windows Firewall vi buoc ghi ban sao DNS bat buoc bi tu choi: $BackupPath"
        return
    }
}

foreach ($adapter in $targetAdapters) {
    $v4Obj = Get-OgkDnsServerAddress -InterfaceIndex ([int]$adapter.ifIndex) -AddressFamily "IPv4"
    $v6Obj = Get-OgkDnsServerAddress -InterfaceIndex ([int]$adapter.ifIndex) -AddressFamily "IPv6"

    if (Confirm-OgkAction -Cmdlet $PSCmdlet -Target $adapter.Name -Action "Dat DNS IPv4 thanh $DnsAddress va xoa DNS tinh IPv6 ngoai") {
        Set-OgkDnsServerAddress -InputObject $v4Obj -InterfaceIndex ([int]$adapter.ifIndex) -AddressFamily "IPv4" -ServerAddresses @($DnsAddress)
        if ($null -ne $v6Obj) {
            Set-OgkDnsServerAddress -InputObject $v6Obj -InterfaceIndex ([int]$adapter.ifIndex) -AddressFamily "IPv6" -ResetServerAddresses
        }
        Write-Host "[OGK] Da khoa DNS tren card '$($adapter.Name)' -> $DnsAddress"
    }
}

if (Confirm-OgkAction -Cmdlet $PSCmdlet -Target "Windows Firewall Group '$RuleGroup'" -Action "Xoa luat cu de tao moi idempotent") {
    $oldRules = @(Get-OgkFirewallRules -Group $RuleGroup)
    if ($oldRules.Count -gt 0) {
        Remove-OgkFirewallRules -Rules $oldRules
    }
}

$baseRuleSpecs = @(
    @{ Name = "OGK-Block-Out-DNS-UDP-53"; DisplayName = "OGK Block Outbound DNS UDP 53"; Protocol = "UDP"; RemotePort = "53"; RemoteAddress = $NonLoopbackIPv4Ranges },
    @{ Name = "OGK-Block-Out-DNS-TCP-53"; DisplayName = "OGK Block Outbound DNS TCP 53"; Protocol = "TCP"; RemotePort = "53"; RemoteAddress = $NonLoopbackIPv4Ranges },
    @{ Name = "OGK-Block-Out-DoT-TCP-853"; DisplayName = "OGK Block Outbound DoT TCP 853"; Protocol = "TCP"; RemotePort = "853"; RemoteAddress = $NonLoopbackIPv4Ranges }
)

if ($BlockKnownDoHIps) {
    $baseRuleSpecs += @(
        @{ Name = "OGK-Block-Out-DoH-TCP-443"; DisplayName = "OGK Block Outbound Known DoH TCP 443"; Protocol = "TCP"; RemotePort = "443"; RemoteAddress = $KnownDoHResolverIps },
        @{ Name = "OGK-Block-Out-DoH-UDP-443"; DisplayName = "OGK Block Outbound Known DoH UDP 443"; Protocol = "UDP"; RemotePort = "443"; RemoteAddress = $KnownDoHResolverIps }
    )
}

foreach ($spec in $baseRuleSpecs) {
    $ruleParams = @{
        Name          = $spec.Name
        DisplayName   = $spec.DisplayName
        Group         = $RuleGroup
        Direction     = "Outbound"
        Action        = "Block"
        Enabled       = "True"
        Profile       = "Any"
        Protocol      = $spec.Protocol
        RemotePort    = $spec.RemotePort
        RemoteAddress = $spec.RemoteAddress
    }

    if ($BlockMode -eq "SystemServiceOnly") {
        $ruleParams["LocalUser"] = $ExcludeLocalSystemSddl
    }

    if (Confirm-OgkAction -Cmdlet $PSCmdlet -Target $spec.Name -Action "Tao luat Windows Firewall chan $($spec.Protocol)/$($spec.RemotePort)") {
        New-OgkFirewallRule -RuleParams $ruleParams
        Write-Host "[OGK] Da tao luat Firewall: $($spec.DisplayName) (Mode=$BlockMode)"
    }
}

Write-Host "[OGK] Hoan tat khoa DNS va Windows Firewall."
