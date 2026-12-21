<#
.SYNOPSIS
    Khoi phuc cau hinh DNS va xoa toan bo luat Windows Firewall cua OGK-Agent.
.DESCRIPTION
    Xoa moi luat trong nhom Windows Defender Firewall "OGK-DNS-Guard".
    Sau do khoi phuc dung che do Automatic hoac Static (rieng cho IPv4 va IPv6) tu tep JSON
    sao luu v2 theo InterfaceGuid, kiem tra lai sau khi ap dung va bao toan cac muc chua duoc
    khoi phuc ngay ca khi truyen -RemoveBackup.
.EXAMPLE
    .\restore_dns_firewall.ps1
.EXAMPLE
    .\restore_dns_firewall.ps1 -ResetToDhcp
.EXAMPLE
    .\restore_dns_firewall.ps1 -InterfaceAlias "Wi-Fi" -RemoveBackup
.EXAMPLE
    .\restore_dns_firewall.ps1 -WhatIf
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$BackupPath = (Join-Path $env:ProgramData "OGK\dns_backup.json"),
    [string[]]$InterfaceAlias = @(),
    [switch]$ResetToDhcp,
    [switch]$RemoveBackup
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if (-not (Get-Command Get-OgkDnsBackupSchemaVersion -ErrorAction SilentlyContinue)) {
    . (Join-Path $PSScriptRoot "dns_backup_common.ps1")
}

$RuleGroup = "OGK-DNS-Guard"

if (-not (Test-OgkIsAdministrator)) {
    throw "Can chay script nay voi quyen Administrator (Run as Administrator)."
}

$isWhatIf = [bool]$WhatIfPreference

if (-not $ResetToDhcp -and (Test-Path -Path $BackupPath)) {
    # R1: Hoan thanh doc, kiem tra schema, khop card theo GUID va lap ke hoach
    # truoc khi xoa luat Windows Firewall hoac thay doi DNS.
    $backup = Read-OgkDnsBackup -BackupPath $BackupPath
    if ($backup.HasLegacyEntries) {
        Write-Warning "[OGK] Ban sao DNS cu (v1) thieu thong tin che do Automatic/Static hoac InterfaceGuid; chi co the khoi phuc theo ten card va danh sach dia chi da luu."
    }

    $liveAdapters = @(Get-OgkNetAdapters)
    $plannedRestores = @()
    $remainingEntries = @()
    $selectedCount = 0
    $missingCount = 0
    $filteredOutCount = 0

    foreach ($entry in $backup.Entries) {
        $entryGuid = Normalize-OgkInterfaceGuid -Guid ([string]$entry.InterfaceGuid)
        $entryAlias = [string]$entry.InterfaceAlias
        $entryIndex = [int]$entry.InterfaceIndex

        $matchedAdapter = $null
        if (-not [string]::IsNullOrWhiteSpace($entryGuid)) {
            $matchedAdapter = $liveAdapters | Where-Object {
                (Normalize-OgkInterfaceGuid -Guid ([string]$_.InterfaceGuid)) -eq $entryGuid
            } | Select-Object -First 1
        } else {
            # Ban sao v1 thieu GUID: bat buoc khop theo ten card de tranh ap nham khi Windows tai su dung index.
            $aliasMatch = $liveAdapters | Where-Object { $_.Name -eq $entryAlias } | Select-Object -First 1
            if ($null -ne $aliasMatch) {
                if ($entryIndex -ge 0 -and ([int]$aliasMatch.ifIndex -ne $entryIndex)) {
                    Write-Warning "[OGK] Ban sao v1 khop card '$entryAlias' theo ten nhung index da doi ($entryIndex -> $($aliasMatch.ifIndex))."
                }
                $matchedAdapter = $aliasMatch
            }
        }

        if ($InterfaceAlias.Count -gt 0) {
            $selected = ($InterfaceAlias -contains $entryAlias)
            if (-not $selected -and $null -ne $matchedAdapter) {
                $selected = ($InterfaceAlias -contains [string]$matchedAdapter.Name)
            }
            if (-not $selected) {
                $filteredOutCount++
                $remainingEntries += $entry
                continue
            }
        }

        $selectedCount++
        if ($null -eq $matchedAdapter) {
            Write-Warning "[OGK] Khong tim thay card mang '$entryAlias' (Guid=$entryGuid, Index=$entryIndex); giu lai ban sao de khoi phuc sau."
            $missingCount++
            $remainingEntries += $entry
            continue
        }

        $plannedRestores += [PSCustomObject]@{
            Entry   = $entry
            Adapter = $matchedAdapter
        }
    }

    if ($InterfaceAlias.Count -gt 0 -and $selectedCount -eq 0) {
        Write-Warning "[OGK] Khong co card mang nao trong ban sao phu hop voi bo loc -InterfaceAlias ($($InterfaceAlias -join ', ')); giu nguyen DNS, Windows Firewall va tep sao luu."
        return
    }
    if ($plannedRestores.Count -eq 0) {
        Write-Warning "[OGK] Khong co card mang dich nao dang hien dien de khoi phuc; giu nguyen DNS, Windows Firewall va tep sao luu."
        return
    }

    $existingRules = @(Get-OgkFirewallRules -Group $RuleGroup)
    $firewallRemoved = $true
    if ($existingRules.Count -gt 0) {
        if (Confirm-OgkAction -Cmdlet $PSCmdlet -Target "Windows Firewall Group '$RuleGroup'" -Action "Xoa $($existingRules.Count) luat OGK") {
            Remove-OgkFirewallRules -Rules $existingRules
            Write-Host "[OGK] Da xoa $($existingRules.Count) luat Firewall nhom '$RuleGroup'."
        } else {
            $firewallRemoved = $false
        }
    } else {
        Write-Host "[OGK] Khong co luat Firewall nao thuoc nhom '$RuleGroup'."
    }

    $restoreErrors = @()
    $restoredCount = 0
    $declinedCount = 0
    $failedCount = 0

    foreach ($plan in $plannedRestores) {
        $entry = $plan.Entry
        $matchedAdapter = $plan.Adapter
        $allFamiliesSucceeded = $true
        $adapterDeclined = $false
        $adapterFailed = $false

        foreach ($familyName in @("IPv4", "IPv6")) {
            $familyCfg = $entry.$familyName
            $mode = [string]$familyCfg.Mode
            $servers = @($familyCfg.Servers | ForEach-Object { [string]$_ } | Where-Object { $_ -ne "" })
            $dnsObj = Get-OgkDnsServerAddress -InterfaceIndex ([int]$matchedAdapter.ifIndex) -AddressFamily $familyName

            $actionDesc = if ($mode -eq "Static") {
                "Khoi phuc DNS $familyName tinh: $($servers -join ', ')"
            } else {
                "Dat lai DNS $familyName ve che do tu dong (DHCP)"
            }

            if (Confirm-OgkAction -Cmdlet $PSCmdlet -Target $matchedAdapter.Name -Action $actionDesc) {
                try {
                    if ($mode -eq "Static") {
                        Set-OgkDnsServerAddress -InputObject $dnsObj -InterfaceIndex ([int]$matchedAdapter.ifIndex) -AddressFamily $familyName -ServerAddresses $servers
                    } else {
                        Set-OgkDnsServerAddress -InputObject $dnsObj -InterfaceIndex ([int]$matchedAdapter.ifIndex) -AddressFamily $familyName -ResetServerAddresses
                    }

                    $actual = Get-OgkAdapterDnsFamilyConfig -Adapter $matchedAdapter -AddressFamily $familyName
                    if ($actual.Mode -ne $mode) {
                        throw "Che do $familyName sau khoi phuc khong khop (mong doi=$mode, thuc te=$($actual.Mode))."
                    }
                    if ($mode -eq "Static" -and -not (Test-OgkStringArrayEqual -Left @($actual.Servers) -Right $servers)) {
                        throw "Danh sach DNS $familyName sau khoi phuc khong khop (mong doi=$($servers -join ','), thuc te=$($actual.Servers -join ','))."
                    }
                    Write-Host "[OGK] Da khoi phuc va xac minh DNS $familyName tren '$($matchedAdapter.Name)' (Mode=$mode)."
                } catch {
                    $msg = "Khoi phuc DNS $familyName tren '$($matchedAdapter.Name)' that bai: $($_.Exception.Message)"
                    Write-Warning "[OGK] $msg"
                    $restoreErrors += $msg
                    $allFamiliesSucceeded = $false
                    $adapterFailed = $true
                }
            } else {
                $allFamiliesSucceeded = $false
                $adapterDeclined = $true
                if (-not $isWhatIf) {
                    Write-Warning "[OGK] Buoc khoi phuc DNS $familyName tren '$($matchedAdapter.Name)' bi tu choi; giu nguyen ban ghi goc cua card nay trong tep sao luu."
                }
            }
        }

        if ($allFamiliesSucceeded) {
            $restoredCount++
        } else {
            $remainingEntries += $entry
            if ($adapterFailed) {
                $failedCount++
            } elseif ($adapterDeclined) {
                $declinedCount++
            }
        }
    }

    if ($remainingEntries.Count -eq 0) {
        if ($RemoveBackup -and (Confirm-OgkAction -Cmdlet $PSCmdlet -Target $BackupPath -Action "Xoa tep sao luu DNS da khoi phuc het")) {
            Remove-Item -Path $BackupPath -Force
            Write-Host "[OGK] Da xoa tep sao luu: $BackupPath"
        }
    } else {
        if ($RemoveBackup) {
            Write-Warning "[OGK] Van con $($remainingEntries.Count) card mang chua khoi phuc; KHONG xoa tep sao luu '$BackupPath'."
        }
        $hasLegacyRemaining = $false
        foreach ($rem in $remainingEntries) {
            if ((Test-OgkHasProperty -Object $rem -PropertyName "IsLegacy") -and $rem.IsLegacy -and [string]::IsNullOrWhiteSpace([string]$rem.InterfaceGuid)) {
                $hasLegacyRemaining = $true
                break
            }
        }
        if (-not $hasLegacyRemaining -and $remainingEntries.Count -lt $backup.Entries.Count) {
            if (Confirm-OgkAction -Cmdlet $PSCmdlet -Target $BackupPath -Action "Cap nhat tep sao luu chi giu $($remainingEntries.Count) card chua khoi phuc") {
                $remGuids = @($remainingEntries | ForEach-Object { [string]$_.InterfaceGuid })
                Write-OgkDnsBackupAtomic -BackupPath $BackupPath -Entries $remainingEntries -ExpectedGuids $remGuids
                Write-Host "[OGK] Da giu lai $($remainingEntries.Count) card chua khoi phuc trong: $BackupPath"
            }
        }
    }

    if ($restoreErrors.Count -gt 0) {
        throw "Mot so card mang khoi phuc DNS chua thanh cong: $($restoreErrors -join ' | ')"
    }

    if ($remainingEntries.Count -gt 0 -or (-not $firewallRemoved)) {
        Write-Host "[OGK] Khoi phuc mot phan: thanh cong=$restoredCount, tu choi=$declinedCount, that bai=$failedCount, vang mat=$missingCount, ngoai bo loc=$filteredOutCount, con lai trong backup=$($remainingEntries.Count)."
    } else {
        Write-Host "[OGK] Hoan tat khoi phuc DNS va Windows Firewall."
    }
} else {
    $allAdapters = @(Get-OgkNetAdapters)
    if ($InterfaceAlias.Count -gt 0) {
        $adapters = @($allAdapters | Where-Object { $InterfaceAlias -contains $_.Name })
    } else {
        $adapters = @($allAdapters | Where-Object { $_.Status -eq "Up" -and $_.InterfaceDescription -notmatch "Loopback" })
    }

    if ($InterfaceAlias.Count -gt 0 -and $adapters.Count -eq 0) {
        Write-Warning "[OGK] Khong tim thay card mang nao phu hop voi bo loc -InterfaceAlias ($($InterfaceAlias -join ', ')); giu nguyen DNS va Windows Firewall."
        return
    }

    $existingRules = @(Get-OgkFirewallRules -Group $RuleGroup)
    $firewallRemoved = $true
    if ($existingRules.Count -gt 0) {
        if (Confirm-OgkAction -Cmdlet $PSCmdlet -Target "Windows Firewall Group '$RuleGroup'" -Action "Xoa $($existingRules.Count) luat OGK") {
            Remove-OgkFirewallRules -Rules $existingRules
            Write-Host "[OGK] Da xoa $($existingRules.Count) luat Firewall nhom '$RuleGroup'."
        } else {
            $firewallRemoved = $false
        }
    } else {
        Write-Host "[OGK] Khong co luat Firewall nao thuoc nhom '$RuleGroup'."
    }

    $declinedDhcp = 0
    foreach ($adapter in $adapters) {
        foreach ($familyName in @("IPv4", "IPv6")) {
            $dnsObj = Get-OgkDnsServerAddress -InterfaceIndex ([int]$adapter.ifIndex) -AddressFamily $familyName
            if (Confirm-OgkAction -Cmdlet $PSCmdlet -Target $adapter.Name -Action "Dat lai DNS $familyName ve DHCP tu dong") {
                Set-OgkDnsServerAddress -InputObject $dnsObj -InterfaceIndex ([int]$adapter.ifIndex) -AddressFamily $familyName -ResetServerAddresses
                Write-Host "[OGK] Da dat lai DNS $familyName tren '$($adapter.Name)' ve DHCP."
            } else {
                $declinedDhcp++
            }
        }
    }

    if ($declinedDhcp -gt 0 -or (-not $firewallRemoved)) {
        Write-Host "[OGK] Dat lai DHCP mot phan: so buoc DNS bi tu choi=$declinedDhcp, da xoa firewall=$firewallRemoved."
    } else {
        Write-Host "[OGK] Hoan tat khoi phuc DNS va Windows Firewall."
    }
}
