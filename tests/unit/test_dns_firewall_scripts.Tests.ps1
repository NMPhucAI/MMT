# Pester 3.4.0 tests for lock_dns_firewall.ps1 and restore_dns_firewall.ps1 (M2 & M3).
# Run: Import-Module Pester -RequiredVersion 3.4.0; Invoke-Pester -Script tests/unit/test_dns_firewall_scripts.Tests.ps1

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$commonScript = Join-Path $repoRoot "agent\net_sync\scripts\dns_backup_common.ps1"
$lockScript = Join-Path $repoRoot "agent\net_sync\scripts\lock_dns_firewall.ps1"
$restoreScript = Join-Path $repoRoot "agent\net_sync\scripts\restore_dns_firewall.ps1"

. $commonScript

function New-MockSimState {
    return @{
        Adapters              = @()
        Dns                   = @{}
        FirewallRules         = @()
        DnsMutations          = 0
        FirewallRemoveCalls   = 0
        FirewallCreateCalls   = 0
        FirewallMutations     = 0
        FailNextWrite               = $false
        CorruptNextTempWriteContent = $null
        FailNextRead                = $false
        FailDnsSetPredicate   = $null
        SkipDnsApplyPredicate = $null
        ConfirmDecider        = $null
        Warnings              = New-Object System.Collections.ArrayList
    }
}

function Add-SimAdapter {
    param(
        [hashtable]$State,
        [string]$Name,
        [int]$IfIndex,
        [string]$Guid,
        [string]$Status = "Up",
        [string]$Description = "Virtual Adapter",
        [string[]]$IPv4Static = @(),
        [string[]]$IPv4Observed = @(),
        [string[]]$IPv6Static = @(),
        [string[]]$IPv6Observed = @()
    )
    $normGuid = Normalize-OgkInterfaceGuid -Guid $Guid
    $State.Adapters += [PSCustomObject]@{
        Name                 = $Name
        ifIndex              = $IfIndex
        InterfaceGuid        = $normGuid
        Status               = $Status
        InterfaceDescription = $Description
    }
    $State.Dns[$normGuid] = @{
        IPv4 = @{
            Static   = @($IPv4Static)
            Observed = @($IPv4Observed)
        }
        IPv6 = @{
            Static   = @($IPv6Static)
            Observed = @($IPv6Observed)
        }
    }
}

function Register-SimMocks {
    param([hashtable]$State)

    $global:OgkTestSimState = $State

    Mock Test-OgkIsAdministrator { return $true }
    Mock Get-OgkNetAdapters { return @($global:OgkTestSimState.Adapters) }
    Mock Get-OgkDnsStaticNameServer {
        $norm = Normalize-OgkInterfaceGuid -Guid $InterfaceGuid
        if (-not $global:OgkTestSimState.Dns.ContainsKey($norm)) {
            return @()
        }
        return @($global:OgkTestSimState.Dns[$norm][$AddressFamily].Static)
    }
    Mock Get-OgkDnsServerAddress {
        $adapter = $global:OgkTestSimState.Adapters | Where-Object { [int]$_.ifIndex -eq [int]$InterfaceIndex } | Select-Object -First 1
        if ($null -eq $adapter) {
            return $null
        }
        $norm = Normalize-OgkInterfaceGuid -Guid $adapter.InterfaceGuid
        $fam = $global:OgkTestSimState.Dns[$norm][$AddressFamily]
        $effective = if (@($fam.Static).Count -gt 0) { @($fam.Static) } else { @($fam.Observed) }
        return [PSCustomObject]@{
            InterfaceIndex  = [int]$InterfaceIndex
            InterfaceGuid   = $norm
            AddressFamily   = $AddressFamily
            ServerAddresses = @($effective)
        }
    }
    Mock Set-OgkDnsServerAddress {
        $global:OgkTestSimState.DnsMutations++
        $adapter = $global:OgkTestSimState.Adapters | Where-Object { [int]$_.ifIndex -eq [int]$InterfaceIndex } | Select-Object -First 1
        if ($null -eq $adapter) {
            throw "Simulated Set-OgkDnsServerAddress: adapter index $InterfaceIndex not found"
        }
        if ($null -ne $global:OgkTestSimState.FailDnsSetPredicate) {
            if (& $global:OgkTestSimState.FailDnsSetPredicate $adapter.Name $AddressFamily) {
                throw "Simulated Set-OgkDnsServerAddress failure on $($adapter.Name) $AddressFamily"
            }
        }
        if ($null -ne $global:OgkTestSimState.SkipDnsApplyPredicate) {
            if (& $global:OgkTestSimState.SkipDnsApplyPredicate $adapter.Name $AddressFamily) {
                return
            }
        }
        $norm = Normalize-OgkInterfaceGuid -Guid $adapter.InterfaceGuid
        if ($ResetServerAddresses) {
            $global:OgkTestSimState.Dns[$norm][$AddressFamily].Static = @()
        } else {
            $global:OgkTestSimState.Dns[$norm][$AddressFamily].Static = @($ServerAddresses)
        }
    }
    Mock Get-OgkFirewallRules {
        return @($global:OgkTestSimState.FirewallRules | Where-Object { $_.Group -eq $Group })
    }
    Mock Remove-OgkFirewallRules {
        $global:OgkTestSimState.FirewallRemoveCalls++
        $global:OgkTestSimState.FirewallMutations++
        $names = @($Rules | ForEach-Object { $_.Name })
        $global:OgkTestSimState.FirewallRules = @($global:OgkTestSimState.FirewallRules | Where-Object { $names -notcontains $_.Name })
    }
    Mock New-OgkFirewallRule {
        $global:OgkTestSimState.FirewallCreateCalls++
        $global:OgkTestSimState.FirewallMutations++
        $global:OgkTestSimState.FirewallRules += [PSCustomObject]$RuleParams
    }
    Mock Confirm-OgkAction {
        if ($null -ne $global:OgkTestSimState.ConfirmDecider) {
            return [bool](& $global:OgkTestSimState.ConfirmDecider $Target $Action)
        }
        return $Cmdlet.ShouldProcess($Target, $Action)
    }
    Mock Read-OgkTextFile {
        if ($global:OgkTestSimState.FailNextRead) {
            throw (New-Object System.UnauthorizedAccessException "Simulated access denied reading backup")
        }
        return (Get-Content -Path $Path -Raw -Encoding UTF8 -ErrorAction Stop)
    }
    Mock Write-OgkTextFile {
        if ($global:OgkTestSimState.FailNextWrite) {
            throw "Simulated disk full"
        }
        $payloadToWrite = $Content
        if ($null -ne $global:OgkTestSimState.CorruptNextTempWriteContent) {
            $payloadToWrite = [string]$global:OgkTestSimState.CorruptNextTempWriteContent
            $global:OgkTestSimState.CorruptNextTempWriteContent = $null
        }
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::WriteAllText($Path, $payloadToWrite, $utf8NoBom)
    }
}

Describe "OGK DNS Backup & Firewall Scripts (M2 & M3)" {
    AfterEach {
        $global:OgkTestSimState = $null
    }

    It "1. Restores DHCP automatic DNS (with active DHCP addresses) back to Automatic" {
        $state = New-MockSimState
        Add-SimAdapter -State $state -Name "Wi-Fi" -IfIndex 12 -Guid "{11111111-1111-1111-1111-111111111111}" `
            -IPv4Static @() -IPv4Observed @("192.168.1.1", "8.8.8.8") `
            -IPv6Static @() -IPv6Observed @("fe80::1")
        Register-SimMocks -State $state
        $backupPath = Join-Path $TestDrive "dns_auto.json"

        & $lockScript -BackupPath $backupPath
        $state.Dns["{11111111-1111-1111-1111-111111111111}"].IPv4.Static -join "," | Should Be "127.0.0.1"

        $saved = Read-OgkDnsBackup -BackupPath $backupPath
        $saved.SchemaVersion | Should Be 2
        $saved.Entries[0].IPv4.Mode | Should Be "Automatic"
        $saved.Entries[0].IPv6.Mode | Should Be "Automatic"

        & $restoreScript -BackupPath $backupPath -RemoveBackup
        @($state.Dns["{11111111-1111-1111-1111-111111111111}"].IPv4.Static).Count | Should Be 0
        @($state.Dns["{11111111-1111-1111-1111-111111111111}"].IPv6.Static).Count | Should Be 0
        $backupPath | Should Not Exist
        $state.FirewallRules.Count | Should Be 0
    }

    It "2. Restores multi-address static DNS for IPv4 and IPv6 in exact order" {
        $state = New-MockSimState
        $guid = "{22222222-2222-2222-2222-222222222222}"
        Add-SimAdapter -State $state -Name "Ethernet" -IfIndex 7 -Guid $guid `
            -IPv4Static @("9.9.9.9", "1.1.1.1", "8.8.4.4") `
            -IPv6Static @("2620:fe::fe", "2001:4860:4860::8888")
        Register-SimMocks -State $state
        $backupPath = Join-Path $TestDrive "dns_static.json"

        & $lockScript -BackupPath $backupPath
        & $restoreScript -BackupPath $backupPath -RemoveBackup

        ($state.Dns[$guid].IPv4.Static -join ",") | Should Be "9.9.9.9,1.1.1.1,8.8.4.4"
        ($state.Dns[$guid].IPv6.Static -join ",") | Should Be "2620:fe::fe,2001:4860:4860::8888"
        $backupPath | Should Not Exist
    }

    It "3. Preserves mixed IPv4/IPv6 modes independently (both combinations)" {
        $state = New-MockSimState
        $guidA = "{33333333-3333-3333-3333-333333333333}"
        $guidB = "{44444444-4444-4444-4444-444444444444}"
        Add-SimAdapter -State $state -Name "Wi-Fi" -IfIndex 3 -Guid $guidA `
            -IPv4Static @("1.1.1.1", "1.0.0.1") `
            -IPv6Static @() -IPv6Observed @("fe80::1")
        Add-SimAdapter -State $state -Name "Ethernet" -IfIndex 4 -Guid $guidB `
            -IPv4Static @() -IPv4Observed @("192.168.10.1") `
            -IPv6Static @("2606:4700:4700::1111")
        Register-SimMocks -State $state
        $backupPath = Join-Path $TestDrive "dns_mixed.json"

        & $lockScript -BackupPath $backupPath
        & $restoreScript -BackupPath $backupPath

        ($state.Dns[$guidA].IPv4.Static -join ",") | Should Be "1.1.1.1,1.0.0.1"
        @($state.Dns[$guidA].IPv6.Static).Count | Should Be 0
        @($state.Dns[$guidB].IPv4.Static).Count | Should Be 0
        ($state.Dns[$guidB].IPv6.Static -join ",") | Should Be "2606:4700:4700::1111"
    }

    It "4. Merges newly attached Ethernet while keeping original Wi-Fi DNS" {
        $state = New-MockSimState
        $guidWifi = "{55555555-5555-5555-5555-555555555555}"
        $guidEth = "{66666666-6666-6666-6666-666666666666}"
        Add-SimAdapter -State $state -Name "Wi-Fi" -IfIndex 5 -Guid $guidWifi -IPv4Static @("8.8.8.8")
        Register-SimMocks -State $state
        $backupPath = Join-Path $TestDrive "dns_merge.json"

        & $lockScript -BackupPath $backupPath
        # Plug in Ethernet after Wi-Fi is already locked to 127.0.0.1.
        Add-SimAdapter -State $state -Name "Ethernet" -IfIndex 6 -Guid $guidEth -IPv4Static @("9.9.9.9", "1.1.1.1")
        & $lockScript -BackupPath $backupPath

        $saved = Read-OgkDnsBackup -BackupPath $backupPath
        $saved.Entries.Count | Should Be 2
        $wifiEntry = $saved.Entries | Where-Object { $_.InterfaceGuid -eq $guidWifi }
        $ethEntry = $saved.Entries | Where-Object { $_.InterfaceGuid -eq $guidEth }
        ($wifiEntry.IPv4.Servers -join ",") | Should Be "8.8.8.8"
        ($ethEntry.IPv4.Servers -join ",") | Should Be "9.9.9.9,1.1.1.1"
    }

    It "5. Repeat lock does not overwrite original backup; ForceBackup warns on loopback" {
        $state = New-MockSimState
        $guid = "{77777777-7777-7777-7777-777777777777}"
        Add-SimAdapter -State $state -Name "Wi-Fi" -IfIndex 8 -Guid $guid -IPv4Static @("1.1.1.1")
        Register-SimMocks -State $state
        $backupPath = Join-Path $TestDrive "dns_repeat.json"

        & $lockScript -BackupPath $backupPath
        & $lockScript -BackupPath $backupPath

        $saved = Read-OgkDnsBackup -BackupPath $backupPath
        ($saved.Entries[0].IPv4.Servers -join ",") | Should Be "1.1.1.1"

        $warnings = @(& $lockScript -BackupPath $backupPath -ForceBackup 3>&1 | Where-Object { $_ -is [System.Management.Automation.WarningRecord] })
        $warnings.Count | Should BeGreaterThan 0
        ($warnings[0].Message) | Should Match "loopback"
    }

    It "6. Matches by InterfaceGuid on index change and never touches reused index of unplugged adapter" {
        $state = New-MockSimState
        $guidA = "{88888888-8888-8888-8888-888888888888}"
        $guidB = "{99999999-9999-9999-9999-999999999999}"
        $guidC = "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}"
        Add-SimAdapter -State $state -Name "Wi-Fi" -IfIndex 10 -Guid $guidA -IPv4Static @("8.8.8.8")
        Add-SimAdapter -State $state -Name "USB-LAN" -IfIndex 20 -Guid $guidB -IPv4Static @("9.9.9.9")
        Register-SimMocks -State $state
        $backupPath = Join-Path $TestDrive "dns_guid.json"

        & $lockScript -BackupPath $backupPath

        # Simulate Wi-Fi index changed (10 -> 30), USB-LAN unplugged, and a new adapter reusing index 20!
        $state.Adapters = @()
        Add-SimAdapter -State $state -Name "Wi-Fi" -IfIndex 30 -Guid $guidA -IPv4Static @("127.0.0.1")
        Add-SimAdapter -State $state -Name "Other-NIC" -IfIndex 20 -Guid $guidC -IPv4Static @("4.4.2.2")

        $warnings = @(& $restoreScript -BackupPath $backupPath -RemoveBackup 3>&1 | Where-Object { $_ -is [System.Management.Automation.WarningRecord] })
        $warnings.Count | Should BeGreaterThan 0

        ($state.Dns[$guidA].IPv4.Static -join ",") | Should Be "8.8.8.8"
        ($state.Dns[$guidC].IPv4.Static -join ",") | Should Be "4.4.2.2"
        $backupPath | Should Exist
        $remaining = Read-OgkDnsBackup -BackupPath $backupPath
        $remaining.Entries.Count | Should Be 1
        $remaining.Entries[0].InterfaceGuid | Should Be $guidB
    }

    It "7a. R6: Handles legacy v1 backup with warning and restores by alias" {
        $state = New-MockSimState
        $guid = "{BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB}"
        Add-SimAdapter -State $state -Name "Wi-Fi" -IfIndex 11 -Guid $guid -IPv4Static @("127.0.0.1")
        Register-SimMocks -State $state

        $legacyPath = Join-Path $TestDrive "dns_v1.json"
        '[{"InterfaceAlias":"Wi-Fi","InterfaceIndex":99,"IPv4Servers":["1.1.1.1","8.8.8.8"],"IPv6Servers":[]}]' | Set-Content -Path $legacyPath -Encoding UTF8
        $warnings = @(& $restoreScript -BackupPath $legacyPath 3>&1 | Where-Object { $_ -is [System.Management.Automation.WarningRecord] })
        $warnings.Count | Should BeGreaterThan 0
        ($state.Dns[$guid].IPv4.Static -join ",") | Should Be "1.1.1.1,8.8.8.8"
    }

    It "7b. R6: Stops lock before mutating DNS or Firewall on corrupt JSON" {
        $state = New-MockSimState
        $guid = "{BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBB02}"
        Add-SimAdapter -State $state -Name "Wi-Fi" -IfIndex 11 -Guid $guid -IPv4Static @("8.8.8.8")
        Register-SimMocks -State $state

        $corruptPath = Join-Path $TestDrive "dns_corrupt.json"
        "{ not valid json" | Set-Content -Path $corruptPath -Encoding UTF8
        $caught = $null
        try {
            & $lockScript -BackupPath $corruptPath
        } catch {
            $caught = $_
        }
        $caught | Should Not BeNullOrEmpty
        $caught.Exception.Message | Should Match "khong phai JSON hop le"
        $state.DnsMutations | Should Be 0
        $state.FirewallRemoveCalls | Should Be 0
        $state.FirewallCreateCalls | Should Be 0
        ($state.Dns[$guid].IPv4.Static -join ",") | Should Be "8.8.8.8"
        @(Get-ChildItem -Path $TestDrive -Filter "dns_corrupt.json.tmp.*").Count | Should Be 0
    }

    It "7c. R6: Stops lock before mutating DNS or Firewall on atomic write failure" {
        $state = New-MockSimState
        $guid = "{BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBB03}"
        Add-SimAdapter -State $state -Name "Wi-Fi" -IfIndex 11 -Guid $guid -IPv4Static @("8.8.8.8")
        Register-SimMocks -State $state

        $failPath = Join-Path $TestDrive "dns_failwrite.json"
        $state.FailNextWrite = $true
        $caught = $null
        try {
            & $lockScript -BackupPath $failPath
        } catch {
            $caught = $_
        } finally {
            $state.FailNextWrite = $false
        }
        $caught | Should Not BeNullOrEmpty
        $caught.Exception.Message | Should Match "Simulated disk full"
        $state.DnsMutations | Should Be 0
        $state.FirewallRemoveCalls | Should Be 0
        $state.FirewallCreateCalls | Should Be 0
        ($state.Dns[$guid].IPv4.Static -join ",") | Should Be "8.8.8.8"
        @(Get-ChildItem -Path $TestDrive -Filter "dns_failwrite.json.tmp.*").Count | Should Be 0
    }

    It "8. Partial restore with -InterfaceAlias and -RemoveBackup keeps un-restored adapters" {
        $state = New-MockSimState
        $guidWifi = "{CCCCCCCC-CCCC-CCCC-CCCC-CCCCCCCCCCCC}"
        $guidEth = "{DDDDDDDD-DDDD-DDDD-DDDD-DDDDDDDDDDDD}"
        Add-SimAdapter -State $state -Name "Wi-Fi" -IfIndex 14 -Guid $guidWifi -IPv4Static @("1.1.1.1")
        Add-SimAdapter -State $state -Name "Ethernet" -IfIndex 15 -Guid $guidEth -IPv4Static @("8.8.8.8")
        Register-SimMocks -State $state
        $backupPath = Join-Path $TestDrive "dns_partial.json"

        & $lockScript -BackupPath $backupPath
        & $restoreScript -BackupPath $backupPath -InterfaceAlias @("Wi-Fi") -RemoveBackup

        ($state.Dns[$guidWifi].IPv4.Static -join ",") | Should Be "1.1.1.1"
        ($state.Dns[$guidEth].IPv4.Static -join ",") | Should Be "127.0.0.1"
        $backupPath | Should Exist
        $left = Read-OgkDnsBackup -BackupPath $backupPath
        $left.Entries.Count | Should Be 1
        $left.Entries[0].InterfaceAlias | Should Be "Ethernet"

        & $restoreScript -BackupPath $backupPath -InterfaceAlias @("Ethernet") -RemoveBackup
        ($state.Dns[$guidEth].IPv4.Static -join ",") | Should Be "8.8.8.8"
        $backupPath | Should Not Exist
    }

    It "9. -WhatIf makes zero file, DNS, or Firewall mutations" {
        $state = New-MockSimState
        $guid = "{EEEEEEEE-EEEE-EEEE-EEEE-EEEEEEEEEEEE}"
        Add-SimAdapter -State $state -Name "Wi-Fi" -IfIndex 16 -Guid $guid -IPv4Static @("8.8.8.8")
        Register-SimMocks -State $state
        $whatIfBackup = Join-Path $TestDrive "dns_whatif.json"

        & $lockScript -BackupPath $whatIfBackup -WhatIf
        $whatIfBackup | Should Not Exist
        $state.DnsMutations | Should Be 0
        $state.FirewallMutations | Should Be 0
        ($state.Dns[$guid].IPv4.Static -join ",") | Should Be "8.8.8.8"

        # Now lock for real, then run restore -WhatIf and assert zero changes.
        & $lockScript -BackupPath $whatIfBackup
        $dnsAfterLock = $state.DnsMutations
        $fwAfterLock = $state.FirewallMutations

        & $restoreScript -BackupPath $whatIfBackup -RemoveBackup -WhatIf
        $whatIfBackup | Should Exist
        $state.DnsMutations | Should Be $dnsAfterLock
        $state.FirewallMutations | Should Be $fwAfterLock
        ($state.Dns[$guid].IPv4.Static -join ",") | Should Be "127.0.0.1"
    }

    It "10. R1: Invalid backups (corrupt JSON, empty, unreadable, unsupported schema) preserve Firewall, DNS, and backup content; valid backup still restores" {
        $guid = "{10101010-1010-1010-1010-101010101010}"
        $invalidCases = @(
            @{ Name = "corrupt"; Content = "{ not valid json"; FailRead = $false; Pattern = "khong phai JSON hop le" },
            @{ Name = "empty"; Content = "   "; FailRead = $false; Pattern = "Tep sao luu DNS rong" },
            @{ Name = "unreadable"; Content = '{"SchemaVersion":2,"Adapters":[]}'; FailRead = $true; Pattern = "Simulated access denied" },
            @{ Name = "badschema"; Content = '{"SchemaVersion":99,"Adapters":[]}'; FailRead = $false; Pattern = "schema backup DNS khong duoc ho tro" }
        )

        foreach ($case in $invalidCases) {
            $state = New-MockSimState
            Add-SimAdapter -State $state -Name "Wi-Fi" -IfIndex 21 -Guid $guid -IPv4Static @("127.0.0.1")
            $state.FirewallRules = @([PSCustomObject]@{ Name = "OGK-Block-Out-DNS-UDP-53"; Group = "OGK-DNS-Guard" })
            Register-SimMocks -State $state

            $path = Join-Path $TestDrive ("r1_" + $case.Name + ".json")
            [System.IO.File]::WriteAllText($path, $case.Content, (New-Object System.Text.UTF8Encoding($false)))
            $beforeText = [System.IO.File]::ReadAllText($path, (New-Object System.Text.UTF8Encoding($false)))

            $state.FailNextRead = $case.FailRead
            $caught = $null
            try {
                & $restoreScript -BackupPath $path -RemoveBackup
            } catch {
                $caught = $_
            } finally {
                $state.FailNextRead = $false
            }

            $caught | Should Not BeNullOrEmpty
            $caught.Exception.Message | Should Match $case.Pattern
            $state.DnsMutations | Should Be 0
            $state.FirewallRemoveCalls | Should Be 0
            $state.FirewallCreateCalls | Should Be 0
            $state.FirewallRules.Count | Should Be 1
            ($state.Dns[$guid].IPv4.Static -join ",") | Should Be "127.0.0.1"
            $path | Should Exist
            $afterText = [System.IO.File]::ReadAllText($path, (New-Object System.Text.UTF8Encoding($false)))
            $afterText | Should Be $beforeText
        }

        # Control case: valid backup restores DNS, removes Firewall, and deletes backup with -RemoveBackup.
        $okState = New-MockSimState
        Add-SimAdapter -State $okState -Name "Wi-Fi" -IfIndex 21 -Guid $guid -IPv4Static @("8.8.8.8")
        Register-SimMocks -State $okState
        $okPath = Join-Path $TestDrive "r1_valid.json"
        & $lockScript -BackupPath $okPath
        & $restoreScript -BackupPath $okPath -RemoveBackup
        ($okState.Dns[$guid].IPv4.Static -join ",") | Should Be "8.8.8.8"
        $okState.FirewallRules.Count | Should Be 0
        $okPath | Should Not Exist
    }

    It "11. R1: Non-matching -InterfaceAlias filter does not delete machine-wide Firewall rules" {
        $state = New-MockSimState
        $guid = "{11111111-2222-3333-4444-555555555555}"
        Add-SimAdapter -State $state -Name "Wi-Fi" -IfIndex 22 -Guid $guid -IPv4Static @("8.8.8.8")
        Register-SimMocks -State $state
        $backupPath = Join-Path $TestDrive "r1_filter.json"

        & $lockScript -BackupPath $backupPath
        $dnsBefore = $state.DnsMutations
        $fwRemoveBefore = $state.FirewallRemoveCalls
        $rulesBefore = $state.FirewallRules.Count
        $rulesBefore | Should BeGreaterThan 0

        # Non-matching filter in backup mode
        $warnings1 = @(& $restoreScript -BackupPath $backupPath -InterfaceAlias @("NonExistent") -RemoveBackup 3>&1 | Where-Object { $_ -is [System.Management.Automation.WarningRecord] })
        $warnings1.Count | Should BeGreaterThan 0
        $state.DnsMutations | Should Be $dnsBefore
        $state.FirewallRemoveCalls | Should Be $fwRemoveBefore
        $state.FirewallRules.Count | Should Be $rulesBefore
        $backupPath | Should Exist

        # Non-matching filter in -ResetToDhcp mode
        $warnings2 = @(& $restoreScript -ResetToDhcp -InterfaceAlias @("NonExistent") 3>&1 | Where-Object { $_ -is [System.Management.Automation.WarningRecord] })
        $warnings2.Count | Should BeGreaterThan 0
        $state.DnsMutations | Should Be $dnsBefore
        $state.FirewallRemoveCalls | Should Be $fwRemoveBefore
        $state.FirewallRules.Count | Should Be $rulesBefore
    }

    It "12. R2: Declining mandatory backup step aborts lock (first lock, new adapter, -ForceBackup) while accepting succeeds" {
        $guidWifi = "{12121212-1212-1212-1212-121212121211}"
        $guidEth = "{12121212-1212-1212-1212-121212121212}"

        # (a) First lock: decline creating backup directory -> zero mutations
        $state = New-MockSimState
        Add-SimAdapter -State $state -Name "Wi-Fi" -IfIndex 31 -Guid $guidWifi -IPv4Static @("8.8.8.8")
        $state.ConfirmDecider = { param($Target, $Action) return ($Action -notmatch "Tao thu muc") }
        Register-SimMocks -State $state
        $nestedPath = Join-Path (Join-Path $TestDrive "new_subdir") "dns_r2.json"

        $wDir = @(& $lockScript -BackupPath $nestedPath 3>&1 | Where-Object { $_ -is [System.Management.Automation.WarningRecord] })
        $wDir.Count | Should BeGreaterThan 0
        $nestedPath | Should Not Exist
        $state.DnsMutations | Should Be 0
        $state.FirewallCreateCalls | Should Be 0
        ($state.Dns[$guidWifi].IPv4.Static -join ",") | Should Be "8.8.8.8"

        # (b) First lock: allow directory, decline backup write -> zero mutations
        $backupPath = Join-Path $TestDrive "dns_r2_main.json"
        $state.ConfirmDecider = { param($Target, $Action) return ($Action -notmatch "Ghi nguyen tu") }
        $wWrite = @(& $lockScript -BackupPath $backupPath 3>&1 | Where-Object { $_ -is [System.Management.Automation.WarningRecord] })
        $wWrite.Count | Should BeGreaterThan 0
        $backupPath | Should Not Exist
        $state.DnsMutations | Should Be 0
        $state.FirewallCreateCalls | Should Be 0
        ($state.Dns[$guidWifi].IPv4.Static -join ",") | Should Be "8.8.8.8"

        # (c) First lock accepted -> succeeds
        $state.ConfirmDecider = { param($Target, $Action) return $true }
        & $lockScript -BackupPath $backupPath
        $backupPath | Should Exist
        ($state.Dns[$guidWifi].IPv4.Static -join ",") | Should Be "127.0.0.1"
        $state.FirewallRules.Count | Should BeGreaterThan 0
        $origBackupText = [System.IO.File]::ReadAllText($backupPath, (New-Object System.Text.UTF8Encoding($false)))

        # (d) Add Ethernet and decline updated backup write -> zero DNS/FW mutations, original backup intact
        Add-SimAdapter -State $state -Name "Ethernet" -IfIndex 32 -Guid $guidEth -IPv4Static @("9.9.9.9")
        $dnsBefore = $state.DnsMutations
        $fwBefore = $state.FirewallMutations
        $state.ConfirmDecider = { param($Target, $Action) return ($Action -notmatch "Ghi nguyen tu") }
        $wMerge = @(& $lockScript -BackupPath $backupPath 3>&1 | Where-Object { $_ -is [System.Management.Automation.WarningRecord] })
        $wMerge.Count | Should BeGreaterThan 0
        $state.DnsMutations | Should Be $dnsBefore
        $state.FirewallMutations | Should Be $fwBefore
        ($state.Dns[$guidEth].IPv4.Static -join ",") | Should Be "9.9.9.9"
        [System.IO.File]::ReadAllText($backupPath, (New-Object System.Text.UTF8Encoding($false))) | Should Be $origBackupText

        # (e) -ForceBackup declined -> zero DNS/FW mutations, original backup intact
        $state.ConfirmDecider = { param($Target, $Action) return ($Action -notmatch "Ghi nguyen tu") }
        $wForce = @(& $lockScript -BackupPath $backupPath -InterfaceAlias @("Wi-Fi") -ForceBackup 3>&1 | Where-Object { $_ -is [System.Management.Automation.WarningRecord] })
        $wForce.Count | Should BeGreaterThan 0
        $state.DnsMutations | Should Be $dnsBefore
        $state.FirewallMutations | Should Be $fwBefore
        [System.IO.File]::ReadAllText($backupPath, (New-Object System.Text.UTF8Encoding($false))) | Should Be $origBackupText
    }

    It "13. R4: Partial restore preserves original IPv4+IPv6 entry on decline, write error, or verification mismatch and deletes backup only after full restore" {
        $state = New-MockSimState
        $guidA = "{13131313-1313-1313-1313-131313131311}"
        $guidB = "{13131313-1313-1313-1313-131313131312}"
        Add-SimAdapter -State $state -Name "CardA" -IfIndex 41 -Guid $guidA `
            -IPv4Static @("1.1.1.1") -IPv6Static @("2606:4700:4700::1111")
        Add-SimAdapter -State $state -Name "CardB" -IfIndex 42 -Guid $guidB `
            -IPv4Static @("8.8.8.8", "8.8.4.4") -IPv6Static @("2001:4860:4860::8888")
        Register-SimMocks -State $state
        $backupPath = Join-Path $TestDrive "dns_r4.json"

        & $lockScript -BackupPath $backupPath

        # (a) Allow CardA completely, decline IPv6 of CardB -> CardB keeps BOTH original IPv4 and IPv6 in backup
        $state.ConfirmDecider = {
            param($Target, $Action)
            if ($Target -eq "CardB" -and $Action -match "IPv6") { return $false }
            return $true
        }
        & $restoreScript -BackupPath $backupPath -RemoveBackup
        ($state.Dns[$guidA].IPv4.Static -join ",") | Should Be "1.1.1.1"
        ($state.Dns[$guidA].IPv6.Static -join ",") | Should Be "2606:4700:4700::1111"
        $backupPath | Should Exist
        $rem1 = Read-OgkDnsBackup -BackupPath $backupPath
        $rem1.Entries.Count | Should Be 1
        $rem1.Entries[0].InterfaceGuid | Should Be $guidB
        ($rem1.Entries[0].IPv4.Servers -join ",") | Should Be "8.8.8.8,8.8.4.4"
        ($rem1.Entries[0].IPv6.Servers -join ",") | Should Be "2001:4860:4860::8888"

        # (b) Decline IPv4 of CardB -> CardB still preserved in backup
        $state.ConfirmDecider = {
            param($Target, $Action)
            if ($Target -eq "CardB" -and $Action -match "IPv4") { return $false }
            return $true
        }
        & $restoreScript -BackupPath $backupPath -RemoveBackup
        $backupPath | Should Exist
        $rem2 = Read-OgkDnsBackup -BackupPath $backupPath
        $rem2.Entries.Count | Should Be 1
        $rem2.Entries[0].InterfaceGuid | Should Be $guidB

        # (c) Write error on CardB IPv4 -> throws AND keeps CardB in backup
        $state.ConfirmDecider = { param($Target, $Action) return $true }
        $state.FailDnsSetPredicate = { param($Name, $Fam) return ($Name -eq "CardB" -and $Fam -eq "IPv4") }
        $caughtWrite = $null
        try {
            & $restoreScript -BackupPath $backupPath -RemoveBackup
        } catch {
            $caughtWrite = $_
        } finally {
            $state.FailDnsSetPredicate = $null
        }
        $caughtWrite | Should Not BeNullOrEmpty
        $caughtWrite.Exception.Message | Should Match "Simulated Set-OgkDnsServerAddress failure"
        $backupPath | Should Exist

        # (d) Post-restore verification mismatch on CardB IPv6 -> throws AND keeps CardB in backup
        $state.Dns[$guidB].IPv6.Static = @()
        $state.SkipDnsApplyPredicate = { param($Name, $Fam) return ($Name -eq "CardB" -and $Fam -eq "IPv6") }
        $caughtVerify = $null
        try {
            & $restoreScript -BackupPath $backupPath -RemoveBackup
        } catch {
            $caughtVerify = $_
        } finally {
            $state.SkipDnsApplyPredicate = $null
        }
        $caughtVerify | Should Not BeNullOrEmpty
        $caughtVerify.Exception.Message | Should Match "khong khop"
        $backupPath | Should Exist

        # (e) Final retry succeeds -> CardB restored and -RemoveBackup removes the file
        & $restoreScript -BackupPath $backupPath -RemoveBackup
        ($state.Dns[$guidB].IPv4.Static -join ",") | Should Be "8.8.8.8,8.8.4.4"
        ($state.Dns[$guidB].IPv6.Static -join ",") | Should Be "2001:4860:4860::8888"
        $backupPath | Should Not Exist
    }

    It "14. R4: Declining all restore steps preserves backup untouched even with -RemoveBackup" {
        $state = New-MockSimState
        $guid = "{14141414-1414-1414-1414-141414141414}"
        Add-SimAdapter -State $state -Name "Wi-Fi" -IfIndex 45 -Guid $guid -IPv4Static @("1.1.1.1")
        Register-SimMocks -State $state
        $backupPath = Join-Path $TestDrive "dns_r4_all_decline.json"

        & $lockScript -BackupPath $backupPath
        $beforeText = [System.IO.File]::ReadAllText($backupPath, (New-Object System.Text.UTF8Encoding($false)))
        $dnsBefore = $state.DnsMutations
        $fwBefore = $state.FirewallMutations

        $state.ConfirmDecider = { param($Target, $Action) return $false }
        & $restoreScript -BackupPath $backupPath -RemoveBackup

        $backupPath | Should Exist
        [System.IO.File]::ReadAllText($backupPath, (New-Object System.Text.UTF8Encoding($false))) | Should Be $beforeText
        $state.DnsMutations | Should Be $dnsBefore
        $state.FirewallMutations | Should Be $fwBefore
    }

    It "15. F1: Rejects invalid IPv4/IPv6 strings (not-an-ip, 192.0.2.999, 127.1, malformed IPv6) before any DNS or Firewall change" {
        $guid = "{15151515-1515-1515-1515-151515151515}"
        $cases = @(
            @{ Name = "notanip"; V4 = '{"Mode":"Static","Servers":["not-an-ip"]}'; V6 = '{"Mode":"Automatic","Servers":[]}'; Pattern = "Servers\[0\]" },
            @{ Name = "octet999"; V4 = '{"Mode":"Static","Servers":["192.0.2.999"]}'; V6 = '{"Mode":"Automatic","Servers":[]}'; Pattern = "Servers\[0\]" },
            @{ Name = "shortipv4"; V4 = '{"Mode":"Static","Servers":["127.1"]}'; V6 = '{"Mode":"Automatic","Servers":[]}'; Pattern = "4 octet" },
            @{ Name = "badipv6"; V4 = '{"Mode":"Automatic","Servers":[]}'; V6 = '{"Mode":"Static","Servers":["2001:db8:::1"]}'; Pattern = "IPv6.*Servers\[0\]" }
        )

        foreach ($case in $cases) {
            $state = New-MockSimState
            Add-SimAdapter -State $state -Name "Mock" -IfIndex 51 -Guid $guid -IPv4Static @("127.0.0.1")
            $state.FirewallRules = @([PSCustomObject]@{ Name = "OGK-Block-Out-DNS-UDP-53"; Group = "OGK-DNS-Guard" })
            Register-SimMocks -State $state

            $json = "{`"SchemaVersion`":2,`"Adapters`":[{`"InterfaceGuid`":`"$guid`",`"InterfaceAlias`":`"Mock`",`"IPv4`":$($case.V4),`"IPv6`":$($case.V6)}]}"
            $path = Join-Path $TestDrive ("f1_" + $case.Name + ".json")
            [System.IO.File]::WriteAllText($path, $json, (New-Object System.Text.UTF8Encoding($false)))

            $caughtRestore = $null
            try {
                & $restoreScript -BackupPath $path -RemoveBackup
            } catch {
                $caughtRestore = $_
            }
            $caughtRestore | Should Not BeNullOrEmpty
            $caughtRestore.Exception.Message | Should Match $case.Pattern
            $state.DnsMutations | Should Be 0
            $state.FirewallRemoveCalls | Should Be 0
            $state.FirewallCreateCalls | Should Be 0
            $state.FirewallRules.Count | Should Be 1
            ($state.Dns[$guid].IPv4.Static -join ",") | Should Be "127.0.0.1"

            $caughtLock = $null
            try {
                & $lockScript -BackupPath $path
            } catch {
                $caughtLock = $_
            }
            $caughtLock | Should Not BeNullOrEmpty
            $caughtLock.Exception.Message | Should Match $case.Pattern
            $state.DnsMutations | Should Be 0
            $state.FirewallRemoveCalls | Should Be 0
            $state.FirewallCreateCalls | Should Be 0
        }
    }

    It "16. F1: Rejects cross-family DNS addresses (IPv6 in IPv4 and IPv4 in IPv6) for both v1 and v2" {
        $guid = "{16161616-1616-1616-1616-161616161616}"
        $cases = @(
            @{ Name = "v2_v6_in_v4"; Json = "{`"SchemaVersion`":2,`"Adapters`":[{`"InterfaceGuid`":`"$guid`",`"InterfaceAlias`":`"Mock`",`"IPv4`":{`"Mode`":`"Static`",`"Servers`":[`"2001:4860:4860::8888`"]},`"IPv6`":{`"Mode`":`"Automatic`",`"Servers`":[]}}]}"; Pattern = "ho IPv4.*InterNetwork" },
            @{ Name = "v2_v4_in_v6"; Json = "{`"SchemaVersion`":2,`"Adapters`":[{`"InterfaceGuid`":`"$guid`",`"InterfaceAlias`":`"Mock`",`"IPv4`":{`"Mode`":`"Automatic`",`"Servers`":[]},`"IPv6`":{`"Mode`":`"Static`",`"Servers`":[`"8.8.8.8`"]}}]}"; Pattern = "ho IPv6.*InterNetworkV6" },
            @{ Name = "v1_v6_in_v4"; Json = "[{`"InterfaceAlias`":`"Mock`",`"InterfaceIndex`":52,`"IPv4Servers`":[`"2606:4700:4700::1111`"],`"IPv6Servers`":[]}]"; Pattern = "ho IPv4.*IPv4Servers\[0\].*InterNetwork" },
            @{ Name = "v1_v4_in_v6"; Json = "[{`"InterfaceAlias`":`"Mock`",`"InterfaceIndex`":52,`"IPv4Servers`":[],`"IPv6Servers`":[`"1.1.1.1`"]}]"; Pattern = "ho IPv6.*IPv6Servers\[0\].*InterNetworkV6" }
        )

        foreach ($case in $cases) {
            $state = New-MockSimState
            Add-SimAdapter -State $state -Name "Mock" -IfIndex 52 -Guid $guid -IPv4Static @("127.0.0.1")
            $state.FirewallRules = @([PSCustomObject]@{ Name = "OGK-Block-Out-DNS-UDP-53"; Group = "OGK-DNS-Guard" })
            Register-SimMocks -State $state

            $path = Join-Path $TestDrive ("f1_fam_" + $case.Name + ".json")
            [System.IO.File]::WriteAllText($path, $case.Json, (New-Object System.Text.UTF8Encoding($false)))

            $caught = $null
            try {
                & $restoreScript -BackupPath $path -RemoveBackup
            } catch {
                $caught = $_
            }
            $caught | Should Not BeNullOrEmpty
            $caught.Exception.Message | Should Match $case.Pattern
            $state.DnsMutations | Should Be 0
            $state.FirewallRemoveCalls | Should Be 0
            $state.FirewallCreateCalls | Should Be 0
            $state.FirewallRules.Count | Should Be 1
        }
    }

    It "17. F1: Rejects mixed valid + null, empty/whitespace, or numeric elements without filtering them out" {
        $guid = "{17171717-1717-1717-1717-171717171717}"
        $cases = @(
            @{ Name = "null_elem"; Servers = '["8.8.8.8", null]'; Pattern = "Servers\[1\].*null" },
            @{ Name = "empty_elem"; Servers = '["8.8.8.8", ""]'; Pattern = "Servers\[1\].*rong" },
            @{ Name = "space_elem"; Servers = '["8.8.8.8", "   "]'; Pattern = "Servers\[1\].*khoang trang" },
            @{ Name = "num_elem"; Servers = '["8.8.8.8", 12345]'; Pattern = "Servers\[1\].*sai kieu" }
        )

        foreach ($case in $cases) {
            $state = New-MockSimState
            Add-SimAdapter -State $state -Name "Mock" -IfIndex 53 -Guid $guid -IPv4Static @("127.0.0.1")
            $state.FirewallRules = @([PSCustomObject]@{ Name = "OGK-Block-Out-DNS-UDP-53"; Group = "OGK-DNS-Guard" })
            Register-SimMocks -State $state

            $json = "{`"SchemaVersion`":2,`"Adapters`":[{`"InterfaceGuid`":`"$guid`",`"InterfaceAlias`":`"Mock`",`"IPv4`":{`"Mode`":`"Static`",`"Servers`":$($case.Servers)},`"IPv6`":{`"Mode`":`"Automatic`",`"Servers`":[]}}]}"
            $path = Join-Path $TestDrive ("f1_mix_" + $case.Name + ".json")
            [System.IO.File]::WriteAllText($path, $json, (New-Object System.Text.UTF8Encoding($false)))

            $caught = $null
            try {
                & $restoreScript -BackupPath $path -RemoveBackup
            } catch {
                $caught = $_
            }
            $caught | Should Not BeNullOrEmpty
            $caught.Exception.Message | Should Match $case.Pattern
            $state.DnsMutations | Should Be 0
            $state.FirewallRemoveCalls | Should Be 0
            $state.FirewallCreateCalls | Should Be 0
        }
    }

    It "18. F1: Valid Card A + invalid last element on Card B aborts before touching Card A or Firewall" {
        $state = New-MockSimState
        $guidA = "{18181818-1818-1818-1818-181818181811}"
        $guidB = "{18181818-1818-1818-1818-181818181812}"
        Add-SimAdapter -State $state -Name "CardA" -IfIndex 54 -Guid $guidA -IPv4Static @("127.0.0.1")
        Add-SimAdapter -State $state -Name "CardB" -IfIndex 55 -Guid $guidB -IPv4Static @("127.0.0.1")
        $state.FirewallRules = @([PSCustomObject]@{ Name = "OGK-Block-Out-DNS-UDP-53"; Group = "OGK-DNS-Guard" })
        Register-SimMocks -State $state

        $json = "{`"SchemaVersion`":2,`"Adapters`":[{`"InterfaceGuid`":`"$guidA`",`"InterfaceAlias`":`"CardA`",`"IPv4`":{`"Mode`":`"Static`",`"Servers`":[`"1.1.1.1`"]},`"IPv6`":{`"Mode`":`"Automatic`",`"Servers`":[]}},{`"InterfaceGuid`":`"$guidB`",`"InterfaceAlias`":`"CardB`",`"IPv4`":{`"Mode`":`"Static`",`"Servers`":[`"8.8.8.8`",`"bad-ip`"]},`"IPv6`":{`"Mode`":`"Automatic`",`"Servers`":[]}}]}"
        $path = Join-Path $TestDrive "f1_two_cards.json"
        [System.IO.File]::WriteAllText($path, $json, (New-Object System.Text.UTF8Encoding($false)))

        $caught = $null
        try {
            & $restoreScript -BackupPath $path -RemoveBackup
        } catch {
            $caught = $_
        }
        $caught | Should Not BeNullOrEmpty
        $caught.Exception.Message | Should Match "CardB.*IPv4.*Servers\[1\]"
        $state.DnsMutations | Should Be 0
        $state.FirewallRemoveCalls | Should Be 0
        $state.FirewallCreateCalls | Should Be 0
        ($state.Dns[$guidA].IPv4.Static -join ",") | Should Be "127.0.0.1"
        ($state.Dns[$guidB].IPv4.Static -join ",") | Should Be "127.0.0.1"
    }

    It "19. F1: Existing invalid backup stays byte-for-byte intact on lock and restore -RemoveBackup" {
        $state = New-MockSimState
        $guid = "{19191919-1919-1919-1919-191919191919}"
        Add-SimAdapter -State $state -Name "Mock" -IfIndex 56 -Guid $guid -IPv4Static @("127.0.0.1")
        $state.FirewallRules = @([PSCustomObject]@{ Name = "OGK-Block-Out-DNS-UDP-53"; Group = "OGK-DNS-Guard" })
        Register-SimMocks -State $state

        $path = Join-Path $TestDrive "f1_byte_intact.json"
        foreach ($address in @("[2001:db8::1]:443", "[::1]", "fe80::1%bogus", "fe80::1%", "fe80::1%4294967296")) {
            $v1 = @(@{ InterfaceAlias = "Mock"; InterfaceIndex = 56; IPv4Servers = @(); IPv6Servers = @($address) })
            $v2 = @{
                SchemaVersion = 2
                Adapters = @(@{
                    InterfaceGuid = $guid
                    InterfaceAlias = "Mock"
                    IPv4 = @{ Mode = "Automatic"; Servers = @() }
                    IPv6 = @{ Mode = "Static"; Servers = @($address) }
                })
            }
            foreach ($document in @(
                @{ Json = (ConvertTo-Json -InputObject $v1 -Depth 6); Field = 'IPv6Servers' }
                @{ Json = (ConvertTo-Json -InputObject $v2 -Depth 6); Field = 'Servers' }
            )) {
                [System.IO.File]::WriteAllText($path, $document.Json, (New-Object System.Text.UTF8Encoding($false)))
                $beforeBytes = [System.IO.File]::ReadAllBytes($path)

                foreach ($operation in @(
                    { & $restoreScript -BackupPath $path -RemoveBackup }
                    { & $lockScript -BackupPath $path }
                )) {
                    $caught = $null
                    try { & $operation } catch { $caught = $_ }
                    $caught | Should Not BeNullOrEmpty
                    $caught.Exception.Message | Should Match "IPv6.*$($document.Field)\[0\].*$([regex]::Escape($address))"
                    $path | Should Exist
                    ([System.BitConverter]::ToString([System.IO.File]::ReadAllBytes($path))) | Should Be ([System.BitConverter]::ToString($beforeBytes))
                    $state.DnsMutations | Should Be 0
                    $state.FirewallRemoveCalls | Should Be 0
                    $state.FirewallCreateCalls | Should Be 0
                }
            }
        }
    }

    It "20. F1: Invalid IP inside temp file before atomic replace preserves original backup and leaves no temp file" {
        $state = New-MockSimState
        $guidWifi = "{20202020-2020-2020-2020-202020202021}"
        $guidEth = "{20202020-2020-2020-2020-202020202022}"
        Add-SimAdapter -State $state -Name "Wi-Fi" -IfIndex 57 -Guid $guidWifi -IPv4Static @("8.8.8.8")
        Register-SimMocks -State $state
        $backupPath = Join-Path $TestDrive "f1_temp_verify.json"

        & $lockScript -BackupPath $backupPath
        $origBytes = [System.IO.File]::ReadAllBytes($backupPath)
        $dnsBefore = $state.DnsMutations
        $fwRemoveBefore = $state.FirewallRemoveCalls
        $fwCreateBefore = $state.FirewallCreateCalls

        # Attach Ethernet and inject bad IP into the temp file written during atomic backup update.
        Add-SimAdapter -State $state -Name "Ethernet" -IfIndex 58 -Guid $guidEth -IPv4Static @("9.9.9.9")
        $state.CorruptNextTempWriteContent = "{`"SchemaVersion`":2,`"Adapters`":[{`"InterfaceGuid`":`"$guidWifi`",`"InterfaceAlias`":`"Wi-Fi`",`"IPv4`":{`"Mode`":`"Static`",`"Servers`":[`"8.8.8.8`"]},`"IPv6`":{`"Mode`":`"Automatic`",`"Servers`":[]}},{`"InterfaceGuid`":`"$guidEth`",`"InterfaceAlias`":`"Ethernet`",`"IPv4`":{`"Mode`":`"Static`",`"Servers`":[`"127.1`"]},`"IPv6`":{`"Mode`":`"Automatic`",`"Servers`":[]}}]}"

        $caught = $null
        try {
            & $lockScript -BackupPath $backupPath
        } catch {
            $caught = $_
        }
        $caught | Should Not BeNullOrEmpty
        $caught.Exception.Message | Should Match "4 octet"
        $state.DnsMutations | Should Be $dnsBefore
        $state.FirewallRemoveCalls | Should Be $fwRemoveBefore
        $state.FirewallCreateCalls | Should Be $fwCreateBefore
        ([System.BitConverter]::ToString([System.IO.File]::ReadAllBytes($backupPath))) | Should Be ([System.BitConverter]::ToString($origBytes))
        @(Get-ChildItem -Path $TestDrive -Filter "f1_temp_verify.json.tmp.*").Count | Should Be 0

        $corruptBackup = @{
            SchemaVersion = 2
            Adapters = @(
                @{
                    InterfaceGuid = $guidWifi
                    InterfaceAlias = "Wi-Fi"
                    IPv4 = @{ Mode = "Static"; Servers = @("8.8.8.8") }
                    IPv6 = @{ Mode = "Automatic"; Servers = @() }
                }
                @{
                    InterfaceGuid = $guidEth
                    InterfaceAlias = "Ethernet"
                    IPv4 = @{ Mode = "Static"; Servers = @("9.9.9.9") }
                    IPv6 = @{ Mode = "Static"; Servers = @("[2001:db8::1]:443") }
                }
            )
        }
        $state.CorruptNextTempWriteContent = ConvertTo-Json -InputObject $corruptBackup -Depth 6
        $caught = $null
        try { & $lockScript -BackupPath $backupPath } catch { $caught = $_ }
        $caught | Should Not BeNullOrEmpty
        $caught.Exception.Message | Should Match 'IPv6.*Servers\[0\].*\[2001:db8::1\]:443'
        $state.DnsMutations | Should Be $dnsBefore
        $state.FirewallRemoveCalls | Should Be $fwRemoveBefore
        $state.FirewallCreateCalls | Should Be $fwCreateBefore
        ([System.BitConverter]::ToString([System.IO.File]::ReadAllBytes($backupPath))) | Should Be ([System.BitConverter]::ToString($origBytes))
        @(Get-ChildItem -Path $TestDrive -Filter "f1_temp_verify.json.tmp.*").Count | Should Be 0
    }

    It "21. F1: Valid v1, multi-address static IPv4, compressed and scoped IPv6, Automatic empty, and mixed modes restore accurately" {
        $state = New-MockSimState
        $guidA = "{21212121-2121-2121-2121-212121212121}"
        $guidB = "{21212121-2121-2121-2121-212121212122}"
        Add-SimAdapter -State $state -Name "Wi-Fi" -IfIndex 61 -Guid $guidA -IPv4Static @("127.0.0.1")
        Add-SimAdapter -State $state -Name "Ethernet" -IfIndex 62 -Guid $guidB -IPv4Static @("127.0.0.1")
        Register-SimMocks -State $state

        # (a) V2 with multi-address static IPv4, compressed + scoped IPv6, and Automatic empty
        $v2Json = "{`"SchemaVersion`":2,`"Adapters`":[{`"InterfaceGuid`":`"$guidA`",`"InterfaceAlias`":`"Wi-Fi`",`"IPv4`":{`"Mode`":`"Static`",`"Servers`":[`"9.9.9.9`",`"1.1.1.1`",`"8.8.4.4`"],`"ObservedServers`":[`"192.168.1.1`"]},`"IPv6`":{`"Mode`":`"Static`",`"Servers`":[`"2620:fe::fe`",`"fe80::1%12`"]}},{`"InterfaceGuid`":`"$guidB`",`"InterfaceAlias`":`"Ethernet`",`"IPv4`":{`"Mode`":`"Automatic`",`"Servers`":[],`"ObservedServers`":[`"10.0.0.1`"]},`"IPv6`":{`"Mode`":`"Automatic`",`"Servers`":[]}}]}"
        $v2Path = Join-Path $TestDrive "f1_valid_v2.json"
        [System.IO.File]::WriteAllText($v2Path, $v2Json, (New-Object System.Text.UTF8Encoding($false)))

        & $restoreScript -BackupPath $v2Path -RemoveBackup
        ($state.Dns[$guidA].IPv4.Static -join ",") | Should Be "9.9.9.9,1.1.1.1,8.8.4.4"
        ($state.Dns[$guidA].IPv6.Static -join ",") | Should Be "2620:fe::fe,fe80::1%12"
        @($state.Dns[$guidB].IPv4.Static).Count | Should Be 0
        @($state.Dns[$guidB].IPv6.Static).Count | Should Be 0
        $v2Path | Should Not Exist

        # (b) Valid v1 with IPv4 + compressed IPv6
        $v1Json = "[{`"InterfaceAlias`":`"Ethernet`",`"InterfaceIndex`":62,`"IPv4Servers`":[`"8.8.8.8`",`"1.0.0.1`"],`"IPv6Servers`":[`"2001:4860:4860::8888`",`"2001:db8::443`",`"::1`",`"::ffff:192.0.2.1`"]}]"
        $v1Path = Join-Path $TestDrive "f1_valid_v1.json"
        [System.IO.File]::WriteAllText($v1Path, $v1Json, (New-Object System.Text.UTF8Encoding($false)))

        & $restoreScript -BackupPath $v1Path
        ($state.Dns[$guidB].IPv4.Static -join ",") | Should Be "8.8.8.8,1.0.0.1"
        ($state.Dns[$guidB].IPv6.Static -join ",") | Should Be "2001:4860:4860::8888,2001:db8::443,::1,::ffff:192.0.2.1"
    }
}
