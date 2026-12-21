<#
.SYNOPSIS
    Cac ham dung chung de sao luu, kiem tra va khoi phuc cau hinh DNS/Firewall OGK.
.DESCRIPTION
    Boc cac lenh he thong Windows (NetAdapter, DnsClient, Firewall, Registry Tcpip/Tcpip6, File IO)
    va cung cap logic thuan cho dinh dang backup v2 (InterfaceGuid + che do Automatic/Static
    rieng cho IPv4 va IPv6), ghi nguyen tu co doc kiem tra lai, va ho tro doc backup v1 cu.
#>

function Get-OgkDnsBackupSchemaVersion {
    return 2
}

function Test-OgkIsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-OgkNetAdapters {
    return @(Get-NetAdapter)
}

function Get-OgkDnsServerAddress {
    param(
        [Parameter(Mandatory = $true)][int]$InterfaceIndex,
        [Parameter(Mandatory = $true)][ValidateSet("IPv4", "IPv6")][string]$AddressFamily
    )
    return Get-DnsClientServerAddress -InterfaceIndex $InterfaceIndex -AddressFamily $AddressFamily -ErrorAction SilentlyContinue
}

function Set-OgkDnsServerAddress {
    param(
        [Parameter(Mandatory = $false)]$InputObject,
        [Parameter(Mandatory = $true)][int]$InterfaceIndex,
        [Parameter(Mandatory = $true)][ValidateSet("IPv4", "IPv6")][string]$AddressFamily,
        [string[]]$ServerAddresses = @(),
        [switch]$ResetServerAddresses
    )
    if ($ResetServerAddresses) {
        if ($null -ne $InputObject) {
            Set-DnsClientServerAddress -InputObject $InputObject -ResetServerAddresses
        } else {
            Set-DnsClientServerAddress -InterfaceIndex $InterfaceIndex -ResetServerAddresses
        }
    } else {
        if ($null -ne $InputObject) {
            Set-DnsClientServerAddress -InputObject $InputObject -ServerAddresses $ServerAddresses
        } else {
            Set-DnsClientServerAddress -InterfaceIndex $InterfaceIndex -ServerAddresses $ServerAddresses
        }
    }
}

function Split-OgkNameServerList {
    param(
        [AllowNull()][string]$RawValue
    )
    if ([string]::IsNullOrWhiteSpace($RawValue)) {
        return @()
    }
    $items = @($RawValue -split "[,\s]+" | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne "" })
    return ,$items
}

function Get-OgkDnsStaticNameServer {
    param(
        [Parameter(Mandatory = $true)][string]$InterfaceGuid,
        [Parameter(Mandatory = $true)][ValidateSet("IPv4", "IPv6")][string]$AddressFamily
    )
    $normalizedGuid = Normalize-OgkInterfaceGuid -Guid $InterfaceGuid
    $serviceName = if ($AddressFamily -eq "IPv4") { "Tcpip" } else { "Tcpip6" }
    $regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\$serviceName\Parameters\Interfaces\$normalizedGuid"
    if (-not (Test-Path -Path $regPath)) {
        return @()
    }
    $props = Get-ItemProperty -Path $regPath -ErrorAction Stop
    if ($null -eq $props) {
        return @()
    }
    $rawNameServer = ""
    if ($props.PSObject.Properties.Match("NameServer").Count -gt 0 -and $null -ne $props.NameServer) {
        $rawNameServer = [string]$props.NameServer
    }
    if ($rawNameServer -eq "") {
        return @()
    }
    return (Split-OgkNameServerList -RawValue $rawNameServer)
}

function Get-OgkFirewallRules {
    param(
        [Parameter(Mandatory = $true)][string]$Group
    )
    return @(Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue)
}

function Remove-OgkFirewallRules {
    param(
        [Parameter(Mandatory = $true)][object[]]$Rules
    )
    $Rules | Remove-NetFirewallRule
}

function New-OgkFirewallRule {
    param(
        [Parameter(Mandatory = $true)][hashtable]$RuleParams
    )
    New-NetFirewallRule @RuleParams | Out-Null
}

function Confirm-OgkAction {
    param(
        [Parameter(Mandatory = $true)]$Cmdlet,
        [Parameter(Mandatory = $true)][string]$Target,
        [Parameter(Mandatory = $true)][string]$Action
    )
    return $Cmdlet.ShouldProcess($Target, $Action)
}

function Read-OgkTextFile {
    param(
        [Parameter(Mandatory = $true)][string]$Path
    )
    return (Get-Content -Path $Path -Raw -Encoding UTF8 -ErrorAction Stop)
}

function Write-OgkTextFile {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Content
    )
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Content, $utf8NoBom)
}

function Move-OgkFile {
    param(
        [Parameter(Mandatory = $true)][string]$SourcePath,
        [Parameter(Mandatory = $true)][string]$DestinationPath
    )
    Move-Item -Path $SourcePath -Destination $DestinationPath -Force
}

function Normalize-OgkInterfaceGuid {
    param(
        [AllowNull()][string]$Guid
    )
    if ([string]::IsNullOrWhiteSpace($Guid)) {
        return ""
    }
    $trimmed = $Guid.Trim().ToUpperInvariant()
    if (-not $trimmed.StartsWith("{")) {
        $trimmed = "{$trimmed"
    }
    if (-not $trimmed.EndsWith("}")) {
        $trimmed = "$trimmed}"
    }
    return $trimmed
}

function Test-OgkHasProperty {
    param(
        [Parameter(Mandatory = $true)]$Object,
        [Parameter(Mandatory = $true)][string]$PropertyName
    )
    if ($null -eq $Object) {
        return $false
    }
    return ($Object.PSObject.Properties.Match($PropertyName).Count -gt 0)
}

function Get-OgkAdapterDnsFamilyConfig {
    param(
        [Parameter(Mandatory = $true)]$Adapter,
        [Parameter(Mandatory = $true)][ValidateSet("IPv4", "IPv6")][string]$AddressFamily
    )
    $guid = Normalize-OgkInterfaceGuid -Guid ([string]$Adapter.InterfaceGuid)
    $staticServers = @(Get-OgkDnsStaticNameServer -InterfaceGuid $guid -AddressFamily $AddressFamily | ForEach-Object { [string]$_ } | Where-Object { $_ -ne "" })
    $dnsObj = Get-OgkDnsServerAddress -InterfaceIndex ([int]$Adapter.ifIndex) -AddressFamily $AddressFamily
    $observed = @()
    if ($null -ne $dnsObj -and (Test-OgkHasProperty -Object $dnsObj -PropertyName "ServerAddresses") -and $null -ne $dnsObj.ServerAddresses) {
        $observed = @($dnsObj.ServerAddresses | ForEach-Object { [string]$_ } | Where-Object { $_ -ne "" })
    }

    if ($staticServers.Count -gt 0) {
        return [PSCustomObject]@{
            Mode            = "Static"
            Servers         = @($staticServers)
            ObservedServers = @($observed)
        }
    }

    return [PSCustomObject]@{
        Mode            = "Automatic"
        Servers         = @()
        ObservedServers = @($observed)
    }
}

function Test-OgkIsLoopbackDnsList {
    param(
        [AllowEmptyCollection()][string[]]$Servers = @(),
        [string]$LockDnsAddress = "127.0.0.1"
    )
    foreach ($addr in $Servers) {
        if ([string]::IsNullOrWhiteSpace($addr)) {
            continue
        }
        $clean = $addr.Trim()
        if ($clean -eq $LockDnsAddress -or $clean -eq "127.0.0.1" -or $clean -eq "::1") {
            return $true
        }
    }
    return $false
}

function Test-OgkStringArrayEqual {
    param(
        [AllowEmptyCollection()][string[]]$Left = @(),
        [AllowEmptyCollection()][string[]]$Right = @()
    )
    if ($Left.Count -ne $Right.Count) {
        return $false
    }
    for ($i = 0; $i -lt $Left.Count; $i++) {
        if ([string]$Left[$i] -ne [string]$Right[$i]) {
            return $false
        }
    }
    return $true
}

function ConvertTo-OgkValidatedServerList {
    param(
        [AllowNull()]$RawValue,
        [Parameter(Mandatory = $true)][ValidateSet("IPv4", "IPv6")][string]$FamilyName,
        [Parameter(Mandatory = $true)][string]$FieldName,
        [Parameter(Mandatory = $true)][string]$AdapterLabel
    )
    if ($null -eq $RawValue) {
        return ,@()
    }
    if ($RawValue -isnot [System.Array]) {
        throw "Du lieu DNS khong hop le tai $AdapterLabel, ho $FamilyName, truong ${FieldName}: phai la danh sach dia chi IP (kieu thuc te: $($RawValue.GetType().Name))."
    }

    $expectedFamily = if ($FamilyName -eq "IPv4") {
        [System.Net.Sockets.AddressFamily]::InterNetwork
    } else {
        [System.Net.Sockets.AddressFamily]::InterNetworkV6
    }

    $validated = @()
    for ($i = 0; $i -lt $RawValue.Count; $i++) {
        $elem = $RawValue[$i]
        if ($null -eq $elem) {
            throw "Dia chi DNS khong hop le tai $AdapterLabel, ho $FamilyName, truong ${FieldName}[$i]: phan tu bi null."
        }
        if ($elem -isnot [string]) {
            throw "Dia chi DNS khong hop le tai $AdapterLabel, ho $FamilyName, truong ${FieldName}[$i]: sai kieu du lieu ($($elem.GetType().Name))."
        }
        if ([string]::IsNullOrWhiteSpace($elem) -or ($elem -ne $elem.Trim())) {
            throw "Dia chi DNS khong hop le tai $AdapterLabel, ho $FamilyName, truong ${FieldName}[$i]: gia tri rong hoac chua khoang trang ('$elem')."
        }

        $parsedIp = $null
        if (-not [System.Net.IPAddress]::TryParse($elem, [ref]$parsedIp)) {
            throw "Dia chi DNS khong hop le tai $AdapterLabel, ho $FamilyName, truong ${FieldName}[$i]: '$elem' khong phai dia chi IP hop le."
        }
        if ($parsedIp.AddressFamily -ne $expectedFamily) {
            throw "Dia chi DNS sai ho dia chi tai $AdapterLabel, ho $FamilyName, truong ${FieldName}[$i]: '$elem' thuoc $($parsedIp.AddressFamily), mong doi $expectedFamily."
        }
        if ($FamilyName -eq "IPv4") {
            if (($elem -notmatch '^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$') -or ($parsedIp.ToString() -ne $elem)) {
                throw "Dia chi DNS IPv4 khong hop le tai $AdapterLabel, ho $FamilyName, truong ${FieldName}[$i]: '$elem' phai gom du 4 octet thap phan hop le."
            }
        } else {
            # TryParse also accepts bracketed endpoints and can discard invalid scopes.
            $literal = [regex]::Match($elem, '\A[0-9A-Fa-f:.]+(?:%([0-9]+))?\z')
            if (-not $literal.Success) {
                throw "Dia chi DNS IPv6 khong hop le tai $AdapterLabel, ho $FamilyName, truong ${FieldName}[$i]: '$elem' phai la dia chi IPv6 thuong, voi scope ID so neu co."
            }
            if ($literal.Groups[1].Success) {
                $scopeId = [uint32]0
                if ((-not [uint32]::TryParse($literal.Groups[1].Value, [ref]$scopeId)) -or ($parsedIp.ScopeId -ne $scopeId)) {
                    throw "Dia chi DNS IPv6 khong hop le tai $AdapterLabel, ho $FamilyName, truong ${FieldName}[$i]: scope ID cua '$elem' khong hop le."
                }
            }
        }
        $validated += $elem
    }

    return ,$validated
}

function ConvertTo-OgkNormalizedFamily {
    param(
        [Parameter(Mandatory = $true)]$RawFamily,
        [Parameter(Mandatory = $true)][string]$FamilyName,
        [string]$AdapterLabel = "card mang"
    )
    if (-not (Test-OgkHasProperty -Object $RawFamily -PropertyName "Mode")) {
        throw "Ban sao DNS thieu truong Mode cho $AdapterLabel ($FamilyName)."
    }
    $mode = [string]$RawFamily.Mode
    if ($mode -ne "Automatic" -and $mode -ne "Static") {
        throw "Gia tri Mode khong hop le cho $AdapterLabel (${FamilyName}): '$mode'."
    }
    $servers = @()
    if (Test-OgkHasProperty -Object $RawFamily -PropertyName "Servers") {
        $servers = ConvertTo-OgkValidatedServerList -RawValue $RawFamily.Servers -FamilyName $FamilyName -FieldName "Servers" -AdapterLabel $AdapterLabel
    }
    if ($mode -eq "Static" -and $servers.Count -eq 0) {
        throw "Ban sao DNS co Mode=Static nhung danh sach Servers rong cho $AdapterLabel ($FamilyName)."
    }
    $observed = @()
    if ((Test-OgkHasProperty -Object $RawFamily -PropertyName "ObservedServers") -and $null -ne $RawFamily.ObservedServers) {
        $observed = @($RawFamily.ObservedServers | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_ } | Where-Object { $_ -ne "" })
    }
    return [PSCustomObject]@{
        Mode            = $mode
        Servers         = @($servers)
        ObservedServers = @($observed)
    }
}

function Read-OgkDnsBackup {
    param(
        [Parameter(Mandatory = $true)][string]$BackupPath
    )
    if (-not (Test-Path -Path $BackupPath)) {
        throw "Khong tim thay tep sao luu DNS: $BackupPath"
    }
    $rawJson = Read-OgkTextFile -Path $BackupPath
    if ([string]::IsNullOrWhiteSpace($rawJson)) {
        throw "Tep sao luu DNS rong: $BackupPath"
    }
    try {
        $parsed = $rawJson | ConvertFrom-Json -ErrorAction Stop
    } catch {
        throw "Tep sao luu DNS khong phai JSON hop le ($BackupPath): $($_.Exception.Message)"
    }
    if ($null -eq $parsed) {
        throw "Noi dung tep sao luu DNS khong hop le: $BackupPath"
    }

    $entries = @()
    $hasLegacy = $false

    if (($parsed -isnot [System.Array]) -and (Test-OgkHasProperty -Object $parsed -PropertyName "SchemaVersion")) {
        $schemaVersion = [int]$parsed.SchemaVersion
        if ($schemaVersion -ne (Get-OgkDnsBackupSchemaVersion)) {
            throw "Phien ban schema backup DNS khong duoc ho tro: $schemaVersion"
        }
        if (-not (Test-OgkHasProperty -Object $parsed -PropertyName "Adapters")) {
            throw "Tep sao luu DNS v2 thieu truong Adapters."
        }
        $rawAdapters = @($parsed.Adapters)
        foreach ($item in $rawAdapters) {
            if ($null -eq $item) {
                throw "Muc card mang trong backup DNS v2 bi null."
            }
            $guid = ""
            if (Test-OgkHasProperty -Object $item -PropertyName "InterfaceGuid") {
                $guid = Normalize-OgkInterfaceGuid -Guid ([string]$item.InterfaceGuid)
            }
            if ([string]::IsNullOrWhiteSpace($guid)) {
                throw "Muc card mang trong backup DNS v2 thieu InterfaceGuid."
            }
            $alias = if (Test-OgkHasProperty -Object $item -PropertyName "InterfaceAlias") { [string]$item.InterfaceAlias } else { "" }
            $ifIndex = if (Test-OgkHasProperty -Object $item -PropertyName "InterfaceIndex") { [int]$item.InterfaceIndex } else { -1 }
            $capturedAt = if (Test-OgkHasProperty -Object $item -PropertyName "CapturedAtUtc") { [string]$item.CapturedAtUtc } else { "" }
            $adapterLabel = if (-not [string]::IsNullOrWhiteSpace($alias)) { "'$alias' ($guid)" } else { "($guid)" }
            if (-not (Test-OgkHasProperty -Object $item -PropertyName "IPv4") -or -not (Test-OgkHasProperty -Object $item -PropertyName "IPv6")) {
                throw "Muc card mang $adapterLabel trong backup DNS v2 thieu IPv4 hoac IPv6."
            }
            $v4 = ConvertTo-OgkNormalizedFamily -RawFamily $item.IPv4 -FamilyName "IPv4" -AdapterLabel $adapterLabel
            $v6 = ConvertTo-OgkNormalizedFamily -RawFamily $item.IPv6 -FamilyName "IPv6" -AdapterLabel $adapterLabel
            $entries += [PSCustomObject]@{
                InterfaceGuid  = $guid
                InterfaceAlias = $alias
                InterfaceIndex = $ifIndex
                IPv4           = $v4
                IPv6           = $v6
                CapturedAtUtc  = $capturedAt
                IsLegacy       = $false
            }
        }
        return [PSCustomObject]@{
            SchemaVersion    = $schemaVersion
            HasLegacyEntries = $false
            Entries          = @($entries)
        }
    }

    # Ho tro doc backup v1 cu (mang hoac mot doi tuong le khong co SchemaVersion/Mode).
    $rawItems = @($parsed)
    if ($rawItems.Count -eq 0) {
        throw "Cau truc tep sao luu DNS khong hop le (danh sach rong): $BackupPath"
    }
    foreach ($item in $rawItems) {
        if ($null -eq $item) {
            continue
        }
        $isV1 = (Test-OgkHasProperty -Object $item -PropertyName "IPv4Servers") -or
                (Test-OgkHasProperty -Object $item -PropertyName "IPv6Servers")
        if (-not $isV1) {
            throw "Cau truc tep sao luu DNS khong hop le: $BackupPath"
        }
        $hasLegacy = $true
        $guid = ""
        if (Test-OgkHasProperty -Object $item -PropertyName "InterfaceGuid") {
            $guid = Normalize-OgkInterfaceGuid -Guid ([string]$item.InterfaceGuid)
        }
        $alias = if (Test-OgkHasProperty -Object $item -PropertyName "InterfaceAlias") { [string]$item.InterfaceAlias } else { "" }
        $ifIndex = if (Test-OgkHasProperty -Object $item -PropertyName "InterfaceIndex") { [int]$item.InterfaceIndex } else { -1 }
        $capturedAt = if (Test-OgkHasProperty -Object $item -PropertyName "CapturedAtUtc") { [string]$item.CapturedAtUtc } else { "" }
        $v1Label = if (-not [string]::IsNullOrWhiteSpace($alias)) { "'$alias'" } elseif (-not [string]::IsNullOrWhiteSpace($guid)) { "($guid)" } else { "card v1" }
        $v4Servers = @()
        if (Test-OgkHasProperty -Object $item -PropertyName "IPv4Servers") {
            $v4Servers = ConvertTo-OgkValidatedServerList -RawValue $item.IPv4Servers -FamilyName "IPv4" -FieldName "IPv4Servers" -AdapterLabel $v1Label
        }
        $v6Servers = @()
        if (Test-OgkHasProperty -Object $item -PropertyName "IPv6Servers") {
            $v6Servers = ConvertTo-OgkValidatedServerList -RawValue $item.IPv6Servers -FamilyName "IPv6" -FieldName "IPv6Servers" -AdapterLabel $v1Label
        }
        $entries += [PSCustomObject]@{
            InterfaceGuid  = $guid
            InterfaceAlias = $alias
            InterfaceIndex = $ifIndex
            IPv4           = [PSCustomObject]@{
                Mode            = if ($v4Servers.Count -gt 0) { "Static" } else { "Automatic" }
                Servers         = @($v4Servers)
                ObservedServers = @($v4Servers)
            }
            IPv6           = [PSCustomObject]@{
                Mode            = if ($v6Servers.Count -gt 0) { "Static" } else { "Automatic" }
                Servers         = @($v6Servers)
                ObservedServers = @($v6Servers)
            }
            CapturedAtUtc  = $capturedAt
            IsLegacy       = $true
        }
    }

    return [PSCustomObject]@{
        SchemaVersion    = 1
        HasLegacyEntries = $hasLegacy
        Entries          = @($entries)
    }
}

function ConvertTo-OgkSerializableEntry {
    param(
        [Parameter(Mandatory = $true)]$Entry
    )
    if ((Test-OgkHasProperty -Object $Entry -PropertyName "IsLegacy") -and $Entry.IsLegacy -and [string]::IsNullOrWhiteSpace([string]$Entry.InterfaceGuid)) {
        return [PSCustomObject]@{
            InterfaceAlias = [string]$Entry.InterfaceAlias
            InterfaceIndex = [int]$Entry.InterfaceIndex
            IPv4Servers    = @($Entry.IPv4.Servers)
            IPv6Servers    = @($Entry.IPv6.Servers)
            CapturedAtUtc  = [string]$Entry.CapturedAtUtc
        }
    }
    return [PSCustomObject]@{
        InterfaceGuid  = Normalize-OgkInterfaceGuid -Guid ([string]$Entry.InterfaceGuid)
        InterfaceAlias = [string]$Entry.InterfaceAlias
        InterfaceIndex = [int]$Entry.InterfaceIndex
        IPv4           = [PSCustomObject]@{
            Mode            = [string]$Entry.IPv4.Mode
            Servers         = @($Entry.IPv4.Servers)
            ObservedServers = @($Entry.IPv4.ObservedServers)
        }
        IPv6           = [PSCustomObject]@{
            Mode            = [string]$Entry.IPv6.Mode
            Servers         = @($Entry.IPv6.Servers)
            ObservedServers = @($Entry.IPv6.ObservedServers)
        }
        CapturedAtUtc  = [string]$Entry.CapturedAtUtc
    }
}

function Write-OgkDnsBackupAtomic {
    param(
        [Parameter(Mandatory = $true)][string]$BackupPath,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Entries,
        [string[]]$ExpectedGuids = @()
    )
    $parentDir = Split-Path -Path $BackupPath -Parent
    if ($parentDir -and -not (Test-Path -Path $parentDir)) {
        New-Item -Path $parentDir -ItemType Directory -Force | Out-Null
    }

    $hasLegacyWithoutGuid = $false
    foreach ($entry in $Entries) {
        if ((Test-OgkHasProperty -Object $entry -PropertyName "IsLegacy") -and $entry.IsLegacy -and [string]::IsNullOrWhiteSpace([string]$entry.InterfaceGuid)) {
            $hasLegacyWithoutGuid = $true
            break
        }
    }

    if ($hasLegacyWithoutGuid) {
        throw "Khong the ghi tron backup v1 thieu InterfaceGuid cung ban ghi v2; hay khoi phuc ban v1 truoc."
    }

    $serializedAdapters = @($Entries | ForEach-Object { ConvertTo-OgkSerializableEntry -Entry $_ })
    $payload = [PSCustomObject]@{
        SchemaVersion = (Get-OgkDnsBackupSchemaVersion)
        UpdatedAtUtc  = (Get-Date).ToUniversalTime().ToString("o")
        Adapters      = @($serializedAdapters)
    }
    $json = $payload | ConvertTo-Json -Depth 6
    $tempPath = "$BackupPath.tmp.$([guid]::NewGuid().ToString('N'))"
    try {
        Write-OgkTextFile -Path $tempPath -Content $json
        $verified = Read-OgkDnsBackup -BackupPath $tempPath
        $verifiedMap = @{}
        foreach ($vEntry in $verified.Entries) {
            $verifiedMap[$vEntry.InterfaceGuid] = $vEntry
        }
        foreach ($expected in $ExpectedGuids) {
            $norm = Normalize-OgkInterfaceGuid -Guid $expected
            if (-not $verifiedMap.ContainsKey($norm)) {
                throw "Kiem tra doc lai backup that bai: thieu card mang $norm."
            }
        }
        Move-OgkFile -SourcePath $tempPath -DestinationPath $BackupPath
    } catch {
        if (Test-Path -Path $tempPath) {
            Remove-Item -Path $tempPath -Force -ErrorAction SilentlyContinue
        }
        throw "Khong the luu hoac xac minh tep sao luu DNS '$BackupPath': $($_.Exception.Message)"
    }
}
