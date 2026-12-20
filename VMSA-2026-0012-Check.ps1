<#
.SYNOPSIS
    Read-only self-check for VMware Security Advisory VMSA-2026-0012 (13 CVEs, four of which can run code on the host:
    CVE-2026-149556, CVE-2026-149557, CVE-2026-149558, CVE-2026-149568).

.DESCRIPTION
    Vairav Technology Security Pvt. Ltd. - VMSA-2026-0012 VMware Check, version 1.0.0 (20 December 2026).

    The script changes nothing. It reports, for each VMware product it can see, whether the installed build is older
    than the fixed build listed by Broadcom in VMSA-2026-0012.1 (17 December 2026, updated 18 December 2026).

    Modes (combine as needed):
      (default)       This computer: VMware Workstation, Fusion and Remote Console versions, and the settings in
                      local .vmx files that the four host-code-execution flaws need (3D graphics, shared folders,
                      VMXNET3 adapters).
      -Target         ESX / ESXi hosts and vCenter servers: sends ONE anonymous, read-only SOAP call
                      (RetrieveServiceContent, the same call any vSphere client makes before logging in) to
                      https://<target>/sdk and reads the product name, version and build. No credentials.
      -InventoryCsv   Offline: a CSV exported from PowerCLI or a CMDB (columns Name, Version, Build, optional Product).
      -AboutXml       Offline: saved RetrieveServiceContent responses (for testing or air-gapped review).
      -LogPath        Offline: search exported syslog / SIEM / vCenter logs for VMware build banners and classify
                      them, plus any indicators you add with -IocFile. Broadcom has published NO indicators of
                      compromise for VMSA-2026-0012, so none are built in.

    Exit codes: 0 = nothing affected found (not proof that nothing is affected)
                2 = medium findings, review (version unknown, exposure settings on an unpatched product)
                3 = high or critical findings (affected build found)
                4 = error

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\VMSA-2026-0012-Check.ps1 -OutDir C:\IR\vmsa
.EXAMPLE
    pwsh ./VMSA-2026-0012-Check.ps1 -Target esx01.corp.local,vcsa.corp.local -SkipCertificateCheck
.EXAMPLE
    Get-VMHost | Select-Object Name,Version,Build | Export-Csv hosts.csv -NoTypeInformation
    pwsh ./VMSA-2026-0012-Check.ps1 -InventoryCsv ./hosts.csv
#>
[CmdletBinding()]
param(
    [string[]]$Target,
    [switch]$SkipCertificateCheck,
    [int]$TimeoutSec = 15,
    [string[]]$InventoryCsv,
    [string[]]$AboutXml,
    [string[]]$LogPath,
    [string]$IocFile,
    [string[]]$VmPath,
    [switch]$NoLocal,
    [string]$RootPath,
    [ValidateSet('', 'Windows', 'Linux', 'macOS')][string]$Platform = '',
    [string]$OutDir,
    [switch]$ShowAll
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
# Lists may arrive as one comma-separated string (powershell -File); split them.
function Split-List($v) { if (-not $v) { return @() }; return @($v | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
$AboutXml = Split-List $AboutXml; $InventoryCsv = Split-List $InventoryCsv; $LogPath = Split-List $LogPath; $Target = Split-List $Target
$Version = '1.0.0'
$Advisory = 'VMSA-2026-0012.1 (Broadcom, 17 Dec 2026, updated 18 Dec 2026)'

# ---------------------------------------------------------------- fixed builds (from VMSA-2026-0012.1 and release notes)
# Each branch: product, version prefix, first fixed build, fixed release name, CVEs fixed in that row.
$FixedBranches = @(
    @{ Product = 'ESX';     Prefix = '9.1'; Build = 25946735; Release = 'ESXi-9.1.2.0-25946735 (ESX 9.1.2)';  Cves = 'CVE-2026-149556' },
    @{ Product = 'ESX';     Prefix = '9.0'; Build = 25953133; Release = 'ESXi-9.0.2.0200-25953133';           Cves = 'CVE-2026-149556' },
    @{ Product = 'ESX';     Prefix = '8.0'; Build = 25926933; Release = 'ESXi80U3m-25926933 (ESX 8.0 U3m)';   Cves = 'CVE-2026-149556' },
    @{ Product = 'vCenter'; Prefix = '9.1'; Build = 26005978; Release = 'vCenter 9.1.2.0100 (build 26005978)'; Cves = 'CVE-2026-149565, -149566, -149567' },
    @{ Product = 'vCenter'; Prefix = '9.0'; Build = 26013648; Release = 'vCenter 9.0.2.0400 (build 26013648)'; Cves = 'CVE-2026-149565, -149566, -149567' },
    @{ Product = 'vCenter'; Prefix = '8.0'; Build = 26005925; Release = 'vCenter 8.0 U3n / 8.0.3.01300 (build 26005925)'; Cves = 'CVE-2026-149565, -149566, -149567' }
)
$FixedDesktop = @{
    'Workstation'    = @{ Build = 25993741; Release = 'Workstation 26H2 (build 25993741)';  Cves = 'CVE-2026-149556 to -149564 and CVE-2026-149568'; Level = 'CRITICAL' }
    'Fusion'         = @{ Build = 25993742; Release = 'Fusion 26H2 (build 25993742)';       Cves = 'CVE-2026-149556, -149557, -149558, -149563, -149568'; Level = 'CRITICAL' }
    'Remote Console' = @{ Build = 25886003; Release = 'Remote Console 13.1.2 (build 25886003)'; Cves = 'CVE-2026-149568'; Level = 'HIGH' }
}

# ---------------------------------------------------------------- findings
$Findings = New-Object System.Collections.ArrayList
$Products = New-Object System.Collections.ArrayList
$Stats = [ordered]@{ Targets = 0; InventoryRows = 0; AboutFiles = 0; VmxFiles = 0; LogFiles = 0; LogLines = 0; ExtraIocs = 0; LocalProducts = 0 }
$Rank = @{ INFO = 0; LOW = 1; MEDIUM = 2; HIGH = 3; CRITICAL = 4 }

function Add-Finding([string]$level, [string]$category, [string]$item, [string]$detail, [string]$source) {
    [void]$Findings.Add([pscustomobject]@{ Level = $level; Category = $category; Item = $item; Detail = $detail; Source = $source })
}

function Get-Build([string]$text) {
    if (-not $text) { return $null }
    $m = [regex]::Match($text, '(?i)build[- ]?(\d{6,9})')
    if ($m.Success) { return [int64]$m.Groups[1].Value }
    $m = [regex]::Match($text, '(?<!\d)(\d{7,9})(?!\d)')
    if ($m.Success) { return [int64]$m.Groups[1].Value }
    return $null
}

function Get-ProductKind([string]$name, [string]$apiType) {
    $s = "$name $apiType"
    if ($s -match '(?i)VirtualCenter|vCenter') { return 'vCenter' }
    if ($s -match '(?i)HostAgent|ESXi?\b|ESX ') { return 'ESX' }
    if ($s -match '(?i)Remote Console|VMRC') { return 'Remote Console' }
    if ($s -match '(?i)Fusion') { return 'Fusion' }
    if ($s -match '(?i)Workstation|VMware Player') { return 'Workstation' }
    return $null
}

# Classify one ESX or vCenter instance. Returns the level used.
function Test-Server([string]$kind, [string]$name, [string]$ver, $build, [string]$source, [string]$fullName) {
    $label = if ($fullName) { $fullName } else { "$kind $ver build $build" }
    [void]$Products.Add([pscustomobject]@{ Name = $name; Product = $kind; Version = $ver; Build = $build; Source = $source })
    if (-not $ver -or $null -eq $build) {
        Add-Finding 'MEDIUM' 'Version unknown' $name "$kind found but version or build could not be read ($label). Check it in the vSphere Client Summary tab." $source
        return
    }
    $mm = [regex]::Match($ver, '^(\d+)\.(\d+)')
    if (-not $mm.Success) { Add-Finding 'MEDIUM' 'Version unknown' $name "Unrecognised version '$ver' ($label)." $source; return }
    $major = [int]$mm.Groups[1].Value; $minor = [int]$mm.Groups[2].Value
    $prefix = "$major.$minor"
    $row = $FixedBranches | Where-Object { $_.Product -eq $kind -and $_.Prefix -eq $prefix } | Select-Object -First 1
    $isEsx = ($kind -eq 'ESX')
    if ($row) {
        if ([int64]$build -lt [int64]$row.Build) {
            $lvl = if ($isEsx) { 'CRITICAL' } else { 'HIGH' }
            $why = if ($isEsx) { 'VM escape (SVGA, CVSS 9.3) from a VM with 3D graphics' } else { 'command injection and SSRF (CVSS up to 8.8)' }
            Add-Finding $lvl 'Affected build' $name "$label is older than the fixed $($row.Release): $($row.Cves) - $why. Update." $source
        } else {
            Add-Finding 'INFO' 'Fixed build' $name "$label is at or above $($row.Release)." $source
        }
        return
    }
    if ($major -lt 8) {
        Add-Finding 'HIGH' 'Unsupported version' $name "$label is past End of General Support. Broadcom: presume it is affected (VMSA-2026-0012 FAQ questions 39-40). Upgrade, or ask Broadcom Support if you have extended support." $source
        return
    }
    if (($major -eq 9 -and $minor -gt 1) -or $major -gt 9) {
        Add-Finding 'INFO' 'Newer branch' $name "$label is newer than every branch listed in VMSA-2026-0012 (updates are cumulative). Confirm against the VMSA." $source
        return
    }
    Add-Finding 'MEDIUM' 'Not in the VMSA table' $name "$label does not match a branch in VMSA-2026-0012. Check it against the advisory." $source
}

function Test-Desktop([string]$kind, [string]$name, [string]$ver, $build, [string]$source) {
    $fx = $FixedDesktop[$kind]
    [void]$Products.Add([pscustomobject]@{ Name = $name; Product = $kind; Version = $ver; Build = $build; Source = $source })
    $Stats.LocalProducts++
    if ($null -eq $build) {
        Add-Finding 'MEDIUM' 'Version unknown' $name "VMware $kind $ver found but its build number could not be read. Compare it with $($fx.Release) in Help > About." $source
        return
    }
    if ([int64]$build -lt [int64]$fx.Build) {
        Add-Finding $fx.Level 'Affected build' $name "VMware $kind $ver build $build is older than $($fx.Release): $($fx.Cves). Update." $source
    } else {
        Add-Finding 'INFO' 'Fixed build' $name "VMware $kind $ver build $build is at or above $($fx.Release)." $source
    }
}

# ---------------------------------------------------------------- SOAP (ESX / vCenter)
function ConvertFrom-About([string]$xml, [string]$name, [string]$source) {
    function Tag([string]$t) {
        $m = [regex]::Match($xml, "(?is)<(?:\w+:)?about\b.*?<(?:\w+:)?$t>\s*([^<]*?)\s*</(?:\w+:)?$t>")
        if ($m.Success) { return [System.Net.WebUtility]::HtmlDecode($m.Groups[1].Value) } else { return $null }
    }
    $full = Tag 'fullName'; $ver = Tag 'version'; $build = Tag 'build'; $api = Tag 'apiType'; $pname = Tag 'name'
    if (-not $full -and -not $ver) {
        Add-Finding 'MEDIUM' 'No VMware answer' $name 'The response did not contain vSphere AboutInfo (not a vSphere endpoint, or blocked by a proxy).' $source
        return
    }
    $kind = Get-ProductKind "$pname $full" $api
    if ($kind -ne 'ESX' -and $kind -ne 'vCenter') {
        Add-Finding 'MEDIUM' 'Unknown product' $name "Answer from '$full' (apiType $api) is not ESX or vCenter." $source
        return
    }
    $b = if ($build -match '^\d+$') { [int64]$build } else { Get-Build $full }
    Test-Server $kind $name $ver $b $source $full
}

$SoapBody = '<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:vim25="urn:vim25"><soapenv:Body><vim25:RetrieveServiceContent><vim25:_this type="ServiceInstance">ServiceInstance</vim25:_this></vim25:RetrieveServiceContent></soapenv:Body></soapenv:Envelope>'

function Invoke-Soap([string]$t) {
    $uri = if ($t -match '^(?i)https?://') { $t.TrimEnd('/') } else { "https://$t" }
    if ($uri -notmatch '(?i)/sdk$') { $uri = "$uri/sdk" }
    $p = @{ Uri = $uri; Method = 'Post'; Body = $SoapBody; ContentType = 'text/xml; charset=utf-8'; Headers = @{ SOAPAction = 'urn:vim25/8.0.0.0' }; TimeoutSec = $TimeoutSec; UseBasicParsing = $true }
    if ($SkipCertificateCheck) {
        if ($PSVersionTable.PSVersion.Major -ge 6) { $p.SkipCertificateCheck = $true }
        else {
            if (-not ('VmsaTrustAll' -as [type])) {
                Add-Type -TypeDefinition 'using System.Net; using System.Net.Security; using System.Security.Cryptography.X509Certificates; public static class VmsaTrustAll { public static bool Ok(object s, X509Certificate c, X509Chain ch, SslPolicyErrors e) { return true; } }'
            }
            [System.Net.ServicePointManager]::ServerCertificateValidationCallback = [System.Net.Security.RemoteCertificateValidationCallback]([VmsaTrustAll].GetMethod('Ok').CreateDelegate([System.Net.Security.RemoteCertificateValidationCallback]))
        }
    }
    try { [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12 } catch { }
    try {
        $r = Invoke-WebRequest @p
        return [string]$r.Content
    } catch {
        $resp = $null
        try { $resp = $_.Exception.Response } catch { }
        $msg = $_.Exception.Message
        if ($msg -match '(?i)certificate|SSL|trust') { $msg += ' (add -SkipCertificateCheck if the host uses a self-signed certificate)' }
        Add-Finding 'MEDIUM' 'Target not reachable' $t "Could not read $uri : $msg" 'target'
        return $null
    }
}

# ---------------------------------------------------------------- inventory CSV
function Test-Inventory([string]$path) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Inventory file not found: $path" }
    $rows = @(Import-Csv -LiteralPath $path)
    foreach ($r in $rows) {
        $Stats.InventoryRows++
        $props = @($r.PSObject.Properties.Name)
        function Col([string[]]$names) { foreach ($n in $names) { if ($props -contains $n -and $r.$n) { return [string]$r.$n } }; return $null }
        $name = Col @('Name', 'Host', 'VMHost', 'Hostname', 'Server')
        if (-not $name) { $name = "(row $($Stats.InventoryRows))" }
        $prod = Col @('Product', 'Type', 'ProductLine', 'apiType', 'FullName')
        $ver = Col @('Version', 'ProductVersion')
        $b = Get-Build (Col @('Build', 'BuildNumber'))
        if ($null -eq $b) { $b = Get-Build (Col @('FullName')) }
        $kind = if ($prod) { Get-ProductKind $prod $prod } else { 'ESX' }
        if (-not $kind) { Add-Finding 'MEDIUM' 'Unknown product' $name "Product '$prod' is not one VMSA-2026-0012 covers by this script." $path; continue }
        if ($kind -eq 'ESX' -or $kind -eq 'vCenter') { Test-Server $kind $name $ver $b $path $null }
        else { Test-Desktop $kind $name $ver $b $path; $Stats.LocalProducts-- }
    }
}

# ---------------------------------------------------------------- this computer
function Get-SysPath([string]$p) {
    if ($RootPath) { return (Join-Path $RootPath ($p -replace '^[A-Za-z]:', '' -replace '^[\\/]+', '')) }
    return $p
}

function Get-Platform {
    if ($Platform) { return $Platform }
    if ($PSVersionTable.PSVersion.Major -lt 6) { return 'Windows' }
    if ($IsWindows) { return 'Windows' }
    if ($IsMacOS) { return 'macOS' }
    return 'Linux'
}

function Get-WindowsUninstall {
    if ($RootPath) {
        $f = Get-SysPath 'registry-uninstall.json'
        if (Test-Path -LiteralPath $f) { return @(Get-Content -LiteralPath $f -Raw | ConvertFrom-Json) }
        return @()
    }
    $keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    $out = @()
    foreach ($k in $keys) {
        try { $out += @(Get-ItemProperty -Path $k -ErrorAction SilentlyContinue | Where-Object { $_.PSObject.Properties.Name -contains 'DisplayName' -and $_.DisplayName -match '^VMware (Workstation|Player|Remote Console)' }) } catch { }
    }
    return $out
}

function Get-FileProductVersion([string]$f) {
    if ($RootPath -or -not (Test-Path -LiteralPath $f)) { return $null }
    try { $vi = (Get-Item -LiteralPath $f).VersionInfo; return "$($vi.ProductVersion) $($vi.FileVersion)" } catch { return $null }
}

function Find-WindowsProducts {
    $seen = @{}
    foreach ($e in Get-WindowsUninstall) {
        $dn = [string]$e.DisplayName
        $kind = Get-ProductKind $dn ''
        if (-not $kind -or $seen.ContainsKey($kind)) { continue }
        $seen[$kind] = $true
        $ver = [string]$e.DisplayVersion
        $b = Get-Build $ver
        $loc = ''
        if ($e.PSObject.Properties.Name -contains 'InstallLocation') { $loc = [string]$e.InstallLocation }
        if ($null -eq $b -and $loc) {
            $exe = if ($kind -eq 'Remote Console') { 'vmrc.exe' } else { 'vmware.exe' }
            if (-not $RootPath) { $b = Get-Build (Get-FileProductVersion ([IO.Path]::Combine($loc, $exe))) }
        }
        Test-Desktop $kind $dn $ver $b 'Windows installed programs'
    }
}

function Read-KeyValueFile([string]$f) {
    $h = @{}
    foreach ($line in Get-Content -LiteralPath $f -ErrorAction SilentlyContinue) {
        $m = [regex]::Match($line, '^\s*([A-Za-z0-9_.:\-]+)\s*=\s*"?([^"]*)"?\s*$')
        if ($m.Success) { $h[$m.Groups[1].Value.ToLowerInvariant()] = $m.Groups[2].Value }
    }
    return $h
}

function Find-LinuxProducts {
    $cfg = Get-SysPath '/etc/vmware/config'
    if (Test-Path -LiteralPath $cfg) {
        $h = Read-KeyValueFile $cfg
        $ver = $null
        foreach ($k in 'workstation.product.version', 'player.product.version', 'product.version') { if ($h.ContainsKey($k)) { $ver = $h[$k]; break } }
        $b = $null; if ($h.ContainsKey('product.buildnumber')) { $b = Get-Build $h['product.buildnumber'] }
        if ($ver -or $null -ne $b -or (Test-Path -LiteralPath (Get-SysPath '/usr/bin/vmware'))) {
            Test-Desktop 'Workstation' 'VMware Workstation (Linux)' $ver $b $cfg
        }
    } elseif (Test-Path -LiteralPath (Get-SysPath '/usr/bin/vmware')) {
        $txt = $null
        if (-not $RootPath) { try { $txt = (& (Get-SysPath '/usr/bin/vmware') --version 2>$null | Out-String) } catch { } }
        Test-Desktop 'Workstation' 'VMware Workstation (Linux)' ($txt -replace '\s+', ' ').Trim() (Get-Build $txt) '/usr/bin/vmware'
    }
    $vmrc = Get-SysPath '/usr/bin/vmrc'
    if (Test-Path -LiteralPath $vmrc) {
        $txt = $null
        if (-not $RootPath) { try { $txt = (& $vmrc --version 2>$null | Out-String) } catch { } }
        Test-Desktop 'Remote Console' 'VMware Remote Console (Linux)' (($txt -replace '\s+', ' ').Trim()) (Get-Build $txt) $vmrc
    }
}

function Read-Plist([string]$f) {
    $h = @{}
    $x = Get-Content -LiteralPath $f -Raw
    foreach ($m in [regex]::Matches($x, '(?s)<key>([^<]+)</key>\s*<string>([^<]*)</string>')) { $h[$m.Groups[1].Value] = $m.Groups[2].Value }
    return $h
}

function Find-MacProducts {
    foreach ($app in @(@{ Kind = 'Fusion'; Path = '/Applications/VMware Fusion.app' }, @{ Kind = 'Remote Console'; Path = '/Applications/VMware Remote Console.app' })) {
        $pl = Get-SysPath "$($app.Path)/Contents/Info.plist"
        if (-not (Test-Path -LiteralPath $pl)) { continue }
        $h = Read-Plist $pl
        $ver = if ($h.ContainsKey('CFBundleShortVersionString')) { $h['CFBundleShortVersionString'] } else { $null }
        $b = $null
        foreach ($k in 'CFBundleVersion', 'CFBundleGetInfoString') { if ($null -eq $b -and $h.ContainsKey($k)) { $b = Get-Build $h[$k] } }
        Test-Desktop $app.Kind "VMware $($app.Kind) (macOS)" $ver $b $pl
    }
}

function Get-DefaultVmDirs([string]$plat) {
    $dirs = @()
    $homes = @()
    if ($plat -eq 'Windows') { $homes = @(Get-ChildItem -LiteralPath (Get-SysPath 'C:\Users') -Directory -ErrorAction SilentlyContinue) }
    elseif ($plat -eq 'macOS') { $homes = @(Get-ChildItem -LiteralPath (Get-SysPath '/Users') -Directory -ErrorAction SilentlyContinue) }
    else {
        $homes = @(Get-ChildItem -LiteralPath (Get-SysPath '/home') -Directory -ErrorAction SilentlyContinue)
        $r = Get-SysPath '/root'; if (Test-Path -LiteralPath $r) { $homes += Get-Item -LiteralPath $r }
    }
    foreach ($h in $homes) {
        foreach ($sub in 'Documents/Virtual Machines', 'vmware', 'Virtual Machines.localized', 'Documents/Virtual Machines.localized') {
            $d = Join-Path $h.FullName $sub
            if (Test-Path -LiteralPath $d) { $dirs += $d }
        }
    }
    return $dirs
}

# Settings each flaw needs (from the VMSA and Broadcom's FAQ). An exposure is only a finding while the product is unpatched.
function Test-VmxFiles([string[]]$dirs, [bool]$desktopUnpatched) {
    foreach ($d in $dirs) {
        if (-not (Test-Path -LiteralPath $d)) { Add-Finding 'MEDIUM' 'VM folder missing' $d 'Folder given with -VmPath does not exist.' 'vmx'; continue }
        $files = if (Test-Path -LiteralPath $d -PathType Leaf) { @(Get-Item -LiteralPath $d) } else { @(Get-ChildItem -LiteralPath $d -Recurse -Filter '*.vmx' -File -ErrorAction SilentlyContinue) }
        foreach ($f in $files) {
            $Stats.VmxFiles++
            $h = Read-KeyValueFile $f.FullName
            $vm = if ($h.ContainsKey('displayname')) { $h['displayname'] } else { $f.BaseName }
            $exp = @()
            if ($h.ContainsKey('mks.enable3d') -and $h['mks.enable3d'] -match '^(?i)true$') { $exp += '3D graphics on (mks.enable3d) - CVE-2026-149556' }
            $sf = @($h.Keys | Where-Object { $_ -match '^sharedfolder\d+\.present$' -and $h[$_] -match '^(?i)true$' })
            $hgfsOff = ($h.ContainsKey('isolation.tools.hgfs.disable') -and $h['isolation.tools.hgfs.disable'] -match '^(?i)true$')
            if ($sf.Count -gt 0 -and -not $hgfsOff) {
                $w = @($sf | Where-Object { $k = $_ -replace '\.present$', '.writeaccess'; $h.ContainsKey($k) -and $h[$k] -match '^(?i)true$' })
                $exp += "shared folders configured ($($sf.Count), $($w.Count) writable) - CVE-2026-149559 (writable share, Workstation for Windows) and -149563; CVE-2026-149557 also needs the 9PFS shared-folder mode (off by default)"
            }
            $nics = @($h.Keys | Where-Object { $_ -match '^ethernet\d+\.virtualdev$' -and $h[$_] -match '^(?i)vmxnet3$' })
            if ($nics.Count -gt 0) { $exp += "VMXNET3 adapter ($($nics.Count)) - CVE-2026-149558" }
            if ($h.ContainsKey('svga.vgaonly') -and $h['svga.vgaonly'] -match '^(?i)true$') { $exp += 'svga.vgaOnly = TRUE (3D path off)' }
            if ($exp.Count -eq 0) { if ($ShowAll) { Add-Finding 'INFO' 'VM settings' $vm 'None of the settings the four host-code-execution flaws need.' $f.FullName }; continue }
            $lvl = if ($desktopUnpatched) { 'MEDIUM' } else { 'INFO' }
            $tail = if ($desktopUnpatched) { 'Reachable from a guest admin until Workstation/Fusion is updated.' } else { 'Product is at a fixed build; listed for reference.' }
            Add-Finding $lvl 'VM exposure' $vm (($exp -join '; ') + ". $tail") $f.FullName
        }
    }
}

# ---------------------------------------------------------------- logs
$ExtraIocs = New-Object System.Collections.ArrayList
function Import-IocFile([string]$path) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "IOC file not found: $path" }
    foreach ($line in Get-Content -LiteralPath $path) {
        $l = $line.Trim()
        if (-not $l -or $l.StartsWith('#')) { continue }
        $parts = $l -split ',', 3
        if ($parts.Count -ge 2 -and $parts[0] -match '^(?i)(ip|domain|url|sha256|sha1|md5|string)$') { $type = $parts[0].ToLowerInvariant(); $val = $parts[1].Trim(); $note = if ($parts.Count -ge 3) { $parts[2].Trim() } else { '' } }
        else { $type = 'string'; $val = $parts[0].Trim(); $note = if ($parts.Count -ge 2) { ($parts[1..($parts.Count - 1)] -join ',').Trim() } else { '' } }
        $val = $val -replace '\[\.\]', '.' -replace '^hxxp', 'http'
        if ($val.Length -lt 4) { continue }
        $rx = if ($type -eq 'domain' -or $type -eq 'ip') { '(?<![A-Za-z0-9.\-])' + [regex]::Escape($val) + '(?![A-Za-z0-9\-]|\.[A-Za-z0-9])' } else { [regex]::Escape($val) }
        [void]$ExtraIocs.Add([pscustomobject]@{ Type = $type; Value = $val; Note = $note; Regex = New-Object regex($rx, 'IgnoreCase') })
    }
    $Stats.ExtraIocs = $ExtraIocs.Count
}

function Get-LogLines([string]$f) {
    if ($f -match '(?i)\.gz$') {
        $fs = [IO.File]::OpenRead($f)
        try {
            $gz = New-Object IO.Compression.GZipStream($fs, [IO.Compression.CompressionMode]::Decompress)
            $sr = New-Object IO.StreamReader($gz)
            $t = $sr.ReadToEnd(); $sr.Close()
            return ($t -split "`r?`n")
        } finally { $fs.Close() }
    }
    return [IO.File]::ReadAllLines($f)
}

# Build banners as VMware products write them, e.g. "VMware ESXi 8.0.3 build-24022510", "VMware vCenter Server 8.0.3 build-24322831"
$BannerRx = New-Object regex('(?i)VMware\s+(ESXi?|vCenter(?:\s+Server)?|VirtualCenter(?:\s+Server)?)\s+(\d+\.\d+(?:\.\d+)*)\s*(?:Update\s*\w+\s*)?(?:\(|,)?\s*build[- ](\d{6,9})')
$HostRx = New-Object regex('^(?:<\d+>\d?\s*)?(?:\S+\s+)?(?:\w{3}\s+\d+\s+[\d:]+|\d{4}-\d\d-\d\dT[\d:.]+Z?[+\-\d:]*)\s+(\S+)\s')

function Search-Logs([string[]]$paths) {
    $files = @()
    foreach ($p in $paths) {
        if (-not (Test-Path -LiteralPath $p)) { throw "Log path not found: $p" }
        if (Test-Path -LiteralPath $p -PathType Leaf) { $files += Get-Item -LiteralPath $p }
        else { $files += @(Get-ChildItem -LiteralPath $p -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -match '(?i)^\.(log|txt|csv|json|gz|\d+)$' -or $_.Name -match '(?i)\.log\.' }) }
    }
    $seenBanner = @{}
    foreach ($f in $files) {
        $Stats.LogFiles++
        $ln = 0
        foreach ($line in Get-LogLines $f.FullName) {
            $ln++; $Stats.LogLines++
            if (-not $line) { continue }
            foreach ($m in $BannerRx.Matches($line)) {
                $kind = if ($m.Groups[1].Value -match '(?i)vCenter|VirtualCenter') { 'vCenter' } else { 'ESX' }
                $hm = $HostRx.Match($line)
                $src = if ($hm.Success) { $hm.Groups[1].Value } else { '(host not in line)' }
                $key = "$src|$kind|$($m.Groups[2].Value)|$($m.Groups[3].Value)"
                if ($seenBanner.ContainsKey($key)) { continue }
                $seenBanner[$key] = $true
                Test-Server $kind $src $m.Groups[2].Value ([int64]$m.Groups[3].Value) "$($f.Name):$ln" $m.Value
            }
            foreach ($i in $ExtraIocs) {
                if ($i.Regex.IsMatch($line)) {
                    $snip = $line.Trim(); if ($snip.Length -gt 200) { $snip = $snip.Substring(0, 200) + '...' }
                    Add-Finding 'HIGH' 'Log match (your IOC file)' $i.Value "$($i.Note) | $snip" "$($f.Name):$ln"
                }
            }
        }
    }
}

# ---------------------------------------------------------------- main
function Invoke-Main {
    Write-Host "VMSA-2026-0012 VMware Check $Version (Vairav Technology Security) - read-only"
    Write-Host "Reference: $Advisory"
    if ($RootPath -and -not (Test-Path -LiteralPath $RootPath)) { throw "RootPath not found: $RootPath" }
    if ($IocFile) { Import-IocFile $IocFile }

    foreach ($x in @($AboutXml | Where-Object { $_ })) {
        if (-not (Test-Path -LiteralPath $x -PathType Leaf)) { throw "AboutXml file not found: $x" }
        $Stats.AboutFiles++
        ConvertFrom-About (Get-Content -LiteralPath $x -Raw) ([IO.Path]::GetFileNameWithoutExtension($x)) $x
    }
    foreach ($c in @($InventoryCsv | Where-Object { $_ })) { Test-Inventory $c }
    foreach ($t in @($Target | Where-Object { $_ } | ForEach-Object { $_ -split ',' } | Where-Object { $_.Trim() })) {
        $t = $t.Trim(); $Stats.Targets++
        Write-Host "Querying $t (anonymous RetrieveServiceContent) ..."
        $xml = Invoke-Soap $t
        if ($xml) { ConvertFrom-About $xml $t "https://$t/sdk" }
    }

    $remoteOnly = ($Target -or $InventoryCsv -or $AboutXml -or $LogPath) -and -not $RootPath -and -not $VmPath
    if (-not $NoLocal -and -not $remoteOnly) {
        $plat = Get-Platform
        Write-Host "Checking this computer ($plat) for Workstation, Fusion and Remote Console ..."
        switch ($plat) { 'Windows' { Find-WindowsProducts } 'Linux' { Find-LinuxProducts } 'macOS' { Find-MacProducts } }
        if ($Stats.LocalProducts -eq 0) { Add-Finding 'INFO' 'Not installed' 'this computer' 'No VMware Workstation, Fusion or Remote Console installation found.' $plat }
        $unpatched = @($Findings | Where-Object { $_.Category -eq 'Affected build' -and ($_.Item -match 'Workstation|Fusion') }).Count -gt 0
        $dirs = if ($VmPath) { $VmPath } else { Get-DefaultVmDirs $plat }
        if ($dirs) { Test-VmxFiles $dirs $unpatched }
    }
    if ($LogPath) {
        if ($ExtraIocs.Count -eq 0) { Write-Host 'Log mode: Broadcom has published no indicators of compromise for VMSA-2026-0012; searching for VMware build banners only (add -IocFile for indicators published later).' }
        Search-Logs $LogPath
    }

    $show = if ($ShowAll) { @($Findings) } else { @($Findings | Where-Object { $_.Level -ne 'INFO' -or $_.Category -eq 'Fixed build' -or $_.Category -eq 'Not installed' -or $_.Category -eq 'Newer branch' }) }
    Write-Host ''
    foreach ($f in ($show | Sort-Object @{ e = { $Rank[$_.Level] }; Descending = $true }, Item)) {
        Write-Host ("[{0}] {1} | {2} | {3} ({4})" -f $f.Level, $f.Item, $f.Category, $f.Detail, $f.Source)
    }
    $max = 0
    foreach ($f in $Findings) { if ($Rank[$f.Level] -gt $max) { $max = $Rank[$f.Level] } }
    $counts = [ordered]@{}
    foreach ($lv in 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO') { $counts[$lv] = @($Findings | Where-Object { $_.Level -eq $lv }).Count }
    Write-Host ''
    Write-Host ("Products checked: {0} | Targets: {1} | Inventory rows: {2} | VMX files: {3} | Log files: {4} ({5} lines) | Extra indicators loaded: {6}" -f $Products.Count, $Stats.Targets, $Stats.InventoryRows, $Stats.VmxFiles, $Stats.LogFiles, $Stats.LogLines, $Stats.ExtraIocs)
    Write-Host ("Findings: CRITICAL {0}, HIGH {1}, MEDIUM {2}, INFO {3}" -f $counts.CRITICAL, $counts.HIGH, $counts.MEDIUM, $counts.INFO)
    $exit = 0
    if ($max -ge 3) { $exit = 3; Write-Host 'RESULT: affected VMware build found - update to the fixed version in VMSA-2026-0012 (exit 3).' }
    elseif ($max -eq 2) { $exit = 2; Write-Host 'RESULT: MEDIUM findings - review (exit 2).' }
    else { Write-Host 'RESULT: no affected build found in what was checked. This does not prove that nothing is affected (exit 0).' }

    if ($OutDir) {
        New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
        $Findings | Export-Csv -LiteralPath (Join-Path $OutDir 'findings.csv') -NoTypeInformation -Encoding UTF8
        $Products | Export-Csv -LiteralPath (Join-Path $OutDir 'products.csv') -NoTypeInformation -Encoding UTF8
        $sum = [ordered]@{ tool = 'VMSA-2026-0012-Check'; version = $Version; advisory = $Advisory; computer = [Environment]::MachineName; time_utc = (Get-Date).ToUniversalTime().ToString('o'); exit_code = $exit; counts = $counts; stats = $Stats }
        ($sum | ConvertTo-Json -Depth 4) | Set-Content -LiteralPath (Join-Path $OutDir 'summary.json') -Encoding UTF8
        Write-Host "Reports written to $OutDir"
    }
    return $exit
}

try { $code = Invoke-Main } catch { Write-Host "ERROR: $($_.Exception.Message)"; $code = 4 }
exit $code
