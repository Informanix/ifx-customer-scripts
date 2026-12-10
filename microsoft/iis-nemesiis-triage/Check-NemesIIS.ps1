<#
.SYNOPSIS
    Read-only triage for NemesIIS (CVE-2026-142748) and the IIS path-equivalence flaw CVE-2026-105519 on an
    IIS / ASP.NET server. Answers three separate questions:
      1. Is this server vulnerable to NemesIIS right now? (.NET Framework update, Dec 8, 2026)
      2. Is this server vulnerable to CVE-2026-105519 right now? (out-of-band Windows update, Dec 10, 2026)
      3. Is there evidence it was exploited?

.DESCRIPTION
    Checks, without changing anything on the server.

    PART 1 - EXPOSURE (is it vulnerable now?)
      - IIS (W3SVC) and the ASP.NET feature installed or not
      - Every System.Web.dll copy vs. the fixed builds of the Dec 8, 2026 .NET Framework updates
      - Windows Server 2012 / 2012 R2 (no fix listed)
      - Restart pending (a staged fix is not active until restart)
      - When the fix was installed and when it took effect (first restart afterwards)
      - CVE-2026-105519: OS build vs. the fixed build of the Dec 10, 2026 out-of-band Windows update,
        and whether any IIS application uses ASP.NET Forms authentication (which exploitation requires)

    PART 2 - EXPLOITATION (was it attacked, and did anything happen on the host?)
      Exploit attempts (IIS + HTTPERR logs): published request patterns. Each hit is compared to the
        time the fix took effect: attempts before then may have succeeded, later ones could not.
      Host evidence: o_*.txt output files, GodPotato, new scripts in Windows Temp, changed web-root files,
        w3wp.exe child processes (4688 / Sysmon / live), new accounts, admin group adds, new scheduled
        tasks, non-Microsoft IIS modules, NukeRAT host in DNS cache.

    Writes an HTML report (opened automatically when finished) and a CSV with every finding.
    The report lists coverage gaps (auditing off, no logs, not admin) that limit the exploitation answer.
    A "High" finding means investigate now; it is not proof of compromise on its own.
    No findings does not prove the server is clean (logging gaps, log rotation, attacker cleanup).

.PARAMETER Since
    Start of the hunt window. Default: 2026-12-08 (patch release; exploitation seen from Dec 9).

.PARAMETER OutputPath
    Folder for the HTML and CSV reports. Default: current folder.

.PARAMETER NoLaunch
    Do not open the HTML report when finished (for RMM or other unattended runs).
    When it does open, it opens through Explorer so the browser does not run as Administrator.

.EXAMPLE
    .\Check-NemesIIS.ps1
    .\Check-NemesIIS.ps1 -Since '2026-12-01' -OutputPath C:\IR
    .\Check-NemesIIS.ps1 -NoLaunch

.NOTES
    Run as Administrator in Windows PowerShell 5.1 (recommended: the WebAdministration module
    returns full objects there; PowerShell 7 loads it through a compatibility session). Read-only.
    Indicators as published on 2026-12-09; update the lists below as vendors publish more.
    Fixed builds and KBs come from third-party summaries of Microsoft's update guide:
    confirm them against the MSRC Security Update Guide for CVE-2026-142748.
#>
[CmdletBinding()]
param(
    [datetime]$Since = '2026-12-08',
    [string]$OutputPath = (Get-Location).Path,
    [switch]$NoLaunch
)

$ErrorActionPreference = 'SilentlyContinue'
$Findings = New-Object System.Collections.Generic.List[object]

# Category: Exposure | Attempt | Host | Coverage | Verdict
function Add-Finding {
    param([string]$Category, [string]$Severity, [string]$Check, [string]$Detail, [string]$Evidence = '')
    $Findings.Add([pscustomobject]@{
        Category = $Category; Severity = $Severity; Check = $Check; Detail = $Detail; Evidence = $Evidence
    })
    $color = @{ High = 'Red'; Medium = 'Yellow'; Info = 'Gray'; OK = 'Green' }[$Severity]
    Write-Host ("[{0}] {1}: {2}" -f $Severity, $Check, $Detail) -ForegroundColor $color
    if ($Evidence) {
        $flat = $Evidence -replace '\s+', ' '
        Write-Host ("        {0}" -f $flat.Substring(0, [Math]::Min(300, $flat.Length))) -ForegroundColor DarkGray
    }
}

function Get-EventDataMap {
    param($EventRecord)
    $map = @{}
    ([xml]$EventRecord.ToXml()).Event.EventData.Data | ForEach-Object { $map[$_.Name] = $_.'#text' }
    $map
}

# Every cmdlet runs with SilentlyContinue so one failed check does not stop the rest.
# To keep a failed check from looking like a clean result, unexpected errors are collected
# per section and reported as coverage gaps. Expected "nothing there" errors are ignored.
$ExpectedErrors = 'NoMatchingEventsFound|NoMatchingLogsFound|PathNotFound|ItemNotFound|NoServiceFoundForGivenName|CommandNotFoundException|Modules_ModuleNotFound'
$script:ErrorMark = if ($Error.Count) { $Error[0] } else { $null }

function Register-SectionErrors {
    param([string]$Section)
    $new = @()
    foreach ($er in $Error) {
        if ($null -ne $script:ErrorMark -and [object]::ReferenceEquals($er, $script:ErrorMark)) { break }
        $new += $er
    }
    $script:ErrorMark = if ($Error.Count) { $Error[0] } else { $null }
    $bad = @($new | Where-Object { "$($_.FullyQualifiedErrorId)" -notmatch $ExpectedErrors })
    if ($bad.Count) {
        $msgs = ($bad | ForEach-Object { "$($_.Exception.Message)".Trim() } | Select-Object -Unique -First 3) -join ' || '
        Add-Finding Coverage Info $Section "$($bad.Count) unexpected error(s) while checking this part - its results may be incomplete." $msgs
    }
}

function Write-Section {
    param([string]$Title)
    Write-Host "`n--- $Title ---" -ForegroundColor Cyan
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

Write-Host "`nNemesIIS / CVE-2026-105519 triage on $env:COMPUTERNAME  (hunt window: since $($Since.ToString('yyyy-MM-dd')))" -ForegroundColor Cyan
if (-not $isAdmin) {
    Write-Warning 'Not running as Administrator: Security log, Sysmon and some folders will be skipped.'
    Add-Finding Coverage Info 'Coverage' 'Not run as Administrator: Security log, Sysmon, feature state and some folders were not checked.'
}

# ===========================================================================
# PART 1 - EXPOSURE: is this server vulnerable right now?
# ===========================================================================
Write-Section 'PART 1 - Exposure (is it vulnerable now?)'

$os    = Get-CimInstance Win32_OperatingSystem
$build = [int]$os.BuildNumber
$ubr   = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR
$netRelease = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full').Release
$lastBoot = $os.LastBootUpTime

Add-Finding Exposure Info 'OS' ("{0} build {1}.{2}, .NET 4.x release key {3}, last boot {4}" -f $os.Caption, $build, $ubr, $netRelease, $lastBoot)

# --- IIS and ASP.NET present? ---
$w3svc = Get-Service W3SVC
if ($w3svc) {
    Add-Finding Exposure Info 'IIS' "W3SVC is installed: status $($w3svc.Status), start type $($w3svc.StartType)."
} else {
    Add-Finding Exposure Info 'IIS' 'W3SVC (IIS web service) is not installed.'
}

# Get-WindowsFeature / Get-WindowsOptionalFeature query Windows servicing and can hang while an
# update is installing or a restart is pending. Run them in a background job with a time limit.
function Invoke-WithTimeout {
    param([scriptblock]$Block, [int]$Seconds = 120)
    $job = Start-Job -ScriptBlock $Block
    if (Wait-Job $job -Timeout $Seconds) {
        $result = @(Receive-Job $job)
        Remove-Job $job -Force
        return ,$result
    }
    Stop-Job $job; Remove-Job $job -Force
    return $null
}

# Two different features are both called "ASP.NET 4.8" in Server Manager:
#  - Web-Asp-Net45 / Web-Asp-Net: IIS role service (Web Server > Application Development > ASP.NET).
#    This is what makes IIS run ASP.NET pages, and what the exposure answer is based on.
#  - NET-Framework-45-ASPNET: .NET Framework feature, installed by default on Windows Server.
#    It does not by itself let IIS run ASP.NET pages. Reported for context only.
$aspState = 'Unknown'
$fwAspNet = $null
$featureTimedOut = $false
if ($w3svc) {
    Write-Host 'Checking the ASP.NET feature (up to 2 minutes; Windows servicing can be slow)...' -ForegroundColor Gray
    if (Get-Command Get-WindowsFeature) {
        $feat = Invoke-WithTimeout { Get-WindowsFeature -Name Web-Asp-Net45, Web-Asp-Net, NET-Framework-45-ASPNET | Select-Object Name, Installed }
        if ($null -eq $feat) { $featureTimedOut = $true }
        else {
            $role = @($feat | Where-Object { $_.Name -like 'Web-Asp-Net*' })
            if ($role.Count) { $aspState = if (@($role | Where-Object Installed).Count) { 'Installed' } else { 'NotInstalled' } }
            $fw = @($feat | Where-Object Name -eq 'NET-Framework-45-ASPNET')
            if ($fw.Count) { $fwAspNet = [bool]$fw[0].Installed }
        }
    }
    elseif ($isAdmin) {
        $of = Invoke-WithTimeout { 'IIS-ASPNET45', 'IIS-ASPNET' | ForEach-Object { Get-WindowsOptionalFeature -Online -FeatureName $_ } | Select-Object FeatureName, @{ n = 'State'; e = { "$($_.State)" } } }
        if ($null -eq $of) { $featureTimedOut = $true }
        elseif ($of.Count) { $aspState = if (@($of | Where-Object State -eq 'Enabled').Count) { 'Installed' } else { 'NotInstalled' } }
    }
    if ($aspState -eq 'Unknown') {
        # Fallback: IIS records installed components in the registry. Used only to confirm ASP.NET is
        # present; a missing value is not treated as proof that it is absent.
        $comp = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\InetStp\Components'
        if ($comp.ASPNET45 -eq 1 -or $comp.ASPNET -eq 1) { $aspState = 'Installed' }
    }
    if ($featureTimedOut) {
        Add-Finding Coverage Info 'ASP.NET' 'The Windows feature query timed out after 2 minutes (Windows servicing busy, often while an update installs or a restart is pending). ASP.NET state taken from the IIS registry where possible.'
    }
}
if ($w3svc) {
    switch ($aspState) {
        'Installed'    { Add-Finding Exposure Info 'ASP.NET' 'The IIS ASP.NET role service is installed (Web Server > Application Development > ASP.NET; Web-Asp-Net45 / Web-Asp-Net).' }
        'NotInstalled' { Add-Finding Exposure Info 'ASP.NET' 'The IIS ASP.NET role service is not installed (Web Server > Application Development > ASP.NET; Web-Asp-Net45 / Web-Asp-Net).' }
        default        { Add-Finding Coverage Info 'ASP.NET' 'Could not determine whether the IIS ASP.NET role service is installed - assuming it is.' }
    }
    if ($null -ne $fwAspNet) {
        $fwState = if ($fwAspNet) { 'is installed' } else { 'is not installed' }
        Add-Finding Exposure Info 'ASP.NET' "The .NET Framework 'ASP.NET 4.8' feature (NET-Framework-45-ASPNET) $fwState. This is a separate feature from the IIS role service, installed by default on Windows Server; on its own it does not let IIS run ASP.NET pages."
    }
}

# --- Fixed builds ---
# Dec 8, 2026 fixes by OS build. CONFIRM against the MSRC Security Update Guide.
$kbMap = @{
    14393 = @('KB5134786', 'KB5137295')   # Server 2016 / Win10 1607
    17763 = @('KB5137290', 'KB5137289')   # Server 2019 / Win10 1809
    19044 = @('KB5137285', 'KB5137288')   # Win10 21H2
    19045 = @('KB5137285', 'KB5137288')   # Win10 22H2
    20348 = @('KB5137287', 'KB5137284')   # Server 2022
    26100 = @('KB5137282')                # Server 2025 / Win11 24H2
    26200 = @('KB5137282')                # Win11 25H2
    26300 = @('KB5137299')                # Win11 26H2
    28000 = @('KB5137297', 'KB5138063')   # Win11 26H1
}
$fixed20 = @{ 14393 = 8990; 17763 = 9077 }   # 2.0 (.NET 3.5) System.Web threshold depends on the OS
$fixed20Default = 9192
$fixed481 = if ($build -eq 26300) { 10011 } else { 9366 }
$noFixOs = $build -in 9200, 9600

# --- System.Web.dll versions: every copy must be at or above the fixed build ---
$swPaths = @(
    "$env:SystemRoot\Microsoft.NET\Framework*\v*\System.Web.dll",
    "$env:SystemRoot\Microsoft.NET\assembly\GAC_*\System.Web\*\System.Web.dll",
    "$env:SystemRoot\assembly\GAC_*\System.Web\*\System.Web.dll"
)
$unpatched = 0; $checked = 0
$belowFixed = [ordered]@{}   # "version|label" -> list of paths
foreach ($f in @(Get-ChildItem -Path $swPaths -File)) {
    $vi = $f.VersionInfo
    $maj = $vi.FileMajorPart; $min = $vi.FileMinorPart; $bld = $vi.FileBuildPart; $rev = $vi.FilePrivatePart
    $need = $null; $cmp = $null; $label = ''
    if ($maj -eq 2 -and $min -eq 0 -and $bld -eq 50727) {
        $need = if ($fixed20.ContainsKey($build)) { $fixed20[$build] } else { $fixed20Default }
        $cmp = $rev; $label = "2.0.50727.$need"
    }
    elseif ($maj -eq 4 -and $min -eq 8 -and $bld -ge 9000) { $need = $fixed481; $cmp = $bld; $label = "4.8.$need.0 (4.8.1)" }
    elseif ($maj -eq 4 -and $min -eq 8) { $need = 4813; $cmp = $bld; $label = '4.8.4813.0 (4.8)' }
    elseif ($maj -eq 4 -and $min -eq 7) { $need = 4152; $cmp = $bld; $label = '4.7.4152.0 (4.6.2-4.7.2)' }
    elseif ($maj -eq 4 -and $min -eq 6) { $need = [int]::MaxValue; $cmp = 0; $label = '4.7.4152.0 (4.6.x has no fixed build)' }
    if ($null -eq $need) { continue }
    $checked++
    if ($cmp -lt $need) {
        $key = "$maj.$min.$bld.$rev|$label"
        if (-not $belowFixed.Contains($key)) { $belowFixed[$key] = New-Object System.Collections.Generic.List[string] }
        $belowFixed[$key].Add($f.FullName)
        $unpatched++
    }
}
foreach ($key in $belowFixed.Keys) {
    $ver, $lbl = $key -split '\|', 2
    $paths = $belowFixed[$key]
    Add-Finding Exposure High 'Patch' "System.Web.dll $ver is below fixed build $lbl ($($paths.Count) cop$(if ($paths.Count -eq 1) { 'y' } else { 'ies' }))" ($paths -join ' | ')
}

$patchState = if ($noFixOs) { 'NoFix' } elseif ($checked -eq 0) { 'Unknown' } elseif ($unpatched -gt 0) { 'Unpatched' } else { 'Patched' }
switch ($patchState) {
    'NoFix'   { Add-Finding Exposure High 'Patch' 'Windows Server 2012 / 2012 R2: Microsoft lists no NemesIIS fix for this OS.' }
    'Unknown' { Add-Finding Coverage Info 'Patch' 'Could not read System.Web.dll versions - check the .NET Framework build manually.' }
    'Patched' { Add-Finding Exposure OK 'Patch' "All $checked System.Web.dll copies are at or above the fixed builds." }
}

$rebootPending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
                 (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
if ($rebootPending) { Add-Finding Exposure Medium 'Restart' 'Windows reports a restart is pending for installed updates. A staged .NET fix is not active until restart.' }

# --- When was the fix installed, and when did it take effect? ---
$installTime = $null
if ($kbMap.ContainsKey($build)) {
    $kbs = $kbMap[$build]
    # Setup event 2 = package state change. Match on the KB number only, so it works on any OS language.
    $setupEv = @(Get-WinEvent -FilterHashtable @{ LogName = 'Setup'; Id = 2 } | Where-Object { $_.Message -match ($kbs -join '|') })
    if ($setupEv.Count) {
        $installTime = ($setupEv | Sort-Object TimeCreated | Select-Object -Last 1).TimeCreated
    } else {
        $hf = @(Get-HotFix | Where-Object { $_.HotFixID -in $kbs -and $_.InstalledOn })
        # InstalledOn has no time of day: use the end of that day (conservative).
        if ($hf.Count) { $installTime = ($hf | Sort-Object InstalledOn | Select-Object -Last 1).InstalledOn.AddDays(1) }
    }
    if ($installTime) { Add-Finding Exposure Info 'Patch' "NemesIIS update ($($kbs -join ' / ')) installed around $installTime." }
}

$fixEffective = $null
if ($patchState -eq 'Patched' -and -not $rebootPending) {
    if ($installTime) {
        $bootAfter = Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-General'; Id = 12; StartTime = $installTime } -Oldest -MaxEvents 1
        $fixEffective = if ($bootAfter) { $bootAfter.TimeCreated } elseif ($lastBoot -gt $installTime) { $lastBoot } else { $null }
    }
    if ($fixEffective) {
        Add-Finding Exposure Info 'Patch' "Fix active since the first restart after install: $fixEffective."
    } else {
        Add-Finding Coverage Info 'Patch' 'Could not determine when the fix took effect - every exploit attempt in the logs is treated as before the fix.'
    }
}

# --- Exposure verdict ---
$w3svcNote = if ($w3svc -and "$($w3svc.Status)" -ne 'Running') { " W3SVC is currently $($w3svc.Status), so the site is not serving requests until it starts." } else { '' }
if (-not $w3svc) {
    $exposure = 'NOT EXPOSED'
    $exposureWhy = 'IIS is not installed.'
    if ($patchState -in 'Unpatched', 'NoFix') { $exposureWhy += ' .NET Framework is unpatched - install the update anyway.' }
}
elseif ($aspState -eq 'NotInstalled') {
    # Inference: public reporting implies the ASP.NET feature is required, but Microsoft has not stated it.
    $exposure = 'LIKELY NOT EXPOSED'
    $exposureWhy = 'IIS does not have the ASP.NET role service installed (Web-Asp-Net45 / Web-Asp-Net). Public reporting implies it is required for the exploit; Microsoft has not confirmed it.'
    if ($patchState -in 'Unpatched', 'NoFix') { $exposureWhy += ' .NET Framework is unpatched - install the update before ASP.NET is ever added.' }
}
elseif ($patchState -eq 'NoFix') {
    $exposure = 'VULNERABLE'; $exposureWhy = "No fix exists for this OS.$w3svcNote"
}
elseif ($patchState -eq 'Unpatched') {
    $exposure = 'VULNERABLE'; $exposureWhy = "$unpatched System.Web.dll $(if ($unpatched -eq 1) { 'copy is' } else { 'copies are' }) below the fixed build.$w3svcNote"
    if ($rebootPending) { $exposureWhy += ' A restart is pending: the update may be staged - restart, then run this again.' }
}
elseif ($patchState -eq 'Patched' -and $rebootPending) {
    $exposure = 'VULNERABLE UNTIL RESTART'; $exposureWhy = 'Fixed files are present but a restart is pending.'
}
elseif ($patchState -eq 'Patched') {
    $exposure = 'NOT VULNERABLE'; $exposureWhy = 'All System.Web.dll copies are at or above the fixed builds and no restart is pending.'
}
else {
    $exposure = 'UNKNOWN'; $exposureWhy = 'System.Web.dll versions could not be read.'
}

# --- CVE-2026-105519: IIS path-equivalence flaw, fixed by the Dec 10, 2026 out-of-band Windows updates ---
# Separate from NemesIIS: it needs the Windows update, not the .NET one. Per CISA's KEV entry, exploitation
# requires an application that uses ASP.NET Forms authentication with configuration-based access restrictions.
# The updates are cumulative, so an OS build (build.UBR) at or above the fixed build has the fix.
# Fixed builds from Microsoft's KB pages unless marked. CONFIRM against the MSRC entry for CVE-2026-105519.
$iisFixTable = @{
    14393 = @{ Ubr = 9784;  Kb = 'KB5143581' }   # Server 2016 / Win10 1607
    17763 = @{ Ubr = 9625;  Kb = 'KB5143582' }   # Server 2019 / Win10 1809 (CVE record)
    19044 = @{ Ubr = 7943;  Kb = 'KB5143583' }   # Win10 21H2
    19045 = @{ Ubr = 7943;  Kb = 'KB5143583' }   # Win10 22H2
    20348 = @{ Ubr = 6019;  Kb = 'KB5143584' }   # Server 2022
    26200 = @{ Ubr = 10251; Kb = 'KB5143579' }   # Win11 25H2 (third-party reports)
    26300 = @{ Ubr = 10251; Kb = 'KB5143579' }   # Win11 26H2 (third-party reports)
    28000 = @{ Ubr = 3782;  Kb = 'KB5143578' }   # Win11 26H1 (third-party reports)
}
# Build 26100 is shared by Server 2025 and Windows 11 24H2, which use different revision numbers.
$isServer = "$($os.ProductType)" -ne '1'
if ($build -eq 26100) {
    $iisFixTable[26100] = if ($isServer) { @{ Ubr = 34034; Kb = 'KB5143580' } } else { @{ Ubr = 10251; Kb = 'KB5143579' } }  # 24H2: CVE record
}
$iisHotpatch = @{ Ubr = 33922; Kb = 'KB5143588' }   # Server 2025 hotpatch (third-party reports)

$iisFixState = 'Unknown'; $iisKb = $null; $iisNeed = $null
if ($noFixOs) { $iisFixState = 'NoFix' }
elseif ($iisFixTable.ContainsKey($build) -and $null -ne $ubr) {
    $fx = $iisFixTable[$build]; $iisKb = $fx.Kb; $iisNeed = "$build.$($fx.Ubr)"
    $ubrN = [int]$ubr
    if ($ubrN -ge $fx.Ubr) { $iisFixState = 'Patched' }
    elseif ($build -eq 26100 -and $isServer) {
        # Hotpatch-enrolled Server 2025 reports a lower revision (26100.33922) than the regular update
        # (26100.34034), and the regular December 8 update (26100.34029) sits between them. So confirm the
        # hotpatch by KB; only the exact hotpatch build without the KB in Get-HotFix is left to verify.
        $iisKb = "$($fx.Kb), or hotpatch $($iisHotpatch.Kb)"
        $iisNeed = "$iisNeed (hotpatch: $build.$($iisHotpatch.Ubr) with $($iisHotpatch.Kb))"
        if (@(Get-HotFix | Where-Object HotFixID -eq $iisHotpatch.Kb).Count) { $iisFixState = 'Patched' }
        elseif ($ubrN -eq $iisHotpatch.Ubr) { $iisFixState = 'Verify' }
        else { $iisFixState = 'Unpatched' }
    }
    else { $iisFixState = 'Unpatched' }
}
switch ($iisFixState) {
    'Patched'   { Add-Finding Exposure OK 'IIS update' "OS build $build.$ubr includes the CVE-2026-105519 fix ($iisKb; fixed build $iisNeed)." }
    'Unpatched' { Add-Finding Exposure High 'IIS update' "OS build $build.$ubr is below $iisNeed - the Dec 10, 2026 out-of-band Windows update ($iisKb) for CVE-2026-105519 is not active." }
    'Verify'    { Add-Finding Exposure Medium 'IIS update' "OS build $build.$ubr is the Server 2025 hotpatch build, but $($iisHotpatch.Kb) was not found in the installed updates. Check Windows Update history for $($iisHotpatch.Kb), or install KB5143580." }
    'NoFix'     { Add-Finding Exposure High 'IIS update' 'Windows Server 2012 / 2012 R2: Microsoft lists no out-of-band update for CVE-2026-105519 for this OS.' }
    default     { Add-Finding Coverage Info 'IIS update' "OS build $build.$ubr is not in this script's CVE-2026-105519 table - check the installed Windows update against the MSRC entry." }
}

# Web roots of every IIS site and application (also used by the file checks in Part 2).
$webRoots = @()
if ($w3svc) {
    Import-Module WebAdministration -ErrorAction SilentlyContinue
    $webRoots = @("$env:SystemDrive\inetpub\wwwroot")
    try { $webRoots += Get-Website | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.physicalPath) } } catch { }
    try { $webRoots += Get-WebApplication | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.PhysicalPath) } } catch { }
    $webRoots = @($webRoots | Where-Object { $_ -and (Test-Path $_) } | Sort-Object -Unique)
}

# ASP.NET Forms authentication: the .NET root config files plus every web.config under the site and
# application folders. Comments are removed first; the element may span several lines.
$formsState = 'Unknown'; $formsFiles = @()
if ($w3svc -and $webRoots.Count) {
    $cfgFiles = @(Get-ChildItem -Path "$env:SystemRoot\Microsoft.NET\Framework*\v*\Config\*" -Include web.config, machine.config -File)
    foreach ($root in $webRoots) { $cfgFiles += @(Get-ChildItem $root -Recurse -File -Filter web.config) }
    foreach ($c in $cfgFiles) {
        $txt = Get-Content -LiteralPath $c.FullName -Raw
        if ($txt -and (($txt -replace '(?s)<!--.*?-->', '') -match '(?is)<authentication\b[^>]*\bmode\s*=\s*["'']Forms["'']')) { $formsFiles += $c.FullName }
    }
    $formsState = if ($formsFiles.Count) { 'Found' } else { 'NotFound' }
}
switch ($formsState) {
    'Found'    { Add-Finding Exposure Info 'Forms auth' "ASP.NET Forms authentication is configured in $($formsFiles.Count) file(s), so CVE-2026-105519 can apply." ($formsFiles -join ' | ') }
    'NotFound' { Add-Finding Exposure Info 'Forms auth' "No ASP.NET Forms authentication found in the .NET root config or in web.config files under the IIS site and application folders ($($webRoots.Count) folder(s)). Per CISA, CVE-2026-105519 requires it." }
    default    { if ($w3svc) { Add-Finding Coverage Info 'Forms auth' 'Could not find the IIS site folders to check for ASP.NET Forms authentication - assuming CVE-2026-105519 can apply.' } }
}

# --- CVE-2026-105519 verdict ---
$iisRestart = if ($rebootPending) { ' A restart is pending: the update may be installed but is not active until restart.' } else { '' }
if (-not $w3svc) {
    $iisExposure = 'NOT EXPOSED'; $iisWhy = 'IIS is not installed.'
}
elseif ($iisFixState -eq 'Patched') {
    $iisExposure = 'NOT VULNERABLE'; $iisWhy = "OS build $build.$ubr includes the fix."
}
elseif ($aspState -eq 'NotInstalled') {
    $iisExposure = 'LIKELY NOT EXPOSED'
    $iisWhy = 'IIS does not have the ASP.NET role service installed, and per CISA exploitation requires an application that uses ASP.NET Forms authentication.'
    if ($iisFixState -in 'Unpatched', 'Verify', 'NoFix') { $iisWhy += " The Windows update is not confirmed.$iisRestart" }
}
elseif ($iisFixState -eq 'Unpatched' -and $formsState -eq 'NotFound') {
    $iisExposure = 'UNPATCHED - LIKELY NOT EXPLOITABLE'
    $iisWhy = "OS build $build.$ubr is below $iisNeed, but no ASP.NET Forms authentication was found, which per CISA exploitation requires.$iisRestart"
}
elseif ($iisFixState -eq 'Unpatched') {
    $iisExposure = 'VULNERABLE'
    $formsNote = if ($formsState -eq 'Found') { ' ASP.NET Forms authentication is in use.' } else { ' Forms authentication could not be checked.' }
    $iisWhy = "OS build $build.$ubr is below $iisNeed.$formsNote$iisRestart$w3svcNote"
}
elseif ($iisFixState -eq 'Verify') {
    $iisExposure = 'VERIFY'; $iisWhy = "OS build $build.$ubr may be a hotpatched Server 2025, but the hotpatch $($iisHotpatch.Kb) was not found."
}
elseif ($iisFixState -eq 'NoFix') {
    $iisExposure = 'NO UPDATE LISTED'; $iisWhy = 'Microsoft lists no out-of-band update for CVE-2026-105519 for Windows Server 2012 / 2012 R2.'
}
else {
    $iisExposure = 'UNKNOWN'; $iisWhy = "OS build $build.$ubr is not in this script's table."
}

Register-SectionErrors 'Errors: exposure checks'

# ===========================================================================
# PART 2 - EXPLOITATION: was it attacked, and is there evidence on the host?
# ===========================================================================
Write-Section 'PART 2a - Exploit attempts (IIS and HTTPERR logs)'

$logDirs = New-Object System.Collections.Generic.List[string]
try {
    Import-Module WebAdministration -ErrorAction Stop
    $default = (Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter 'system.applicationHost/sites/siteDefaults/logFile' -Name directory).Value
    if ($default) { $logDirs.Add([Environment]::ExpandEnvironmentVariables($default)) }
    foreach ($site in Get-Website) {
        $d = $site.logFile.directory
        if ($d) { $logDirs.Add([Environment]::ExpandEnvironmentVariables($d)) }
    }
} catch { if ($w3svc) { Add-Finding Coverage Info 'Logs' 'WebAdministration module not available - only the default IIS log folder was searched.' } }
$logDirs.Add("$env:SystemDrive\inetpub\logs\LogFiles")
$logDirs = @($logDirs | Where-Object { $_ -and (Test-Path $_) } | Sort-Object -Unique)
$httpErrDir = "$env:SystemRoot\System32\LogFiles\HTTPERR"

# Published request indicators. Non-ASCII characters appear raw (UTF-8 logging) or %-encoded.
$q = '(?:[\u201C\u201D\uFF02"]|%E2%80%9[CD]|%EF%BC%82|%22|%u201[CD]|%uFF02)'
$logPatterns = [ordered]@{
    'Exploit path breakout (quote + ,N))'   = "$q\s*(?:,|%2C)\s*\d+\)"
    'Unicode line separator in path'        = '\u2028|%E2%80%A8|%u2028'
    'Injected VB code in path'              = 'Shared\+Sub\+New|HttpContext\.Current\.Response|Sub\+R\(__ctrl\)|#Const\+P=1'
    'WinSxS aspnet_webadmin traversal'      = 'WinSxS.{0,200}aspnet_webadmin'
    'Read-back of o_xxxxxx.txt output file' = '/o_[a-z0-9]{6}\.txt'
    'Very long padding path (250+ chars)'   = '\s/[^\s]{249,}\s'
}
$weakPatterns = @('Very long padding path (250+ chars)')

$w3cFiles = @()
foreach ($d in $logDirs) { $w3cFiles += @(Get-ChildItem $d -Recurse -File -Filter *.log | Where-Object LastWriteTime -ge $Since) }
$errFiles = @()
if (Test-Path $httpErrDir) { $errFiles = @(Get-ChildItem $httpErrDir -File -Filter *.log | Where-Object LastWriteTime -ge $Since) }
$logFiles = @($w3cFiles) + @($errFiles)

Add-Finding Attempt Info 'Logs' ("Scanning {0} log file(s) in: {1}" -f $logFiles.Count, ((@($logDirs) + $httpErrDir) -join '; '))
if ($w3svc -and $w3cFiles.Count -eq 0) {
    Add-Finding Coverage Medium 'Logs' 'No IIS site (W3C) logs in the window - the site may not have served any requests, or logging is off or relocated. Exploit requests that reached IIS cannot be checked; only HTTPERR (requests rejected by HTTP.sys) was searched.'
}

# IIS W3C and HTTPERR lines start with a UTC date and time.
$fixUtc = if ($fixEffective) { $fixEffective.ToUniversalTime() } else { $null }
$inv = [Globalization.CultureInfo]::InvariantCulture
$utcStyle = [Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal

# Read each log file once with all patterns, then sort the matching lines by pattern in memory.
$allHits = @($logFiles | Select-String -Pattern @($logPatterns.Values) -Encoding UTF8)
foreach ($name in $logPatterns.Keys) {
    $pat = $logPatterns[$name]
    $hits = @($allHits | Where-Object { $_.Line -match $pat })
    if (-not $hits.Count) { continue }

    $times = foreach ($h in $hits) {
        $ts = $null
        if ($h.Line -match '^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})') {
            $ts = [datetime]::ParseExact($Matches[1], 'yyyy-MM-dd HH:mm:ss', $inv, $utcStyle)
        }
        [pscustomobject]@{ Time = $ts }
    }
    $preFix = @($times | Where-Object { -not $fixUtc -or -not $_.Time -or $_.Time -lt $fixUtc }).Count
    $known  = @($times | Where-Object Time | Sort-Object Time)
    $range  = if ($known.Count) { " First $($known[0].Time.ToString('u')), last $($known[-1].Time.ToString('u'))." } else { '' }
    $sample = ($hits | Select-Object -First 3 | ForEach-Object { "$($_.Filename):$($_.LineNumber) $($_.Line)" }) -join ' || '

    if ($name -in $weakPatterns) {
        Add-Finding Attempt Medium 'IIS log' ("{0}: {1} hit(s).{2}" -f $name, $hits.Count, $range) $sample
    }
    elseif ($preFix -gt 0) {
        $when = if ($fixUtc) { "$preFix before the fix took effect ($($fixUtc.ToString('u')))" } else { 'fix not confirmed active, so all could have succeeded' }
        Add-Finding Attempt High 'IIS log' ("{0}: {1} hit(s), {2}.{3}" -f $name, $hits.Count, $when, $range) $sample
    }
    else {
        Add-Finding Attempt Medium 'IIS log' ("{0}: {1} hit(s), all after the fix took effect ({2}) - attempts only, could not have succeeded.{3}" -f $name, $hits.Count, $fixUtc.ToString('u'), $range) $sample
    }
}

Register-SectionErrors 'Errors: log search'
Write-Section 'PART 2b - Evidence on the host'

# --- Files ---
$tempDir = "$env:SystemRoot\Temp"
foreach ($f in Get-ChildItem $tempDir -File | Where-Object Name -match '^o_[a-z0-9]{6}\.txt$') {
    Add-Finding Host High 'Temp file' "Exploit output file $($f.FullName) ($($f.LastWriteTime))" ((Get-Content $f.FullName -TotalCount 5) -join ' | ')
}
foreach ($f in Get-ChildItem $tempDir -File | Where-Object { $_.Name -match '^(gp|GodPotato.*)\.exe$' }) {
    Add-Finding Host High 'Temp file' "Possible GodPotato: $($f.FullName) ($($f.LastWriteTime))"
}
foreach ($f in Get-ChildItem $tempDir -File -Recurse -Include *.bat, *.cmd, *.ps1, *.exe | Where-Object LastWriteTime -ge $Since) {
    Add-Finding Host Medium 'Temp file' "New script/executable in Windows Temp: $($f.FullName) ($($f.LastWriteTime))"
}

# Web roots (collected in Part 1): new or changed server-side files since the window opened.

$scriptExt = '*.aspx', '*.ashx', '*.asmx', '*.asp', '*.cshtml', '*.vbhtml', '*.config', '*.svc', '*.php', '*.jsp'
foreach ($root in $webRoots) {
    foreach ($f in Get-ChildItem $root -Recurse -File -Include $scriptExt | Where-Object { $_.LastWriteTime -ge $Since -or $_.CreationTime -ge $Since }) {
        Add-Finding Host Medium 'Web root' "Server-side file created/changed in window: $($f.FullName) (created $($f.CreationTime), modified $($f.LastWriteTime))"
    }
}

# Temporary ASP.NET Files: expect some after patching/restarting (sites recompile).
foreach ($d in Get-ChildItem "$env:SystemRoot\Microsoft.NET\Framework*\v*\Temporary ASP.NET Files" -Directory) {
    $n = @(Get-ChildItem $d.FullName -Recurse -File | Where-Object CreationTime -ge $Since).Count
    if ($n -gt 0) { Add-Finding Host Info 'Temp ASP.NET' "$n new compiled file(s) under $($d.FullName) - normal after patching or restarts; compare against deployment times." }
}

Register-SectionErrors 'Errors: file checks'

# --- Process creation history (w3wp.exe as parent) ---
$suspectChildren = 'cmd.exe', 'powershell.exe', 'pwsh.exe', 'vbc.exe', 'csc.exe', 'whoami.exe', 'hostname.exe',
                   'ipconfig.exe', 'tasklist.exe', 'netstat.exe', 'net.exe', 'net1.exe', 'route.exe', 'certutil.exe',
                   'findstr.exe', 'systeminfo.exe', 'rundll32.exe', 'mshta.exe', 'bitsadmin.exe', 'curl.exe'
$compilers = 'vbc.exe', 'csc.exe'
# Discovery tools seen directly under w3wp.exe in NemesIIS exploitation. Legitimate web apps rarely start these.
$discovery = 'whoami.exe', 'hostname.exe', 'ipconfig.exe', 'tasklist.exe', 'netstat.exe', 'net.exe', 'net1.exe',
             'route.exe', 'systeminfo.exe', 'certutil.exe', 'findstr.exe', 'bitsadmin.exe'
$iocCmd = 'NEMESIIS|o_[a-z0-9]{6}\.txt|set /a \d{8}-1|aliyuncs|GodPotato|gp\.exe|xmrig|machineKey|connectionString|AWS_SECRET_ACCESS_KEY|DecryptionKey'

$sinceUtc = $Since.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
$w3wp64 = "$env:SystemRoot\System32\inetsrv\w3wp.exe"
$w3wp32 = "$env:SystemRoot\SysWOW64\inetsrv\w3wp.exe"

function Test-W3wpChild {
    param([string]$Source, $EventRecord, [string]$ParentField, [string]$ImageField)
    $data = Get-EventDataMap $EventRecord
    if ($data[$ParentField] -notlike '*\w3wp.exe') { return }
    $child = Split-Path $data[$ImageField] -Leaf
    $cmd   = $data['CommandLine']
    if ($child -in $suspectChildren -or $cmd -match $iocCmd) {
        # High only for exploit-specific signs: an indicator in the command line or a discovery tool.
        # Shells without an indicator can be legitimate apps (Medium); compiler runs are normal ASP.NET (Info).
        $sev = if ($cmd -match $iocCmd -or $child -in $discovery) { 'High' } elseif ($child -in $compilers) { 'Info' } else { 'Medium' }
        $who = if ($data['User']) { " (user $($data['User']))" } else { '' }
        Add-Finding Host $sev "Process history ($Source)" "$($EventRecord.TimeCreated) w3wp.exe -> $child$who" $cmd
    }
}

if ($isAdmin) {
    # Security 4688 (needs "Audit Process Creation"; command line needs the include-command-line policy)
    if ($noFixOs) { Add-Finding Coverage Info 'Process history' '4688 events on Windows Server 2012 / 2012 R2 do not record the parent process name, so past w3wp.exe child processes cannot be checked from the Security log.' }
    $any4688 = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4688; StartTime = $Since } -MaxEvents 1
    if (-not $any4688) { Add-Finding Coverage Info 'Process history' 'No 4688 events in window: process creation auditing is off, so past w3wp.exe child processes cannot be checked from the Security log.' }
    $xp4688 = "*[System[EventID=4688 and TimeCreated[@SystemTime>='$sinceUtc']]] and *[EventData[Data[@Name='ParentProcessName']='$w3wp64' or Data[@Name='ParentProcessName']='$w3wp32']]"
    foreach ($e in @(Get-WinEvent -LogName Security -FilterXPath $xp4688)) { Test-W3wpChild '4688' $e 'ParentProcessName' 'NewProcessName' }

    # Sysmon Event ID 1
    if (Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational') {
        $xpSysmon = "*[System[EventID=1 and TimeCreated[@SystemTime>='$sinceUtc']]] and *[EventData[Data[@Name='ParentImage']='$w3wp64' or Data[@Name='ParentImage']='$w3wp32']]"
        foreach ($e in @(Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -FilterXPath $xpSysmon)) { Test-W3wpChild 'Sysmon' $e 'ParentImage' 'Image' }
    } else {
        Add-Finding Coverage Info 'Process history' 'Sysmon is not installed.'
    }
}

Register-SectionErrors 'Errors: process history'

# --- Live processes ---
$procs = Get-CimInstance Win32_Process
$w3wpIds = @($procs | Where-Object Name -eq 'w3wp.exe' | ForEach-Object ProcessId)
foreach ($p in $procs | Where-Object { $_.ParentProcessId -in $w3wpIds -and $_.Name -ne 'conhost.exe' }) {
    $sev = if ($p.CommandLine -match $iocCmd -or $p.Name -in $discovery) { 'High' } elseif ($p.Name -in $compilers) { 'Info' } else { 'Medium' }
    Add-Finding Host $sev 'Live process' "w3wp.exe child running now: $($p.Name) (PID $($p.ProcessId))" $p.CommandLine
}
foreach ($p in $procs | Where-Object { $_.Name -match 'xmrig|godpotato|^gp\.exe$|nukerat' -or $_.CommandLine -match 'stratum\+tcp|aliyuncs' }) {
    Add-Finding Host High 'Live process' "Suspicious process: $($p.Name) (PID $($p.ProcessId))" $p.CommandLine
}

Register-SectionErrors 'Errors: live processes'

# --- Persistence ---
$taskRoot = "$env:SystemRoot\System32\Tasks"
foreach ($task in Get-ScheduledTask) {
    $reg = $null
    try { if ($task.Date) { $reg = [datetime]$task.Date } } catch { }
    $file = Get-Item (Join-Path $taskRoot ($task.TaskPath.TrimStart('\') + $task.TaskName))
    $fileTime = if ($file) { $file.LastWriteTime } else { $null }
    $exes = @($task.Actions | ForEach-Object { "$($_.Execute)" } | Where-Object { $_ })
    # Windows servicing rewrites built-in task files (\Microsoft\...) during updates, so for those a
    # changed file alone is noise. They still count when newly registered in the window, or when an
    # action runs something outside the Windows and Program Files folders.
    $isBuiltIn = $task.TaskPath -like '\Microsoft\*'
    $outside = @($exes | Where-Object { $_ -notmatch '^"?(%windir%|%systemroot%|C:\\Windows)\\(?!Temp\\)|^"?C:\\Program Files' }).Count -gt 0
    $newReg = $reg -and $reg -ge $Since
    $changed = $fileTime -and $fileTime -ge $Since -and (-not $isBuiltIn -or $outside)
    if ($newReg -or $changed) {
        $act = ($task.Actions | ForEach-Object { if ($_.Execute) { "$($_.Execute) $($_.Arguments)".Trim() } else { "COM handler $($_.ClassId)" } }) -join '; '
        Add-Finding Host Medium 'Scheduled task' "Task registered/changed in window: $($task.TaskPath)$($task.TaskName) (registered $reg, file modified $fileTime)" $act
    }
}

if ($isAdmin) {
    foreach ($e in Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4720; StartTime = $Since }) {
        $data = Get-EventDataMap $e
        Add-Finding Host Medium 'New account' "$($e.TimeCreated) account created: $($data['TargetDomainName'])\$($data['TargetUserName']) by $($data['SubjectUserName'])"
    }
    foreach ($e in Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4732; StartTime = $Since }) {
        $data = Get-EventDataMap $e
        if ($data['TargetUserName'] -match 'Administrators|Remote Desktop') {
            Add-Finding Host Medium 'Group change' "$($e.TimeCreated) member added to $($data['TargetUserName']) by $($data['SubjectUserName'])" $data['MemberSid']
        }
    }
}

if ($w3svc) {
    try {
        foreach ($m in Get-WebGlobalModule -ErrorAction Stop) {
            $img = [Environment]::ExpandEnvironmentVariables($m.Image)
            $sig = Get-AuthenticodeSignature $img
            if ($sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') {
                $f = Get-Item $img
                $sev = if ($f.LastWriteTime -ge $Since -or $sig.Status -ne 'Valid') { 'Medium' } else { 'Info' }
                Add-Finding Host $sev 'IIS module' "Non-Microsoft global module: $($m.Name) -> $img (signer: $($sig.SignerCertificate.Subject); status $($sig.Status); modified $($f.LastWriteTime))"
            }
        }
    } catch { Add-Finding Coverage Info 'IIS module' 'Could not enumerate IIS global modules (WebAdministration not available).' }
    Add-Finding Coverage Info 'IIS module' 'Managed modules and handlers registered in web.config files are not checked - only native global modules are.'
}

Register-SectionErrors 'Errors: persistence checks'

# --- Network indicators ---
$iocDomain = 'kaquanhao.oss-cn-hongkong.aliyuncs.com'
foreach ($d in Get-DnsClientCache | Where-Object { $_.Entry -like '*aliyuncs.com' }) {
    if ($d.Entry -eq $iocDomain) { Add-Finding Host High 'DNS cache' "Lookup of the NukeRAT download host $($d.Entry) is cached" $d.Data }
    else { Add-Finding Host Medium 'DNS cache' "Lookup of Alibaba Cloud storage host $($d.Entry) cached (NukeRAT host is $iocDomain) - confirm it is expected" $d.Data }
}
if (Select-String -Path "$env:SystemRoot\System32\drivers\etc\hosts" -Pattern 'aliyuncs' -Quiet) {
    Add-Finding Host Medium 'Hosts file' 'hosts file references aliyuncs.com'
}

Register-SectionErrors 'Errors: network checks'

# ===========================================================================
# Verdicts
# ===========================================================================
function Get-Count { param($Cat, $Sev) @($Findings | Where-Object { $_.Category -eq $Cat -and $_.Severity -eq $Sev }).Count }
$hostHigh = Get-Count Host High;    $hostMed = Get-Count Host Medium
$attHigh  = Get-Count Attempt High; $attMed  = Get-Count Attempt Medium
$gaps     = @($Findings | Where-Object Category -eq 'Coverage')

if ($hostHigh -gt 0) {
    $exploit = 'POSSIBLE COMPROMISE'
    $exploitWhy = "$hostHigh exploit-specific indicator(s) on the host."
}
elseif ($attHigh -gt 0) {
    $exploit = 'TARGETED - NO HOST EVIDENCE FOUND'
    $exploitWhy = "Exploit requests reached this server while it may have been vulnerable ($attHigh pattern(s)), but no exploit-specific evidence was found on the host."
    if ($hostMed -gt 0) { $exploitWhy += " $hostMed host item(s) to review." }
}
elseif ($attMed + $hostMed -gt 0) {
    $exploit = 'NO STRONG INDICATORS - REVIEW ITEMS'
    $exploitWhy = "$($attMed + $hostMed) medium item(s) to check against change and deployment records."
}
else {
    $exploit = 'NO INDICATORS FOUND'
    $exploitWhy = 'No exploit attempts or host evidence in the window.'
}
if ($gaps.Count) { $exploitWhy += " $($gaps.Count) coverage gap(s) limit this answer." }

$exposureNext = switch ($exposure) {
    'VULNERABLE'               { 'Install the Dec 8, 2026 .NET Framework update for this OS and restart now. If that is not possible, stop W3SVC or remove internet access to the server.' }
    'VULNERABLE UNTIL RESTART' { 'Restart the server to activate the fix, then run this script again.' }
    'NOT VULNERABLE'           { 'No patch action needed.' }
    'NOT EXPOSED'              { 'Keep .NET Framework updated.' }
    'LIKELY NOT EXPOSED'       { 'Install the Dec 8, 2026 .NET Framework update anyway and restart.' }
    default                    { 'Check the .NET Framework build manually against the MSRC guide.' }
}
$iisNext = switch -Wildcard ($iisExposure) {
    'VULNERABLE'       { "Install the Dec 10, 2026 out-of-band Windows update ($iisKb) and restart now (a hotpatch needs no restart). Until then, remove internet access to the server, or, if it is behind Azure Front Door, add Microsoft's WAF rule for CVE-2026-105519." }
    'UNPATCHED*'       { "Install the Dec 10, 2026 out-of-band Windows update ($iisKb) anyway and restart: any Forms-authentication application added later would be exposed." }
    'LIKELY NOT*'      { "Install the Dec 10, 2026 out-of-band Windows update$(if ($iisKb) { " ($iisKb)" }) anyway and restart." }
    'NOT VULNERABLE'   { 'No patch action needed.' }
    'NOT EXPOSED'      { 'Keep Windows updated.' }
    'VERIFY'           { "Check Windows Update history for $($iisHotpatch.Kb), or install KB5143580 and restart." }
    'NO UPDATE LISTED' { 'Migrate the server, or remove its internet access.' }
    default            { 'Check the installed Windows update against the MSRC entry for CVE-2026-105519.' }
}
$exploitNext = switch -Wildcard ($exploit) {
    'POSSIBLE COMPROMISE' { 'Isolate the server, preserve IIS logs, o_*.txt files and memory, and start incident response. Patching alone does not remove an attacker. If confirmed, rotate app pool and service credentials and the ASP.NET machine keys, including auto-generated ones: stolen machine keys keep working after patching.' }
    'TARGETED*'           { 'Patching now stops new attempts but does not prove earlier ones failed. Review the host items, close the coverage gaps where possible and have the hits reviewed. Stolen machine keys keep working after patching: once the hits are reviewed, rotate the ASP.NET machine keys, including auto-generated ones.' }
    'NO STRONG*'          { 'Review the medium items; escalate any you cannot explain.' }
    default               { 'No action beyond patching. Absence of indicators is not proof the server is clean.' }
}

Add-Finding Verdict Info 'Verdict: Vulnerable to NemesIIS (CVE-2026-142748)?' "$exposure - $exposureWhy" $exposureNext
Add-Finding Verdict Info 'Verdict: Vulnerable to CVE-2026-105519?' "$iisExposure - $iisWhy" $iisNext
Add-Finding Verdict Info 'Verdict: Exploited?' "$exploit - $exploitWhy" $exploitNext

# ===========================================================================
# Reports: CSV (all findings) and HTML (readable summary), then open the HTML
# ===========================================================================
$stamp    = Get-Date -Format 'yyyyMMdd-HHmm'
$baseName = "NemesIIS-Triage-$env:COMPUTERNAME-$stamp"
$csvPath  = Join-Path $OutputPath "$baseName.csv"
$htmlPath = Join-Path $OutputPath "$baseName.html"
# Excel runs a cell that starts with = + - or @ as a formula. Detail and Evidence can hold
# attacker-controlled text (log lines, command lines, o_*.txt contents), so prefix those with a quote.
$formulaStart = '^(\s*[=+\-@]|[\t\r])'
$Findings | Select-Object Category, Severity, Check,
    @{ Name = 'Detail';   Expression = { $_.Detail   -replace $formulaStart, '''$1' } },
    @{ Name = 'Evidence'; Expression = { $_.Evidence -replace $formulaStart, '''$1' } } |
    Export-Csv $csvPath -NoTypeInformation -Encoding UTF8

function ConvertTo-Html-Safe { param([string]$Text) [System.Net.WebUtility]::HtmlEncode($Text) }

function New-FindingTable {
    param([string]$Title, [string]$Intro, $Rows, [string]$Empty)
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append("<h2>$(ConvertTo-Html-Safe $Title)</h2>")
    if ($Intro) { [void]$sb.Append("<p class='intro'>$(ConvertTo-Html-Safe $Intro)</p>") }
    $Rows = @($Rows)
    if (-not $Rows.Count) {
        [void]$sb.Append("<p class='none'>$(ConvertTo-Html-Safe $Empty)</p>")
        return $sb.ToString()
    }
    $order = @{ High = 0; Medium = 1; OK = 2; Info = 3 }
    [void]$sb.Append("<table><tr><th class='sevcol'>Severity</th><th class='chkcol'>Check</th><th>Finding</th></tr>")
    foreach ($r in $Rows | Sort-Object { $order[$_.Severity] }) {
        $ev = ''
        if ($r.Evidence) {
            $e = $r.Evidence
            if ($e.Length -gt 1500) { $e = $e.Substring(0, 1500) + ' ... (full text in the CSV)' }
            $ev = "<div class='ev'>$(ConvertTo-Html-Safe $e)</div>"
        }
        [void]$sb.Append("<tr><td><span class='sev $($r.Severity.ToLower())'>$($r.Severity)</span></td><td>$(ConvertTo-Html-Safe $r.Check)</td><td>$(ConvertTo-Html-Safe $r.Detail)$ev</td></tr>")
    }
    [void]$sb.Append('</table>')
    $sb.ToString()
}

$expClass = switch -Wildcard ($exposure) { 'VULNERABLE*' { 'bad' } 'NOT*' { 'good' } default { 'warn' } }
$iisClass = switch -Wildcard ($iisExposure) { 'VULNERABLE*' { 'bad' } 'NOT*' { 'good' } default { 'warn' } }
$expClass2 = switch -Wildcard ($exploit) { 'POSSIBLE*' { 'bad' } 'TARGETED*' { 'warn' } 'NO STRONG*' { 'warn' } default { 'good' } }
$gapHtml = ''
if ($gaps.Count) {
    $gapHtml = "<div class='gaps'><b>What this run could not check</b> (limits answer 3, &quot;Exploited?&quot;):<ul>" +
               (($gaps | ForEach-Object { "<li>$(ConvertTo-Html-Safe $_.Detail)</li>" }) -join '') + '</ul></div>'
}

$html = @"
<!DOCTYPE html>
<html><head><meta charset="utf-8"><meta http-equiv="X-UA-Compatible" content="IE=edge">
<title>NemesIIS / CVE-2026-105519 triage - $(ConvertTo-Html-Safe $env:COMPUTERNAME)</title>
<style>
body { font-family: 'Segoe UI', Arial, sans-serif; margin: 0; background: #f4f5f7; color: #1f2328; }
.wrap { max-width: 1100px; margin: 0 auto; padding: 24px; }
h1 { font-size: 22px; margin: 0 0 4px 0; }
h2 { font-size: 17px; margin: 32px 0 8px 0; border-bottom: 1px solid #d0d7de; padding-bottom: 4px; }
.meta { color: #57606a; font-size: 13px; }
.cards { margin-top: 20px; }
.card { background: #fff; border-radius: 6px; border-left: 8px solid #999; padding: 16px 20px; margin-bottom: 14px; }
.card.bad { border-left-color: #cf222e; } .card.warn { border-left-color: #d4a72c; } .card.good { border-left-color: #1a7f37; }
.q { font-size: 13px; text-transform: uppercase; letter-spacing: .5px; color: #57606a; }
.a { font-size: 24px; font-weight: 600; margin: 4px 0 6px 0; }
.card.bad .a { color: #cf222e; } .card.warn .a { color: #9a6700; } .card.good .a { color: #1a7f37; }
.next { margin-top: 8px; font-size: 14px; } .next b { color: #1f2328; }
.gaps { background: #fff8c5; border: 1px solid #d4a72c; border-radius: 6px; padding: 10px 16px; font-size: 14px; }
.gaps ul { margin: 6px 0 0 0; }
table { width: 100%; border-collapse: collapse; background: #fff; font-size: 13px; }
th { text-align: left; background: #eaeef2; padding: 6px 8px; }
td { padding: 6px 8px; border-top: 1px solid #eaeef2; vertical-align: top; }
.sevcol { width: 80px; } .chkcol { width: 160px; }
.sev { display: inline-block; padding: 1px 8px; border-radius: 10px; font-size: 12px; font-weight: 600; color: #fff; }
.sev.high { background: #cf222e; } .sev.medium { background: #bf8700; } .sev.ok { background: #1a7f37; } .sev.info { background: #8c959f; }
.ev { font-family: Consolas, monospace; font-size: 12px; background: #f6f8fa; border: 1px solid #eaeef2; padding: 4px 6px; margin-top: 4px; word-break: break-all; white-space: pre-wrap; }
.intro { font-size: 13px; color: #57606a; margin: 0 0 8px 0; }
.none { font-size: 13px; color: #57606a; background: #fff; padding: 8px; }
.foot { margin-top: 32px; font-size: 12px; color: #57606a; }
</style></head><body><div class="wrap">
<h1>NemesIIS (CVE-2026-142748) and IIS CVE-2026-105519 triage: $(ConvertTo-Html-Safe $env:COMPUTERNAME)</h1>
<div class="meta">$(ConvertTo-Html-Safe $os.Caption) build $build.$ubr &middot; Run $(Get-Date -Format 'yyyy-MM-dd HH:mm') local time &middot; Hunt window since $($Since.ToString('yyyy-MM-dd'))</div>

<div class="cards">
<div class="card $expClass"><div class="q">1. Vulnerable now to NemesIIS (CVE-2026-142748, .NET Framework update)?</div>
<div class="a">$(ConvertTo-Html-Safe $exposure)</div><div>$(ConvertTo-Html-Safe $exposureWhy)</div>
<div class="next"><b>Next:</b> $(ConvertTo-Html-Safe $exposureNext)</div></div>

<div class="card $iisClass"><div class="q">2. Vulnerable now to CVE-2026-105519 (IIS, out-of-band Windows update)?</div>
<div class="a">$(ConvertTo-Html-Safe $iisExposure)</div><div>$(ConvertTo-Html-Safe $iisWhy)</div>
<div class="next"><b>Next:</b> $(ConvertTo-Html-Safe $iisNext)</div></div>

<div class="card $expClass2"><div class="q">3. Is there evidence it was exploited?</div>
<div class="a">$(ConvertTo-Html-Safe $exploit)</div><div>$(ConvertTo-Html-Safe $exploitWhy)</div>
<div class="next"><b>Next:</b> $(ConvertTo-Html-Safe $exploitNext)</div></div>
</div>
$gapHtml

$(New-FindingTable 'Exposure details' 'Patch levels, ASP.NET presence, Forms authentication and restart state behind answers 1 and 2.' ($Findings | Where-Object Category -eq 'Exposure') 'No exposure details recorded.')
$(New-FindingTable 'Exploit attempts in IIS / HTTPERR logs' 'Requests matching published NemesIIS patterns. High = arrived before the fix took effect, so it may have succeeded. Status codes do not show success.' ($Findings | Where-Object Category -eq 'Attempt') 'No log data.')
$(New-FindingTable 'Evidence on the host' 'Files, processes, accounts, tasks, modules and network indicators of post-exploitation activity.' ($Findings | Where-Object Category -eq 'Host') 'No host evidence found.')

<div class="foot">A High finding means investigate now; it is not proof of compromise on its own. No findings does not prove the server is clean
(logging gaps, log rotation, attacker cleanup). Log indicators are the published NemesIIS patterns (as of 2026-12-09); none specific to CVE-2026-105519 had been published when this version was written. The host checks apply to both.<br>
Full data: $(ConvertTo-Html-Safe $csvPath). This report can contain command lines, paths and file contents from this server: share it only through a secure channel.</div>
</div></body></html>
"@
$html | Out-File -FilePath $htmlPath -Encoding UTF8

# Console summary
$expColor  = @{ bad = 'Red'; warn = 'Yellow'; good = 'Green' }[$expClass]
$expColor2 = @{ bad = 'Red'; warn = 'Yellow'; good = 'Green' }[$expClass2]
$iisColor  = @{ bad = 'Red'; warn = 'Yellow'; good = 'Green' }[$iisClass]
Write-Host "`n==================== NemesIIS / CVE-2026-105519 result for $env:COMPUTERNAME ====================" -ForegroundColor Cyan
Write-Host "1. Vulnerable to NemesIIS (CVE-2026-142748)?  " -NoNewline; Write-Host $exposure -ForegroundColor $expColor
Write-Host "   $exposureWhy"
Write-Host "2. Vulnerable to CVE-2026-105519 (IIS)?       " -NoNewline; Write-Host $iisExposure -ForegroundColor $iisColor
Write-Host "   $iisWhy"
Write-Host "3. Exploited?                                 " -NoNewline; Write-Host $exploit -ForegroundColor $expColor2
Write-Host "   $exploitWhy"
Write-Host "`nHTML report: $htmlPath"
Write-Host "CSV data:    $csvPath"
Write-Host 'The reports can contain file contents, command lines and paths from this server. Share them only through a secure channel.' -ForegroundColor Gray

if (-not $NoLaunch -and [Environment]::UserInteractive) {
    # Open through Explorer: from an elevated session, Explorer hands the file to the user's normal
    # (non-elevated) shell, so the browser does not run as Administrator.
    try { Start-Process -FilePath "$env:SystemRoot\explorer.exe" -ArgumentList ('"{0}"' -f $htmlPath) -ErrorAction Stop }
    catch { Write-Host "Could not open the report automatically (no browser on this server?). Copy $htmlPath to a workstation to view it." -ForegroundColor Yellow }
}
