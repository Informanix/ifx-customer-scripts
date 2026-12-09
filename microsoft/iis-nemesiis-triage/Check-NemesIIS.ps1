<#
.SYNOPSIS
    Read-only triage for NemesIIS (CVE-2026-142748) exposure and signs of exploitation on an IIS / ASP.NET server.

.DESCRIPTION
    Checks, without changing anything on the server:
      1. Patch status    - System.Web.dll file versions vs. the fixed builds of the Dec 8, 2026
                           .NET Framework updates, plus the expected KBs and a pending-reboot check
      2. IIS + HTTPERR logs - published exploit request patterns (Huntress / Microsoft WAF indicators)
      3. Files           - C:\Windows\Temp\o_*.txt output files, GodPotato (gp.exe), new .bat/.ps1/.exe files,
                           new/changed server-side files in web roots and Temporary ASP.NET Files
      4. Process history - w3wp.exe spawning cmd/vbc/whoami/certutil etc. (Security 4688 and Sysmon EID 1)
      5. Live processes  - current children of w3wp.exe, miner/RAT/potato names
      6. Persistence     - new scheduled tasks, new local accounts (4720), admin group adds (4732),
                           non-Microsoft IIS global modules
      7. Network         - DNS cache / hosts file for the known NukeRAT download host

    A "High" finding means investigate now; it is not proof of compromise on its own.
    No findings does not prove the server is clean (logging gaps, log rotation, attacker cleanup).

.PARAMETER Since
    Start of the hunt window. Default: 2026-12-08 (patch release; exploitation seen from Dec 9).

.PARAMETER OutputPath
    Folder for the CSV report. Default: current folder.

.EXAMPLE
    .\Check-NemesIIS.ps1
    .\Check-NemesIIS.ps1 -Since '2026-12-01' -OutputPath C:\IR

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
    [string]$OutputPath = (Get-Location).Path
)

$ErrorActionPreference = 'SilentlyContinue'
$Findings = New-Object System.Collections.Generic.List[object]

function Add-Finding {
    param([string]$Severity, [string]$Check, [string]$Detail, [string]$Evidence = '')
    $Findings.Add([pscustomobject]@{
        Severity = $Severity; Check = $Check; Detail = $Detail; Evidence = $Evidence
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

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Warning 'Not running as Administrator: Security log, Sysmon and some folders will be skipped.' }

Write-Host "`nNemesIIS triage on $env:COMPUTERNAME  (window: since $($Since.ToString('yyyy-MM-dd')))`n" -ForegroundColor Cyan

# ---------------------------------------------------------------------------
# 1. Patch status
# ---------------------------------------------------------------------------
$os    = Get-CimInstance Win32_OperatingSystem
$build = [int]$os.BuildNumber
$ubr   = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR
$netRelease = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full').Release
$lastBoot = $os.LastBootUpTime

Add-Finding Info 'OS' ("{0} build {1}.{2}, .NET 4.x release key {3}, last boot {4}" -f $os.Caption, $build, $ubr, $netRelease, $lastBoot)

# Dec 8, 2026 fixes by OS build. CONFIRM against the MSRC Security Update Guide.
$kbMap = @{
    14393 = @('KB5134786', 'KB5137295')   # Server 2016 / Win10 1607
    17763 = @('KB5137290', 'KB5137289')   # Server 2019 / Win10 1809
    19044 = @('KB5137285', 'KB5137288')   # Win10 21H2
    19045 = @('KB5137285', 'KB5137288')   # Win10 22H2
    20348 = @('KB5137287', 'KB5137284')   # Server 2022
    26100 = @('KB5137282')                # Server 2025 / Win11 24H2
    26200 = @('KB5137282')                # Win11 25H2
}

# Fixed System.Web.dll builds. 2.0 (.NET 3.5) threshold depends on the OS.
$fixed20 = @{ 14393 = 8990; 17763 = 9077 }
$fixed20Default = 9192
$fixed481 = if ($build -eq 26300) { 10011 } else { 9366 }

if ($build -in 9200, 9600) {
    Add-Finding High 'Patch' 'Windows Server 2012 / 2012 R2: no NemesIIS fix listed by Microsoft. Treat as vulnerable; isolate, mitigate or migrate.'
}

# System.Web.dll versions: every copy must be at or above the fixed build.
$swPaths = @(
    "$env:SystemRoot\Microsoft.NET\Framework*\v*\System.Web.dll",
    "$env:SystemRoot\Microsoft.NET\assembly\GAC_*\System.Web\*\System.Web.dll",
    "$env:SystemRoot\assembly\GAC_*\System.Web\*\System.Web.dll"
)
$swFiles = @(Get-ChildItem -Path $swPaths -File)
$unpatched = 0; $checked = 0; $replacedAfterBoot = $false
foreach ($f in $swFiles) {
    $vi = $f.VersionInfo
    $maj = $vi.FileMajorPart; $min = $vi.FileMinorPart; $bld = $vi.FileBuildPart; $rev = $vi.FilePrivatePart
    $need = $null; $cmp = $null
    if ($maj -eq 2 -and $min -eq 0 -and $bld -eq 50727) {
        $need = if ($fixed20.ContainsKey($build)) { $fixed20[$build] } else { $fixed20Default }
        $cmp = $rev; $label = "2.0.50727.$need"
    }
    elseif ($maj -eq 4 -and $min -eq 8 -and $bld -ge 9000) { $need = $fixed481; $cmp = $bld; $label = "4.8.$need.0 (4.8.1)" }
    elseif ($maj -eq 4 -and $min -eq 8) { $need = 4813; $cmp = $bld; $label = '4.8.4813.0 (4.8)' }
    elseif ($maj -eq 4 -and $min -eq 7) { $need = 4152; $cmp = $bld; $label = '4.7.4152.0 (4.6.2-4.7.2)' }
    elseif ($maj -eq 4 -and $min -eq 6) {
        Add-Finding High 'Patch' "System.Web.dll is .NET 4.6.x ($($vi.FileVersion)): below the fixed 4.7.4152.0 servicing build." $f.FullName
        $unpatched++; continue
    }
    if ($null -eq $need) { continue }
    $checked++
    if ($f.LastWriteTime -gt $lastBoot) { $replacedAfterBoot = $true }
    if ($cmp -lt $need) {
        Add-Finding High 'Patch' "System.Web.dll $maj.$min.$bld.$rev is below fixed build $label" $f.FullName
        $unpatched++
    }
}
if ($checked -eq 0 -and $build -notin 9200, 9600) {
    Add-Finding Medium 'Patch' 'Could not read System.Web.dll versions - check the .NET Framework build manually.'
}
elseif ($checked -gt 0 -and $unpatched -eq 0) {
    Add-Finding OK 'Patch' "All $checked System.Web.dll copies are at or above the fixed builds."
}
if ($replacedAfterBoot) {
    Add-Finding Medium 'Patch' "System.Web.dll was replaced after the last boot ($lastBoot) - restart for the fix to take effect."
}

if ($kbMap.ContainsKey($build)) {
    $installed = @(Get-HotFix | Select-Object -ExpandProperty HotFixID)
    $hits = @($kbMap[$build] | Where-Object { $_ -in $installed })
    if ($hits.Count) { Add-Finding Info 'Patch' ("Get-HotFix lists NemesIIS update(s): {0}" -f ($hits -join ', ')) }
    else { Add-Finding Info 'Patch' ("Get-HotFix does not list {0}. .NET updates are not always listed there; the System.Web.dll check above is authoritative." -f ($kbMap[$build] -join ' / ')) }
}
elseif ($build -notin 9200, 9600) {
    Add-Finding Info 'Patch' "Build $build not in the KB table - rely on the System.Web.dll check and the MSRC guide."
}

# ---------------------------------------------------------------------------
# 2. IIS and HTTPERR logs
# ---------------------------------------------------------------------------
$logDirs = New-Object System.Collections.Generic.List[string]
try {
    Import-Module WebAdministration -ErrorAction Stop
    $default = (Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter 'system.applicationHost/sites/siteDefaults/logFile' -Name directory).Value
    if ($default) { $logDirs.Add([Environment]::ExpandEnvironmentVariables($default)) }
    foreach ($site in Get-Website) {
        $d = $site.logFile.directory
        if ($d) { $logDirs.Add([Environment]::ExpandEnvironmentVariables($d)) }
    }
} catch { Add-Finding Info 'Logs' 'WebAdministration module not available - using the default IIS log folder only.' }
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

$logFiles = @()
foreach ($d in $logDirs)   { $logFiles += @(Get-ChildItem $d -Recurse -File -Filter *.log | Where-Object LastWriteTime -ge $Since) }
if (Test-Path $httpErrDir) { $logFiles += @(Get-ChildItem $httpErrDir -File -Filter *.log | Where-Object LastWriteTime -ge $Since) }

Add-Finding Info 'Logs' ("Scanning {0} log file(s) in: {1}" -f $logFiles.Count, ((@($logDirs) + $httpErrDir) -join '; '))
if ($logFiles.Count -eq 0) { Add-Finding Medium 'Logs' 'No IIS/HTTPERR logs in the window - logging may be off or relocated. Cannot rule out exploitation.' }

foreach ($name in $logPatterns.Keys) {
    $hits = @($logFiles | Select-String -Pattern $logPatterns[$name] -Encoding UTF8)
    if ($hits.Count) {
        $sev = if ($name -like 'Very long*') { 'Medium' } else { 'High' }
        $sample = ($hits | Select-Object -First 3 | ForEach-Object { "$($_.Filename):$($_.LineNumber) $($_.Line)" }) -join ' || '
        Add-Finding $sev 'IIS log' ("{0}: {1} hit(s)" -f $name, $hits.Count) $sample
    }
}

# ---------------------------------------------------------------------------
# 3. Files
# ---------------------------------------------------------------------------
$tempDir = "$env:SystemRoot\Temp"
$out = Get-ChildItem $tempDir -File | Where-Object Name -match '^o_[a-z0-9]{6}\.txt$'
foreach ($f in $out) { Add-Finding High 'Temp file' "Exploit output file $($f.FullName) ($($f.LastWriteTime))" ((Get-Content $f.FullName -TotalCount 5) -join ' | ') }

$gp = Get-ChildItem $tempDir -File | Where-Object { $_.Name -match '^(gp|GodPotato.*)\.exe$' }
foreach ($f in $gp) { Add-Finding High 'Temp file' "Possible GodPotato: $($f.FullName) ($($f.LastWriteTime))" }

$bats = Get-ChildItem $tempDir -File -Recurse -Include *.bat, *.cmd, *.ps1, *.exe | Where-Object LastWriteTime -ge $Since
foreach ($f in $bats) { Add-Finding Medium 'Temp file' "New script/executable in Windows Temp: $($f.FullName) ($($f.LastWriteTime))" }

# Web roots: new or changed server-side files since the window opened.
$webRoots = @("$env:SystemDrive\inetpub\wwwroot")
try { $webRoots += Get-Website | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.physicalPath) } } catch { }
try { $webRoots += Get-WebApplication | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.PhysicalPath) } } catch { }
$webRoots = @($webRoots | Where-Object { $_ -and (Test-Path $_) } | Sort-Object -Unique)

$scriptExt = '*.aspx', '*.ashx', '*.asmx', '*.asp', '*.cshtml', '*.vbhtml', '*.config', '*.svc', '*.php', '*.jsp'
foreach ($root in $webRoots) {
    $new = Get-ChildItem $root -Recurse -File -Include $scriptExt | Where-Object { $_.LastWriteTime -ge $Since -or $_.CreationTime -ge $Since }
    foreach ($f in $new) { Add-Finding Medium 'Web root' "Server-side file created/changed in window: $($f.FullName) (created $($f.CreationTime), modified $($f.LastWriteTime))" }
}

# Temporary ASP.NET Files: compiled output appearing in the window without a deployment.
# Expect some after patching/rebooting (sites recompile); compare against deployment times.
$tempAsp = Get-ChildItem "$env:SystemRoot\Microsoft.NET\Framework*\v*\Temporary ASP.NET Files" -Directory
foreach ($d in $tempAsp) {
    $n = @(Get-ChildItem $d.FullName -Recurse -File | Where-Object CreationTime -ge $Since).Count
    if ($n -gt 0) { Add-Finding Medium 'Temp ASP.NET' "$n new compiled file(s) under $($d.FullName) - compare against deployment and reboot times." }
}

# ---------------------------------------------------------------------------
# 4. Process creation history (w3wp.exe as parent)
# ---------------------------------------------------------------------------
$suspectChildren = 'cmd.exe', 'powershell.exe', 'pwsh.exe', 'vbc.exe', 'csc.exe', 'whoami.exe', 'hostname.exe',
                   'ipconfig.exe', 'tasklist.exe', 'netstat.exe', 'net.exe', 'net1.exe', 'route.exe', 'certutil.exe',
                   'findstr.exe', 'systeminfo.exe', 'rundll32.exe', 'mshta.exe', 'bitsadmin.exe', 'curl.exe'
$compilers = 'vbc.exe', 'csc.exe'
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
        $sev = if ($cmd -match $iocCmd -or $child -notin $compilers) { 'High' } else { 'Medium' }
        $who = if ($data['User']) { " (user $($data['User']))" } else { '' }
        Add-Finding $sev "Process history ($Source)" "$($EventRecord.TimeCreated) w3wp.exe -> $child$who" $cmd
    }
}

if ($isAdmin) {
    # Security 4688 (needs "Audit Process Creation"; command line needs the include-command-line policy)
    $xp4688 = "*[System[EventID=4688 and TimeCreated[@SystemTime>='$sinceUtc']]] and *[EventData[Data[@Name='ParentProcessName']='$w3wp64' or Data[@Name='ParentProcessName']='$w3wp32']]"
    $ev4688 = @(Get-WinEvent -LogName Security -FilterXPath $xp4688)
    $any4688 = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4688; StartTime = $Since } -MaxEvents 1
    if (-not $any4688) { Add-Finding Info 'Process history' 'No 4688 events in window (process creation auditing may be off).' }
    foreach ($e in $ev4688) { Test-W3wpChild '4688' $e 'ParentProcessName' 'NewProcessName' }

    # Sysmon Event ID 1
    $xpSysmon = "*[System[EventID=1 and TimeCreated[@SystemTime>='$sinceUtc']]] and *[EventData[Data[@Name='ParentImage']='$w3wp64' or Data[@Name='ParentImage']='$w3wp32']]"
    $sysmon = @(Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -FilterXPath $xpSysmon)
    foreach ($e in $sysmon) { Test-W3wpChild 'Sysmon' $e 'ParentImage' 'Image' }
}

# ---------------------------------------------------------------------------
# 5. Live processes
# ---------------------------------------------------------------------------
$procs = Get-CimInstance Win32_Process
$w3wpIds = @($procs | Where-Object Name -eq 'w3wp.exe' | ForEach-Object ProcessId)
foreach ($p in $procs | Where-Object { $_.ParentProcessId -in $w3wpIds -and $_.Name -ne 'conhost.exe' }) {
    $sev = if ($p.Name -in $suspectChildren -and $p.Name -notin $compilers) { 'High' } else { 'Medium' }
    Add-Finding $sev 'Live process' "w3wp.exe child running now: $($p.Name) (PID $($p.ProcessId))" $p.CommandLine
}
foreach ($p in $procs | Where-Object { $_.Name -match 'xmrig|godpotato|^gp\.exe$|nukerat' -or $_.CommandLine -match 'stratum\+tcp|aliyuncs' }) {
    Add-Finding High 'Live process' "Suspicious process: $($p.Name) (PID $($p.ProcessId))" $p.CommandLine
}

# ---------------------------------------------------------------------------
# 6. Persistence
# ---------------------------------------------------------------------------
$taskRoot = "$env:SystemRoot\System32\Tasks"
foreach ($task in Get-ScheduledTask) {
    $reg = $null
    try { if ($task.Date) { $reg = [datetime]$task.Date } } catch { }
    $file = Get-Item (Join-Path $taskRoot ($task.TaskPath.TrimStart('\') + $task.TaskName))
    $fileTime = if ($file) { $file.LastWriteTime } else { $null }
    if (($reg -and $reg -ge $Since) -or ($fileTime -and $fileTime -ge $Since)) {
        $act = ($task.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join '; '
        Add-Finding Medium 'Scheduled task' "Task registered/changed in window: $($task.TaskPath)$($task.TaskName) (registered $reg, file modified $fileTime)" $act
    }
}

if ($isAdmin) {
    foreach ($e in Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4720; StartTime = $Since }) {
        $data = Get-EventDataMap $e
        Add-Finding High 'New account' "$($e.TimeCreated) account created: $($data['TargetDomainName'])\$($data['TargetUserName']) by $($data['SubjectUserName'])"
    }
    foreach ($e in Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4732; StartTime = $Since }) {
        $data = Get-EventDataMap $e
        if ($data['TargetUserName'] -match 'Administrators|Remote Desktop') {
            Add-Finding High 'Group change' "$($e.TimeCreated) member added to $($data['TargetUserName']) by $($data['SubjectUserName'])" $data['MemberSid']
        }
    }
}

try {
    $mods = Get-WebGlobalModule -ErrorAction Stop
    foreach ($m in $mods) {
        $img = [Environment]::ExpandEnvironmentVariables($m.Image)
        $sig = Get-AuthenticodeSignature $img
        if ($sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') {
            $f = Get-Item $img
            $sev = if ($f.LastWriteTime -ge $Since -or $sig.Status -ne 'Valid') { 'High' } else { 'Info' }
            Add-Finding $sev 'IIS module' "Non-Microsoft global module: $($m.Name) -> $img (signer: $($sig.SignerCertificate.Subject); status $($sig.Status); modified $($f.LastWriteTime))"
        }
    }
} catch { Add-Finding Info 'IIS module' 'Could not enumerate global modules (WebAdministration not available).' }

# ---------------------------------------------------------------------------
# 7. Network indicators
# ---------------------------------------------------------------------------
$iocDomain = 'kaquanhao.oss-cn-hongkong.aliyuncs.com'
foreach ($d in Get-DnsClientCache | Where-Object { $_.Entry -like '*aliyuncs.com' }) {
    if ($d.Entry -eq $iocDomain) { Add-Finding High 'DNS cache' "Lookup of the NukeRAT download host $($d.Entry) is cached" $d.Data }
    else { Add-Finding Medium 'DNS cache' "Lookup of Alibaba Cloud storage host $($d.Entry) cached (NukeRAT host is $iocDomain) - confirm it is expected" $d.Data }
}
if (Select-String -Path "$env:SystemRoot\System32\drivers\etc\hosts" -Pattern 'aliyuncs' -Quiet) {
    Add-Finding Medium 'Hosts file' 'hosts file references aliyuncs.com'
}

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
$stamp  = Get-Date -Format 'yyyyMMdd-HHmm'
$report = Join-Path $OutputPath "NemesIIS-Triage-$env:COMPUTERNAME-$stamp.csv"
$Findings | Export-Csv $report -NoTypeInformation -Encoding UTF8

$high = @($Findings | Where-Object Severity -eq 'High').Count
$med  = @($Findings | Where-Object Severity -eq 'Medium').Count
Write-Host "`n==== Summary for $env:COMPUTERNAME ====" -ForegroundColor Cyan
Write-Host "High: $high   Medium: $med   Report: $report"
if ($high -gt 0) {
    Write-Host 'HIGH findings present: treat as a possible compromise. Isolate, preserve logs/memory, and start IR before cleanup.' -ForegroundColor Red
} elseif ($med -gt 0) {
    Write-Host 'Review MEDIUM findings against change/deployment records.' -ForegroundColor Yellow
} else {
    Write-Host 'No indicators found. This does not prove the server is clean (log gaps, rotation, attacker cleanup).' -ForegroundColor Green
}
Write-Host 'The report can contain file contents, command lines and paths from this server. Review it and share it only through a secure channel.' -ForegroundColor Gray
