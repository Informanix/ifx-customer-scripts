<#
.SYNOPSIS
    Read-only data collector for slow SMB file shares on Windows Server 2022.

.DESCRIPTION
    Run this on the file server in an elevated PowerShell window while users are
    seeing the slowness. It changes nothing on the server. It collects:
      - Live performance counters (CPU, memory, disk latency, NIC, TCP, SMB share latency, per-process CPU/IO)
      - Storage health, free space, VSS shadow storage, dedup jobs
      - NIC link speed/duplex, errors/discards, driver versions, advanced properties
      - SMB server config, shares, sessions, open files, multichannel
      - File-system filter drivers (AV / backup / DLP), Defender status, backup agents
      - Event log summary (System, Application, SMBServer, StorPort, NTFS)
      - Recent changes: hotfixes, newly installed software, reboot state
      - Domain secure channel, DNS lookup time, time sync
    It writes Summary.txt with flagged findings, then zips the whole folder.
    Nothing is sent to Informanix automatically: send the zip to your Informanix contact yourself.

.PARAMETER SampleSeconds
    How long to sample performance counters. Default 180 seconds.

.PARAMETER EventHours
    How far back to read the event logs. Default 72 hours.

.PARAMETER ChangeDays
    How far back to look for updates and newly installed software. Default 30 days.

.PARAMETER NoLaunch
    Do not open the HTML report when finished (for RMM or other unattended runs).

.EXAMPLE
    .\Collect-FileServerDiag.ps1
.EXAMPLE
    .\Collect-FileServerDiag.ps1 -SampleSeconds 300 -EventHours 168 -OutputRoot D:\Diag
#>
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [int]$SampleSeconds  = 180,
    [int]$SampleInterval = 2,
    [int]$EventHours     = 72,
    [int]$ChangeDays     = 30,
    [string]$OutputRoot  = 'C:\Temp',
    [switch]$NoLaunch
)

$ErrorActionPreference = 'Continue'
$ProgressPreference    = 'SilentlyContinue'

$stamp  = Get-Date -Format 'yyyyMMdd_HHmmss'
$OutDir = Join-Path $OutputRoot ("FileServerDiag_{0}_{1}" -f $env:COMPUTERNAME, $stamp)
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
Start-Transcript -Path (Join-Path $OutDir '00_Transcript.txt') | Out-Null

$Findings = New-Object System.Collections.Generic.List[object]
$since    = (Get-Date).AddHours(-$EventHours)
$cutoff   = (Get-Date).AddDays(-$ChangeDays)

# ---------------------------------------------------------------- helpers
function Write-Step([string]$Message) {
    Write-Host ("[{0}] {1}" -f (Get-Date -Format 'HH:mm:ss'), $Message) -ForegroundColor Cyan
}

function Add-Finding([string]$Severity, [string]$Area, [string]$Text) {
    $Findings.Add([pscustomobject]@{ Severity = $Severity; Area = $Area; Finding = $Text })
}

function Save-Text([string]$Name, [scriptblock]$Block) {
    $path = Join-Path $OutDir $Name
    try   { & $Block 2>&1 | Out-String -Width 400 | Out-File -FilePath $path -Encoding UTF8 }
    catch { "ERROR: $($_.Exception.Message)" | Out-File -FilePath $path -Encoding UTF8 }
}

function Save-Csv([string]$Name, [scriptblock]$Block) {
    $path = Join-Path $OutDir $Name
    try {
        $data = @(& $Block)
        if ($data.Count -gt 0) { $data | Export-Csv -Path $path -NoTypeInformation -Encoding UTF8 }
        else                   { 'No data' | Out-File -FilePath $path -Encoding UTF8 }
        return ,$data
    }
    catch {
        "ERROR: $($_.Exception.Message)" | Out-File -FilePath $path -Encoding UTF8
        return ,@()
    }
}

# ---------------------------------------------------------------- system basics (needed for thresholds)
$cs         = Get-CimInstance Win32_ComputerSystem
$os         = Get-CimInstance Win32_OperatingSystem
$cores      = [math]::Max(1, [int]$cs.NumberOfLogicalProcessors)
$totalMemMB = [math]::Round($cs.TotalPhysicalMemory / 1MB)

Write-Host ''
Write-Host "File server diagnostic collection on $env:COMPUTERNAME" -ForegroundColor Green
Write-Host "Output folder: $OutDir"
Write-Host "Counter sampling: $SampleSeconds s. Expect about $([math]::Ceiling($SampleSeconds/60) + 2) minutes in total. Nothing on the server is changed."
Write-Host ''

# ================================================================ 1. performance counters (first, before inventory adds load)
Write-Step "Sampling performance counters for $SampleSeconds seconds"

$counterPaths = @(
    '\Processor(_Total)\% Processor Time',
    '\Processor(_Total)\% Privileged Time',
    '\Processor(_Total)\% DPC Time',
    '\Processor(_Total)\% Interrupt Time',
    '\Processor Information(_Total)\% Processor Performance',
    '\System\Processor Queue Length',
    '\Memory\Available MBytes',
    '\Memory\% Committed Bytes In Use',
    '\Memory\Pages Input/sec',
    '\Memory\Pool Nonpaged Bytes',
    '\Memory\Pool Paged Bytes',
    '\PhysicalDisk(*)\Avg. Disk sec/Read',
    '\PhysicalDisk(*)\Avg. Disk sec/Write',
    '\PhysicalDisk(*)\Disk Reads/sec',
    '\PhysicalDisk(*)\Disk Writes/sec',
    '\PhysicalDisk(*)\Disk Bytes/sec',
    '\PhysicalDisk(*)\Current Disk Queue Length',
    '\PhysicalDisk(*)\% Idle Time',
    '\LogicalDisk(*)\Avg. Disk sec/Read',
    '\LogicalDisk(*)\Avg. Disk sec/Write',
    '\Network Interface(*)\Bytes Total/sec',
    '\Network Interface(*)\Current Bandwidth',
    '\Network Interface(*)\Output Queue Length',
    '\Network Interface(*)\Packets Received Errors',
    '\Network Interface(*)\Packets Received Discarded',
    '\Network Interface(*)\Packets Outbound Discarded',
    '\TCPv4\Segments Sent/sec',
    '\TCPv4\Segments Retransmitted/sec',
    '\SMB Server Shares(*)\Avg. sec/Data Request',
    '\SMB Server Shares(*)\Avg. sec/Read',
    '\SMB Server Shares(*)\Avg. sec/Write',
    '\SMB Server Shares(*)\Current Pending Requests',
    '\SMB Server Shares(*)\Data Bytes/sec',
    '\SMB Server Shares(*)\Current Open File Count',
    '\Server\Work Item Shortages',
    '\Server\Pool Nonpaged Failures',
    '\Server\Pool Paged Failures',
    '\Process(*)\% Processor Time',
    '\Process(*)\IO Data Bytes/sec'
)

# Keep only counters that exist on this server (avoids Get-Counter failing on one bad path)
$available = @{}
Get-Counter -ListSet * -ErrorAction SilentlyContinue | ForEach-Object {
    foreach ($c in $_.Counter) { $available[$c.ToLower()] = $true }
}
$validPaths = @($counterPaths | Where-Object {
    $key = ($_ -replace '\([^)]*\)', '(*)').ToLower()
    $available.ContainsKey($key) -or $available.ContainsKey($_.ToLower())
})
$skipped = @($counterPaths | Where-Object { $validPaths -notcontains $_ })
if ($skipped.Count -gt 0) { "Counters not present on this server:`r`n" + ($skipped -join "`r`n") | Out-File (Join-Path $OutDir '11_CountersSkipped.txt') -Encoding UTF8 }

$maxSamples = [math]::Max(2, [int]($SampleSeconds / $SampleInterval))
$samples = $null
try {
    $samples = Get-Counter -Counter $validPaths -SampleInterval $SampleInterval -MaxSamples $maxSamples -ErrorAction SilentlyContinue
}
catch {
    Write-Warning "Counter sampling with per-process counters failed ($($_.Exception.Message)); retrying without them."
    $samples = Get-Counter -Counter ($validPaths | Where-Object { $_ -notlike '\Process(*)*' }) -SampleInterval $SampleInterval -MaxSamples $maxSamples -ErrorAction SilentlyContinue
}

$rows = foreach ($s in $samples) {
    foreach ($c in $s.CounterSamples) {
        if ($c.Status -ne 0) { continue }
        [pscustomobject]@{
            Time     = $s.Timestamp
            Counter  = ($c.Path -replace '^\\\\[^\\]+', '').ToLower()
            Instance = $c.InstanceName
            Value    = $c.CookedValue
        }
    }
}
$rows | Export-Csv (Join-Path $OutDir '11_CountersRaw.csv') -NoTypeInformation -Encoding UTF8

$stats = @($rows | Group-Object Counter | ForEach-Object {
    $m = $_.Group | Measure-Object Value -Average -Maximum -Minimum
    [pscustomobject]@{
        Counter  = $_.Name
        Instance = $_.Group[0].Instance
        Samples  = $m.Count
        Avg      = [math]::Round($m.Average, 4)
        Min      = [math]::Round($m.Minimum, 4)
        Max      = [math]::Round($m.Maximum, 4)
    }
})
$stats | Where-Object { $_.Counter -notlike '\process(*' } | Sort-Object Counter |
    Export-Csv (Join-Path $OutDir '11_CounterSummary.csv') -NoTypeInformation -Encoding UTF8

function Get-Stat([string]$Pattern) { @($stats | Where-Object { $_.Counter -like $Pattern }) }

# --- top processes during the sample window
$topCpu = @(Get-Stat '\process(*)\% processor time' |
    Where-Object { $_.Instance -notin '_total', 'idle' } |
    Sort-Object Avg -Descending | Select-Object -First 15 |
    Select-Object @{n='Process';e={$_.Instance}},
                  @{n='AvgCpuPctOfServer';e={[math]::Round($_.Avg / $cores, 1)}},
                  @{n='MaxCpuPctOfServer';e={[math]::Round($_.Max / $cores, 1)}})
$topIo = @(Get-Stat '\process(*)\io data bytes/sec' |
    Where-Object { $_.Instance -notin '_total', 'idle' } |
    Sort-Object Avg -Descending | Select-Object -First 15 |
    Select-Object @{n='Process';e={$_.Instance}},
                  @{n='AvgIoMBps';e={[math]::Round($_.Avg / 1MB, 2)}},
                  @{n='MaxIoMBps';e={[math]::Round($_.Max / 1MB, 2)}})
$topCpu | Export-Csv (Join-Path $OutDir '11_TopProcessesCpu.csv') -NoTypeInformation -Encoding UTF8
$topIo  | Export-Csv (Join-Path $OutDir '11_TopProcessesIo.csv')  -NoTypeInformation -Encoding UTF8

# --- counter-based findings
foreach ($s in Get-Stat '\physicaldisk(*)\avg. disk sec/*') {
    if ($s.Instance -eq '_total') { continue }
    $avgMs = [math]::Round($s.Avg * 1000, 1); $maxMs = [math]::Round($s.Max * 1000, 1)
    $label = "$($s.Counter) [$($s.Instance)]: avg $avgMs ms, max $maxMs ms"
    if     ($avgMs -ge 50) { Add-Finding 'HIGH' 'Disk latency' $label }
    elseif ($avgMs -ge 20) { Add-Finding 'WARN' 'Disk latency' $label }
    elseif ($maxMs -ge 100) { Add-Finding 'INFO' 'Disk latency' "$label (average fine, but spikes)" }
}
foreach ($s in Get-Stat '\physicaldisk(*)\current disk queue length') {
    if ($s.Instance -ne '_total' -and $s.Avg -gt 2) { Add-Finding 'WARN' 'Disk queue' "Disk [$($s.Instance)] average queue length $($s.Avg) (max $($s.Max))." }
}
foreach ($s in Get-Stat '\physicaldisk(*)\% idle time') {
    if ($s.Instance -ne '_total' -and $s.Avg -lt 10) { Add-Finding 'WARN' 'Disk busy' "Disk [$($s.Instance)] idle only $([math]::Round($s.Avg,1))% of the time (saturated)." }
}

$cpu = Get-Stat '\processor(_total)\% processor time' | Select-Object -First 1
if ($cpu) {
    if     ($cpu.Avg -ge 90) { Add-Finding 'HIGH' 'CPU' "Average CPU $([math]::Round($cpu.Avg,1))% (max $([math]::Round($cpu.Max,1))%)." }
    elseif ($cpu.Avg -ge 75) { Add-Finding 'WARN' 'CPU' "Average CPU $([math]::Round($cpu.Avg,1))% (max $([math]::Round($cpu.Max,1))%)." }
}
$priv = Get-Stat '\processor(_total)\% privileged time' | Select-Object -First 1
if ($priv -and $priv.Avg -ge 30) { Add-Finding 'WARN' 'CPU' "Kernel (privileged) CPU averages $([math]::Round($priv.Avg,1))%. Points at filter drivers (AV/backup/DLP), SMB signing/encryption or storage/NIC drivers." }
$dpc = Get-Stat '\processor(_total)\% dpc time' | Select-Object -First 1
$isr = Get-Stat '\processor(_total)\% interrupt time' | Select-Object -First 1
if ($dpc -and $isr -and ($dpc.Avg + $isr.Avg) -ge 15) { Add-Finding 'WARN' 'CPU' "DPC + interrupt time averages $([math]::Round($dpc.Avg + $isr.Avg,1))%. Usually a NIC or storage driver problem." }
$perf = Get-Stat '\processor information(_total)\% processor performance' | Select-Object -First 1
if ($perf -and $perf.Avg -lt 90) { Add-Finding 'INFO' 'CPU' "CPUs ran at $([math]::Round($perf.Avg,0))% of rated speed on average (power-saving or host throttling)." }
$pql = Get-Stat '\system\processor queue length' | Select-Object -First 1
if ($pql -and $pql.Avg -gt (2 * $cores)) { Add-Finding 'WARN' 'CPU' "Processor queue length averages $($pql.Avg) for $cores logical CPUs." }

$avail = Get-Stat '\memory\available mbytes' | Select-Object -First 1
if ($avail) {
    $minPct = [math]::Round(100 * $avail.Min / $totalMemMB, 1)
    if     ($avail.Min -lt 500 -or $minPct -lt 5) { Add-Finding 'HIGH' 'Memory' "Available memory dropped to $($avail.Min) MB ($minPct% of $totalMemMB MB)." }
    elseif ($minPct -lt 10)                        { Add-Finding 'WARN' 'Memory' "Available memory dropped to $($avail.Min) MB ($minPct% of $totalMemMB MB)." }
}
$commit = Get-Stat '\memory\% committed bytes in use' | Select-Object -First 1
if ($commit -and $commit.Avg -ge 90) { Add-Finding 'WARN' 'Memory' "Committed memory at $([math]::Round($commit.Avg,1))% of the commit limit." }
$pin = Get-Stat '\memory\pages input/sec' | Select-Object -First 1
if ($pin -and $pin.Avg -ge 100) { Add-Finding 'WARN' 'Memory' "Hard page faults average $([math]::Round($pin.Avg,0)) pages/s (server is paging)." }
$np = Get-Stat '\memory\pool nonpaged bytes' | Select-Object -First 1
if ($np -and ($np.Max / 1MB) -ge 2048) { Add-Finding 'WARN' 'Memory' "Nonpaged pool reached $([math]::Round($np.Max/1MB)) MB (possible driver pool leak; check poolmon)." }

$bw = @{}
foreach ($s in Get-Stat '\network interface(*)\current bandwidth') { $bw[$s.Instance] = $s.Avg }
foreach ($s in Get-Stat '\network interface(*)\bytes total/sec') {
    if ($bw.ContainsKey($s.Instance) -and $bw[$s.Instance] -gt 0) {
        $utilAvg = [math]::Round(100 * $s.Avg * 8 / $bw[$s.Instance], 1)
        $utilMax = [math]::Round(100 * $s.Max * 8 / $bw[$s.Instance], 1)
        if ($utilAvg -ge 70) { Add-Finding 'WARN' 'Network' "NIC [$($s.Instance)] averages $utilAvg% utilisation (max $utilMax%) of $([math]::Round($bw[$s.Instance]/1e9,1)) Gbps." }
        elseif ($utilMax -ge 90) { Add-Finding 'INFO' 'Network' "NIC [$($s.Instance)] peaked at $utilMax% utilisation." }
    }
}
foreach ($s in Get-Stat '\network interface(*)\output queue length') {
    if ($s.Avg -gt 2) { Add-Finding 'WARN' 'Network' "NIC [$($s.Instance)] output queue averages $($s.Avg)." }
}
foreach ($s in @(Get-Stat '\network interface(*)\packets received errors') + @(Get-Stat '\network interface(*)\packets*discarded')) {
    if ($s.Max -gt 0) { Add-Finding 'WARN' 'Network' "$($s.Counter) [$($s.Instance)] non-zero during sampling (max $([math]::Round($s.Max,2))/s)." }
}
$sent = Get-Stat '\tcpv4\segments sent/sec' | Select-Object -First 1
$retr = Get-Stat '\tcpv4\segments retransmitted/sec' | Select-Object -First 1
if ($sent -and $retr -and $sent.Avg -gt 0) {
    $ratio = [math]::Round(100 * $retr.Avg / $sent.Avg, 2)
    if     ($ratio -ge 2)   { Add-Finding 'WARN' 'Network' "TCP retransmission rate $ratio% of segments sent (packet loss between clients and server)." }
    elseif ($ratio -ge 0.5) { Add-Finding 'INFO' 'Network' "TCP retransmission rate $ratio% of segments sent." }
}

$smbShareLatency = @(Get-Stat '\smb server shares(*)\avg. sec/data request' | Where-Object { $_.Instance -ne '_total' })
foreach ($s in $smbShareLatency) {
    $avgMs = [math]::Round($s.Avg * 1000, 1); $maxMs = [math]::Round($s.Max * 1000, 1)
    if     ($avgMs -ge 50) { Add-Finding 'HIGH' 'SMB latency' "Share [$($s.Instance)] avg $avgMs ms per request (max $maxMs ms)." }
    elseif ($avgMs -ge 20) { Add-Finding 'WARN' 'SMB latency' "Share [$($s.Instance)] avg $avgMs ms per request (max $maxMs ms)." }
}
foreach ($s in Get-Stat '\smb server shares(*)\current pending requests') {
    if ($s.Instance -ne '_total' -and $s.Avg -gt 5) { Add-Finding 'WARN' 'SMB latency' "Share [$($s.Instance)] averages $($s.Avg) pending requests." }
}
foreach ($s in @(Get-Stat '\server\work item shortages') + @(Get-Stat '\server\pool*failures')) {
    if ($s.Max -gt 0) { Add-Finding 'HIGH' 'SMB server' "$($s.Counter) is non-zero ($($s.Max))." }
}

# ================================================================ 2. system, platform, recent changes
Write-Step 'System, platform and recent changes'
$uptime = (Get-Date) - $os.LastBootUpTime
Save-Text '01_System.txt' {
    $cs | Select-Object Name, Domain, PartOfDomain, Manufacturer, Model, NumberOfProcessors, NumberOfLogicalProcessors,
                        @{n='TotalMemoryGB';e={[math]::Round($_.TotalPhysicalMemory/1GB,1)}} | Format-List
    $os | Select-Object Caption, Version, BuildNumber, LastBootUpTime,
                        @{n='UptimeDays';e={[math]::Round($uptime.TotalDays,1)}} | Format-List
    'Active power plan:'; powercfg /getactivescheme
}

if ("$($cs.Manufacturer) $($cs.Model)" -match 'Virtual|VMware|QEMU|KVM|Xen|Nutanix') {
    Add-Finding 'INFO' 'Platform' "Server is a VM ($($cs.Manufacturer) $($cs.Model)). If in-guest counters look clean, check the host: datastore latency, CPU ready/contention, memory ballooning, and old snapshots on this VM."
}
$plan = (powercfg /getactivescheme) -join ' '
if ($plan -notmatch '8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c') { Add-Finding 'INFO' 'Power' "Power plan is not High performance: $($plan.Trim())" }
if ($uptime.TotalDays -lt 7) { Add-Finding 'INFO' 'Changes' "Server last booted $($os.LastBootUpTime). Compare with when the slowness started." }

$pending = @()
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $pending += 'Component Based Servicing' }
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $pending += 'Windows Update' }
if ($pending.Count -gt 0) { Add-Finding 'INFO' 'Changes' "Reboot pending: $($pending -join ', ')." }

$hotfixes = Save-Csv '02_RecentHotfixes.csv' {
    Get-HotFix | Where-Object { $_.InstalledOn -and $_.InstalledOn -ge $cutoff } |
        Sort-Object InstalledOn -Descending | Select-Object HotFixID, Description, InstalledOn, InstalledBy
}
if ($hotfixes.Count -gt 0) {
    Add-Finding 'INFO' 'Changes' ("Updates installed in last $ChangeDays days: " + (($hotfixes | ForEach-Object { "$($_.HotFixID) ($(([datetime]$_.InstalledOn).ToString('yyyy-MM-dd')))" }) -join ', '))
}

$software = Save-Csv '02_RecentSoftware.csv' {
    $keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    Get-ItemProperty $keys -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName -and "$($_.InstallDate)" -match '^\d{8}$' } |
        Where-Object { try { [datetime]::ParseExact($_.InstallDate, 'yyyyMMdd', $null) -ge $cutoff } catch { $false } } |
        Sort-Object InstallDate -Descending |
        Select-Object DisplayName, DisplayVersion, Publisher, InstallDate
}
if ($software.Count -gt 0) {
    Add-Finding 'INFO' 'Changes' ("Software installed/updated in last $ChangeDays days: " + (($software | ForEach-Object { "$($_.DisplayName) $($_.DisplayVersion) ($($_.InstallDate))" }) -join '; '))
}

# ================================================================ 3. storage
Write-Step 'Storage'
$vols = Save-Csv '03_Volumes.csv' {
    Get-Volume | Where-Object { $_.DriveLetter } | Select-Object DriveLetter, FileSystemLabel, FileSystem, HealthStatus, OperationalStatus,
        @{n='SizeGB';e={[math]::Round($_.Size/1GB,1)}},
        @{n='FreeGB';e={[math]::Round($_.SizeRemaining/1GB,1)}},
        @{n='FreePct';e={ if ($_.Size) { [math]::Round(100*$_.SizeRemaining/$_.Size,1) } }}
}
foreach ($v in $vols) {
    if ($v.HealthStatus -and $v.HealthStatus -ne 'Healthy') { Add-Finding 'HIGH' 'Storage' "Volume $($v.DriveLetter): health is $($v.HealthStatus) ($($v.OperationalStatus))." }
    if ($v.FreePct -ne $null -and $v.FreePct -lt 10)        { Add-Finding 'WARN' 'Storage' "Volume $($v.DriveLetter): only $($v.FreePct)% free ($($v.FreeGB) GB)." }
}

$pdisks = Save-Csv '03_PhysicalDisks.csv' {
    Get-PhysicalDisk | Select-Object DeviceId, FriendlyName, MediaType, BusType, HealthStatus, OperationalStatus,
        @{n='SizeGB';e={[math]::Round($_.Size/1GB,1)}}, FirmwareVersion
}
foreach ($d in $pdisks) {
    if ($d.HealthStatus -and $d.HealthStatus -ne 'Healthy') { Add-Finding 'HIGH' 'Storage' "Physical disk $($d.FriendlyName) health is $($d.HealthStatus) ($($d.OperationalStatus))." }
}
Save-Text '03_DiskReliability.txt' {
    Get-PhysicalDisk | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue |
        Select-Object DeviceId, Temperature, ReadErrorsTotal, ReadErrorsUncorrected, WriteErrorsTotal, WriteErrorsUncorrected,
                      ReadLatencyMax, WriteLatencyMax, Wear, PowerOnHours | Format-Table -AutoSize
}
Save-Text '03_ShadowCopies.txt' {
    vssadmin list shadowstorage
    ''
    'Shadow copy count per volume:'
    vssadmin list shadows | Select-String 'Original Volume' | Group-Object { $_.Line.Trim() } | Select-Object Count, Name | Format-Table -AutoSize
}
if (Get-Command Get-DedupStatus -ErrorAction SilentlyContinue) {
    Save-Text '03_Dedup.txt' { Get-DedupStatus | Format-List *; Get-DedupJob | Format-List * }
    $dedupJobs = @(Get-DedupJob -ErrorAction SilentlyContinue | Where-Object { $_.State -eq 'Running' })
    if ($dedupJobs.Count -gt 0) { Add-Finding 'WARN' 'Storage' ("Deduplication job(s) running now: " + (($dedupJobs | ForEach-Object { "$($_.Type) on $($_.Volume) $($_.Progress)%" }) -join '; ')) }
}

# ================================================================ 4. security software, filter drivers, backup agents
Write-Step 'Filter drivers, AV and backup agents'
$flt = @(fltmc filters 2>$null)
$flt | Out-File (Join-Path $OutDir '05_FilterDrivers.txt') -Encoding UTF8
$msFilters = 'bindflt','CldFlt','Dedup','DfsrRo','Datascrn','FileCrypt','FileInfo','luafv','npsvctrig','Quota','storqosflt',
             'UCPD','wcifs','WdFilter','Wof','applockerfltr','bfs','MsSecFlt','iorate','Ntfs','SFTFS','ProjFS','PrjFlt','gameflt','ReFS'
$fltNames = @($flt | Select-Object -Skip 3 | ForEach-Object { ($_.Trim() -split '\s+')[0] } | Where-Object { $_ -and $_ -notmatch '^-+$' })
$thirdParty = @($fltNames | Where-Object { $msFilters -notcontains $_ })
if ($thirdParty.Count -gt 0) {
    Add-Finding 'INFO' 'Filter drivers' "Non-Microsoft file-system filter drivers loaded: $($thirdParty -join ', '). AV, backup, DLP and auditing filters sit in every SMB read/write and are a common cause of sudden slowness after an agent update."
}

if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
    Save-Text '05_Defender.txt' {
        Get-MpComputerStatus | Select-Object AMRunningMode, AMProductVersion, RealTimeProtectionEnabled, OnAccessProtectionEnabled,
            AntivirusSignatureLastUpdated, QuickScanStartTime, QuickScanEndTime, FullScanStartTime, FullScanEndTime | Format-List
        Get-MpPreference | Select-Object ScanScheduleDay, ScanScheduleTime, ScanAvgCPULoadFactor, DisableRealtimeMonitoring,
            ExclusionPath, ExclusionProcess, ExclusionExtension | Format-List
    }
    $mp = Get-MpComputerStatus -ErrorAction SilentlyContinue
    if ($mp) {
        if ($mp.FullScanStartTime -and (-not $mp.FullScanEndTime -or $mp.FullScanStartTime -gt $mp.FullScanEndTime)) { Add-Finding 'WARN' 'AV' "A Defender full scan appears to be running (started $($mp.FullScanStartTime))." }
        if ($mp.QuickScanStartTime -and $mp.QuickScanEndTime -and $mp.QuickScanStartTime -gt $mp.QuickScanEndTime) { Add-Finding 'INFO' 'AV' "A Defender quick scan appears to be running (started $($mp.QuickScanStartTime))." }
    }
}

$agentPattern = 'Veeam|Rubrik|Commvault|^cv|Cohesity|Acronis|Datto|beremote|bengine|ArcServe|wbengine|Unitrends|Druva|NetBackup|bpbkar|Avamar|Carbonite|CrowdStrike|CSFalcon|SentinelAgent|Sophos|SavService|Cylance|ccSvcHst|McAfee|mfe|Trend|ds_agent|TmCCSF|Varonis|Netwrix|Lepide|Zscaler|ZSA'
$agents = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match $agentPattern } |
    Group-Object ProcessName | ForEach-Object { $_.Name })
if ($agents.Count -gt 0) { Add-Finding 'INFO' 'Agents' "Security/backup/auditing agent processes running: $($agents -join ', '). Check for a backup job or scan running during business hours, or a recent agent update." }

# ================================================================ 5. network
Write-Step 'Network adapters'
$nics = Save-Csv '06_NetAdapters.csv' {
    Get-NetAdapter | Select-Object Name, InterfaceDescription, Status, LinkSpeed, Speed, FullDuplex, MediaConnectionState,
        MtuSize, MacAddress, DriverProvider, DriverVersion, DriverDate
}
foreach ($n in $nics) {
    if ($n.Status -eq 'Up' -and $n.Speed -and [double]$n.Speed -lt 1e9) { Add-Finding 'WARN' 'Network' "Adapter '$($n.Name)' linked at $($n.LinkSpeed) (below 1 Gbps)." }
    if ($n.Status -eq 'Up' -and $n.FullDuplex -eq $false)                { Add-Finding 'WARN' 'Network' "Adapter '$($n.Name)' is at half duplex." }
}
$nstats = Save-Csv '06_NetAdapterStats.csv' {
    Get-NetAdapterStatistics | Select-Object Name, ReceivedBytes, SentBytes, ReceivedUnicastPackets, SentUnicastPackets,
        ReceivedDiscardedPackets, ReceivedPacketErrors, OutboundDiscardedPackets, OutboundPacketErrors
}
foreach ($n in $nstats) {
    $err = [double]$n.ReceivedPacketErrors + [double]$n.OutboundPacketErrors
    if ($err -gt 0) { Add-Finding 'WARN' 'Network' "Adapter '$($n.Name)' has $err packet errors since link up (cabling, switch port or driver)." }
    $rx = [double]$n.ReceivedUnicastPackets
    if ($rx -gt 0 -and ([double]$n.ReceivedDiscardedPackets / $rx) -gt 0.001) {
        Add-Finding 'INFO' 'Network' "Adapter '$($n.Name)' discarded $($n.ReceivedDiscardedPackets) received packets ($([math]::Round(100*[double]$n.ReceivedDiscardedPackets/$rx,3))%). Often receive buffers or RSS."
    }
}
Save-Csv '06_NetAdapterAdvanced.csv' { Get-NetAdapterAdvancedProperty | Select-Object Name, DisplayName, DisplayValue } | Out-Null
Save-Text '06_NetConfig.txt' {
    Get-NetIPConfiguration -Detailed
    Get-NetAdapterRss | Format-List Name, Enabled, BaseProcessorNumber, MaxProcessors, NumberOfReceiveQueues, Profile
    Get-NetOffloadGlobalSetting
    Get-NetTCPSetting | Select-Object SettingName, AutoTuningLevelLocal, CongestionProvider | Format-Table -AutoSize
    'NIC teaming (LBFO):'; Get-NetLbfoTeam -ErrorAction SilentlyContinue | Format-List *
}
$tcp445 = @(Get-NetTCPConnection -LocalPort 445 -State Established -ErrorAction SilentlyContinue)
$clients445 = @($tcp445 | Select-Object -ExpandProperty RemoteAddress -Unique)

# ================================================================ 6. SMB server
Write-Step 'SMB server configuration, shares, sessions and open files'
$smbCfg = Get-SmbServerConfiguration
Save-Text '07_SmbServerConfig.txt' { $smbCfg | Format-List * }
if ($smbCfg.EnableSMB1Protocol)       { Add-Finding 'WARN' 'SMB config' 'SMB1 is enabled on the server.' }
if ($smbCfg.EncryptData)              { Add-Finding 'INFO' 'SMB config' 'Server-wide SMB encryption is on (CPU cost on every transfer). Check whether it was recently enabled.' }
if ($smbCfg.RequireSecuritySignature) { Add-Finding 'INFO' 'SMB config' 'SMB signing is required on the server. It costs CPU and throughput; check whether a GPO or security baseline turned it on recently.' }

$shares = Save-Csv '07_SmbShares.csv' {
    Get-SmbShare | Where-Object { -not $_.Special } | Select-Object Name, Path, EncryptData, CachingMode, FolderEnumerationMode,
        ContinuouslyAvailable, CompressData, CurrentUsers, ScopeName
}
$encShares = @($shares | Where-Object { $_.EncryptData -eq $true })
if ($encShares.Count -gt 0) { Add-Finding 'INFO' 'SMB config' "Shares with encryption on: $(($encShares.Name) -join ', ')." }
$abeShares = @($shares | Where-Object { "$($_.FolderEnumerationMode)" -eq 'AccessBased' })
if ($abeShares.Count -gt 0) { Add-Finding 'INFO' 'SMB config' "Access-based enumeration on: $(($abeShares.Name) -join ', '). It slows browsing of very large folders." }

$sessions = Save-Csv '07_SmbSessions.csv' {
    Get-SmbSession | Select-Object ClientComputerName, ClientUserName, Dialect, NumOpens, SecondsExists, SecondsIdle
}
$smb1Clients = @($sessions | Where-Object { "$($_.Dialect)" -like '1.*' })
if ($smb1Clients.Count -gt 0) { Add-Finding 'WARN' 'SMB clients' "$($smb1Clients.Count) session(s) using SMB1: $((($smb1Clients.ClientComputerName) | Select-Object -Unique) -join ', ')." }

$openFiles = @(Get-SmbOpenFile -ErrorAction SilentlyContinue)
Save-Csv '07_SmbOpenFiles_ByClient.csv' {
    $openFiles | Group-Object ClientComputerName | Sort-Object Count -Descending | Select-Object -First 25 Count, @{n='Client';e={$_.Name}}
} | Out-Null
Save-Csv '07_SmbOpenFiles_ByPath.csv' {
    $openFiles | Group-Object Path | Sort-Object Count -Descending | Select-Object -First 25 Count, @{n='Path';e={$_.Name}}
} | Out-Null
Save-Text '07_SmbMultichannel.txt' {
    Get-SmbServerNetworkInterface | Format-Table -AutoSize
    Get-SmbMultichannelConnection -ErrorAction SilentlyContinue | Format-Table -AutoSize
}
Add-Finding 'INFO' 'SMB load' "$($sessions.Count) SMB sessions, $($openFiles.Count) open files, $($tcp445.Count) TCP 445 connections from $($clients445.Count) addresses. Compare with a normal day; a single client with thousands of opens is worth a look (see 07_SmbOpenFiles_ByClient.csv)."

# ================================================================ 7. domain, DNS, time
Write-Step 'Domain secure channel, DNS and time'
if ($cs.PartOfDomain) {
    $secure = $null
    try { $secure = Test-ComputerSecureChannel -ErrorAction Stop } catch { $secure = "Error: $($_.Exception.Message)" }
    if ($secure -ne $true) { Add-Finding 'WARN' 'Auth' "Domain secure channel test result: $secure. Authentication problems make share connections slow." }
    $dnsMs = $null
    try { $dnsMs = [math]::Round((Measure-Command { Resolve-DnsName $cs.Domain -DnsOnly -ErrorAction Stop | Out-Null }).TotalMilliseconds) } catch { }
    if ($dnsMs -eq $null)  { Add-Finding 'WARN' 'DNS' "DNS lookup of $($cs.Domain) failed from the server." }
    elseif ($dnsMs -gt 500) { Add-Finding 'WARN' 'DNS' "DNS lookup of $($cs.Domain) took $dnsMs ms." }
    Save-Text '08_DomainDnsTime.txt' {
        "Secure channel: $secure"
        "DNS lookup of $($cs.Domain): $dnsMs ms"
        nltest /dsgetdc:$($cs.Domain)
        w32tm /query /status
        Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.ServerAddresses } | Format-Table -AutoSize
    }
}
else {
    Save-Text '08_DomainDnsTime.txt' { 'Server is not domain-joined.'; w32tm /query /status }
}

# ================================================================ 8. what is running
Write-Step 'Running tasks, services and processes'
Save-Csv '09_RunningScheduledTasks.csv' { Get-ScheduledTask | Where-Object { $_.State -eq 'Running' } | Select-Object TaskPath, TaskName } | Out-Null
Save-Csv '09_RunningServices.csv' { Get-CimInstance Win32_Service | Where-Object { $_.State -eq 'Running' } | Select-Object Name, DisplayName, StartName, PathName } | Out-Null
Save-Text '09_ProcessesByMemory.txt' {
    Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 25 Name, Id,
        @{n='WorkingSetMB';e={[math]::Round($_.WorkingSet64/1MB)}}, Handles, @{n='CpuSecondsTotal';e={[math]::Round($_.CPU)}}, StartTime |
        Format-Table -AutoSize
}

# ================================================================ 9. event logs
Write-Step "Event logs (last $EventHours hours)"
function Get-EventSummary([string]$LogName, [int[]]$Levels) {
    $filter = @{ LogName = $LogName; StartTime = $since }
    if ($Levels) { $filter.Level = $Levels }
    $ev = @(Get-WinEvent -FilterHashtable $filter -MaxEvents 5000 -ErrorAction SilentlyContinue)
    $ev | Group-Object ProviderName, Id | ForEach-Object {
        $sortedGroup = @($_.Group | Sort-Object TimeCreated)
        $last = $sortedGroup[-1]
        $msg  = ([string]$last.Message) -replace '\s+', ' '
        if ($msg.Length -gt 300) { $msg = $msg.Substring(0, 300) }
        [pscustomobject]@{
            Log           = $LogName
            Provider      = $last.ProviderName
            EventId       = $last.Id
            Level         = $last.LevelDisplayName
            Count         = $_.Count
            FirstSeen     = $sortedGroup[0].TimeCreated
            LastSeen      = $last.TimeCreated
            SampleMessage = $msg
        }
    }
}
$eventSummary = @()
$eventSummary += Get-EventSummary 'System' @(1, 2, 3)
$eventSummary += Get-EventSummary 'Application' @(1, 2)
foreach ($log in 'Microsoft-Windows-SMBServer/Operational', 'Microsoft-Windows-SMBServer/Connectivity', 'Microsoft-Windows-SMBServer/Security',
                 'Microsoft-Windows-Storage-Storport/Operational', 'Microsoft-Windows-Ntfs/Operational') {
    $eventSummary += Get-EventSummary $log @(1, 2, 3)
}
$eventSummary = @($eventSummary | Where-Object { $_ } | Sort-Object Count -Descending)
$eventSummary | Export-Csv (Join-Path $OutDir '10_EventSummary.csv') -NoTypeInformation -Encoding UTF8

foreach ($e in $eventSummary) {
    $tag = "$($e.Provider) $($e.EventId) x$($e.Count) (last $($e.LastSeen))"
    if ($e.Log -eq 'System' -and $e.Provider -match '^(disk|Ntfs|volmgr|volsnap|stor|iScsiPrt|mpio|msiscsi|vhdmp|LSI|megasas|percsas|HpCISSs|smartpqi)|Microsoft-Windows-(Ntfs|StorPort)') {
        Add-Finding 'WARN' 'Events: storage' $tag
    }
    elseif ($e.Log -eq 'System' -and $e.Provider -match '^(e1|ixgb|i40e|ice|mlx|bnx|b57|vmxnet|netvsc|Tcpip|NDIS)|Microsoft-Windows-(NDIS|Tcpip)') {
        Add-Finding 'WARN' 'Events: network' $tag
    }
    elseif ($e.Provider -match 'Resource-Exhaustion' -or ($e.Provider -eq 'Srv' -and $e.EventId -in 2019, 2020)) {
        Add-Finding 'HIGH' 'Events: resources' $tag
    }
    elseif ($e.Log -like 'Microsoft-Windows-SMBServer/*' -and $e.EventId -eq 1020) {
        Add-Finding 'WARN' 'Events: SMB' "$tag. Event 1020 means the file system under SMB answered slowly: storage or a filter driver, not the network."
    }
    elseif ($e.Log -like 'Microsoft-Windows-SMBServer/*') {
        Add-Finding 'INFO' 'Events: SMB' "$($e.Log.Split('/')[1]): $tag"
    }
    elseif ($e.Provider -match 'NETLOGON|Time-Service|DNS-Client|LsaSrv|Kerberos|GroupPolicy') {
        Add-Finding 'INFO' 'Events: auth/DNS/time' $tag
    }
    elseif (($e.Provider -eq 'EventLog' -and $e.EventId -eq 6008) -or ($e.Provider -eq 'Microsoft-Windows-Kernel-Power' -and $e.EventId -eq 41)) {
        Add-Finding 'INFO' 'Events: reboots' "Unexpected shutdown: $tag"
    }
}

# ================================================================ 10. summary
Write-Step 'Writing summary'
$order  = @{ HIGH = 0; WARN = 1; INFO = 2 }
$sorted = $Findings | Sort-Object @{ e = { $order[$_.Severity] } }, Area
$sorted | Export-Csv (Join-Path $OutDir 'Findings.csv') -NoTypeInformation -Encoding UTF8

$summaryPath = Join-Path $OutDir 'Summary.txt'
& {
    "FILE SERVER DIAGNOSTIC SUMMARY"
    "Server:        $env:COMPUTERNAME ($($cs.Manufacturer) $($cs.Model))"
    "OS:            $($os.Caption) build $($os.BuildNumber)"
    "Collected:     $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')  (counters sampled $SampleSeconds s, events last $EventHours h)"
    "CPU / RAM:     $cores logical CPUs, $([math]::Round($totalMemMB/1024,1)) GB"
    "Uptime:        $([math]::Round($uptime.TotalDays,1)) days (booted $($os.LastBootUpTime))"
    ''
    "FINDINGS ($(@($sorted | Where-Object Severity -eq 'HIGH').Count) high, $(@($sorted | Where-Object Severity -eq 'WARN').Count) warn, $(@($sorted | Where-Object Severity -eq 'INFO').Count) info)"
    '-----------------------------------------------------------------'
    foreach ($f in $sorted) { "[{0}] {1}: {2}" -f $f.Severity, $f.Area, $f.Finding }
    ''
    'KEY COUNTERS (avg / max over the sample window)'
    '-----------------------------------------------------------------'
    foreach ($p in '\processor(_total)\% processor time', '\memory\available mbytes', '\tcpv4\segments retransmitted/sec') {
        Get-Stat $p | ForEach-Object { "{0,-55} {1,10} / {2,-10}" -f $_.Counter, $_.Avg, $_.Max }
    }
    @(Get-Stat '\physicaldisk(*)\avg. disk sec/*') + @(Get-Stat '\smb server shares(*)\avg. sec/data request') |
        Where-Object { $_.Instance -ne '_total' } |
        ForEach-Object { "{0,-55} {1,10} ms / {2,-10} ms" -f "$($_.Counter) [$($_.Instance)]", [math]::Round($_.Avg*1000,1), [math]::Round($_.Max*1000,1) }
    ''
    'TOP PROCESSES BY CPU DURING SAMPLING (% of whole server)'
    '-----------------------------------------------------------------'
    $topCpu | Select-Object -First 10 | Format-Table -AutoSize | Out-String -Width 200
    'TOP PROCESSES BY I/O DURING SAMPLING'
    '-----------------------------------------------------------------'
    $topIo | Select-Object -First 10 | Format-Table -AutoSize | Out-String -Width 200
    'HOW TO READ THIS'
    '-----------------------------------------------------------------'
    '- High SMB share latency AND high disk latency    -> storage (array, datastore, VM host, failing disk, VSS/dedup/backup load).'
    '- High SMB share latency, disk latency fine       -> filter drivers (AV/backup/DLP), CPU, signing/encryption, or SMB Event 1020.'
    '- Both latencies fine but users still slow        -> network path or the clients (retransmits, NIC errors, link speed, VPN/ZPA/SD-WAN path), or DNS/auth.'
    '- Run it again during a "good" period to get a baseline to compare against.'
} | Out-File -FilePath $summaryPath -Encoding UTF8 -Width 300

# ================================================================ 11. HTML report
Write-Step 'Writing HTML report'
$inv = [System.Globalization.CultureInfo]::InvariantCulture

function ConvertTo-HtmlText($Value) { [System.Net.WebUtility]::HtmlEncode([string]$Value) }

function New-HtmlTable($Objects, [string[]]$Columns, [string]$Empty = 'None.') {
    $list = @($Objects | Where-Object { $_ -ne $null })
    if ($list.Count -eq 0) { return "<p class='muted'>$(ConvertTo-HtmlText $Empty)</p>" }
    if (-not $Columns) { $Columns = @($list[0].PSObject.Properties.Name) }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('<table><thead><tr>')
    foreach ($c in $Columns) { [void]$sb.Append('<th>' + (ConvertTo-HtmlText $c) + '</th>') }
    [void]$sb.Append('</tr></thead><tbody>')
    foreach ($o in $list) {
        $cls = ''
        if ($o.PSObject.Properties['Severity'] -and $o.Severity) { $cls = " class='sev-" + ([string]$o.Severity).ToLower() + "'" }
        [void]$sb.Append("<tr$cls>")
        foreach ($c in $Columns) { [void]$sb.Append('<td>' + (ConvertTo-HtmlText $o.$c) + '</td>') }
        [void]$sb.Append('</tr>')
    }
    [void]$sb.Append('</tbody></table>')
    $sb.ToString()
}

function New-Sparklines([string]$Pattern, [double]$Multiplier, [string]$Unit, [string[]]$ExcludeInstances = @('_total'), [int]$MaxSeries = 8) {
    $groups = @($rows | Where-Object { $_.Counter -like $Pattern -and $ExcludeInstances -notcontains $_.Instance } | Group-Object Counter)
    $groups = @($groups | Sort-Object { ($_.Group | Measure-Object Value -Maximum).Maximum } -Descending | Select-Object -First $MaxSeries)
    if ($groups.Count -eq 0) { return "<p class='muted'>No samples.</p>" }
    $w = 600; $h = 60
    $parts = foreach ($g in $groups) {
        $vals = @($g.Group | ForEach-Object { [double]$_.Value * $Multiplier })
        if ($vals.Count -lt 2) { continue }
        $m = $vals | Measure-Object -Average -Maximum
        $scaleMax = [math]::Max([double]$m.Maximum, 0.000001)
        $pts = for ($i = 0; $i -lt $vals.Count; $i++) {
            [string]::Format($inv, '{0:0.#},{1:0.#}', ($i * $w / ($vals.Count - 1)), ($h - 2 - ($vals[$i] / $scaleMax) * ($h - 4)))
        }
        $label = "$($g.Group[0].Instance) - $(($g.Name -split '\\')[-1])"
        $nums  = 'avg ' + [math]::Round($m.Average, 2) + ' / max ' + [math]::Round($m.Maximum, 2) + " $Unit"
        "<div class='spark'><div class='spark-label'>" + (ConvertTo-HtmlText $label) + " <span class='muted'>" + (ConvertTo-HtmlText $nums) + "</span></div>" +
        "<svg viewBox='0 0 $w $h' preserveAspectRatio='none'><polyline points='" + ($pts -join ' ') + "' /></svg></div>"
    }
    $parts -join "`n"
}

function Get-LatencySeverity([double]$AvgMs) { if ($AvgMs -ge 50) { 'HIGH' } elseif ($AvgMs -ge 20) { 'WARN' } else { 'OK' } }

$latencyRows = @(@(Get-Stat '\physicaldisk(*)\avg. disk sec/*') + @(Get-Stat '\smb server shares(*)\avg. sec/*') |
    Where-Object { -not ($_.Counter -like '\physicaldisk(*' -and $_.Instance -eq '_total') } |
    ForEach-Object {
        $avgMs = [math]::Round($_.Avg * 1000, 1)
        [pscustomobject]@{
            Severity = Get-LatencySeverity $avgMs
            Layer    = if ($_.Counter -like '\smb*') { 'SMB share' } else { 'Physical disk' }
            Object   = $_.Instance
            Metric   = ($_.Counter -split '\\')[-1]
            'Avg ms' = $avgMs
            'Max ms' = [math]::Round($_.Max * 1000, 1)
        }
    } | Sort-Object Layer, Object, Metric)

function Get-StatValue([string]$Pattern, [string]$Field) { $s = Get-Stat $Pattern | Select-Object -First 1; if ($s) { $s.$Field } }
$retransPct = $null
if ($sent -and $retr -and $sent.Avg -gt 0) { $retransPct = [math]::Round(100 * $retr.Avg / $sent.Avg, 2) }
$resourceRows = @(
    [pscustomobject]@{ Metric = 'CPU %';                       Average = Get-StatValue '\processor(_total)\% processor time' 'Avg'; Peak = Get-StatValue '\processor(_total)\% processor time' 'Max' }
    [pscustomobject]@{ Metric = 'Kernel (privileged) CPU %';   Average = Get-StatValue '\processor(_total)\% privileged time' 'Avg'; Peak = Get-StatValue '\processor(_total)\% privileged time' 'Max' }
    [pscustomobject]@{ Metric = 'DPC CPU %';                   Average = Get-StatValue '\processor(_total)\% dpc time' 'Avg'; Peak = Get-StatValue '\processor(_total)\% dpc time' 'Max' }
    [pscustomobject]@{ Metric = 'CPU speed % of rated';        Average = Get-StatValue '\processor information(_total)\% processor performance' 'Avg'; Peak = Get-StatValue '\processor information(_total)\% processor performance' 'Max' }
    [pscustomobject]@{ Metric = 'Processor queue length';      Average = Get-StatValue '\system\processor queue length' 'Avg'; Peak = Get-StatValue '\system\processor queue length' 'Max' }
    [pscustomobject]@{ Metric = "Available memory MB (of $totalMemMB)"; Average = Get-StatValue '\memory\available mbytes' 'Avg'; Peak = ('min ' + (Get-StatValue '\memory\available mbytes' 'Min')) }
    [pscustomobject]@{ Metric = 'Committed memory %';          Average = Get-StatValue '\memory\% committed bytes in use' 'Avg'; Peak = Get-StatValue '\memory\% committed bytes in use' 'Max' }
    [pscustomobject]@{ Metric = 'Hard page faults/s';          Average = Get-StatValue '\memory\pages input/sec' 'Avg'; Peak = Get-StatValue '\memory\pages input/sec' 'Max' }
    [pscustomobject]@{ Metric = 'TCP retransmissions % of sent'; Average = $retransPct; Peak = '' }
)

$sevCount = @{}
foreach ($k in 'HIGH', 'WARN', 'INFO') { $sevCount[$k] = @($sorted | Where-Object { $_.Severity -eq $k }).Count }

$smbCfgRows = @(
    'EnableSMB1Protocol', 'EnableSMB2Protocol', 'RequireSecuritySignature', 'EnableSecuritySignature', 'EncryptData',
    'RejectUnencryptedAccess', 'EnableMultiChannel', 'MaxChannelPerSession', 'AsynchronousCredits', 'MaxThreadsPerQueue',
    'Smb2CreditsMax', 'AutoDisconnectTimeout', 'EnableLeasing', 'EnableOplocks' |
    ForEach-Object { if ($smbCfg.PSObject.Properties[$_]) { [pscustomobject]@{ Setting = $_; Value = $smbCfg.$_ } } })

$openByClient = @($openFiles | Group-Object ClientComputerName | Sort-Object Count -Descending | Select-Object -First 15 @{n='Client';e={$_.Name}}, Count)
$eventTop     = @($eventSummary | Select-Object -First 40 Log, Provider, EventId, Level, Count, FirstSeen, LastSeen, SampleMessage)
$fileList     = @(Get-ChildItem $OutDir -File | Sort-Object Name | Select-Object Name, @{n='KB';e={[math]::Round($_.Length/1KB,1)}})
$nicRows      = @($nics | Select-Object Name, InterfaceDescription, Status, LinkSpeed, FullDuplex, MtuSize, DriverVersion, DriverDate)
$nicStatRows  = @($nstats | Select-Object Name, ReceivedPacketErrors, OutboundPacketErrors, ReceivedDiscardedPackets, OutboundDiscardedPackets)

$htmlPath = Join-Path $OutDir 'Report.html'
$html = @"
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>File server diagnostics - $(ConvertTo-HtmlText $env:COMPUTERNAME)</title>
<style>
 body { font-family: Segoe UI, Arial, sans-serif; margin: 0; background: #f4f5f7; color: #1f2328; font-size: 14px; }
 .wrap { max-width: 1200px; margin: 0 auto; padding: 24px; }
 h1 { font-size: 22px; margin: 0 0 4px; } h2 { font-size: 17px; margin: 28px 0 8px; border-bottom: 2px solid #d0d7de; padding-bottom: 4px; }
 .card { background: #fff; border: 1px solid #d0d7de; border-radius: 6px; padding: 14px 16px; margin-bottom: 12px; }
 .meta td { padding: 2px 16px 2px 0; border: none; } .muted { color: #656d76; }
 .badges span { display: inline-block; padding: 6px 14px; border-radius: 14px; margin-right: 8px; font-weight: 600; }
 .b-high { background: #ffebe9; color: #a40e26; } .b-warn { background: #fff8c5; color: #7d4e00; } .b-info { background: #ddf4ff; color: #0550ae; }
 table { border-collapse: collapse; width: 100%; background: #fff; margin-bottom: 8px; }
 th, td { border: 1px solid #d0d7de; padding: 5px 8px; text-align: left; vertical-align: top; }
 th { background: #f6f8fa; } td { word-break: break-word; }
 tr.sev-high td:first-child { background: #ffebe9; color: #a40e26; font-weight: 600; }
 tr.sev-warn td:first-child { background: #fff8c5; color: #7d4e00; font-weight: 600; }
 tr.sev-info td:first-child { background: #ddf4ff; color: #0550ae; }
 tr.sev-ok td:first-child { color: #1a7f37; }
 .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; } @media (max-width: 900px) { .grid { grid-template-columns: 1fr; } }
 .spark { margin-bottom: 8px; } .spark-label { font-size: 12px; margin-bottom: 2px; }
 .spark svg { width: 100%; height: 50px; background: #f6f8fa; border: 1px solid #e1e4e8; }
 .spark polyline { fill: none; stroke: #0969da; stroke-width: 1.5; vector-effect: non-scaling-stroke; }
 .foot { font-size: 12px; color: #656d76; margin-top: 24px; }
</style></head><body><div class="wrap">

<h1>File server diagnostics: $(ConvertTo-HtmlText $env:COMPUTERNAME)</h1>
<div class="card"><table class="meta">
<tr><td class="muted">Platform</td><td>$(ConvertTo-HtmlText "$($cs.Manufacturer) $($cs.Model)")</td><td class="muted">OS</td><td>$(ConvertTo-HtmlText "$($os.Caption) build $($os.BuildNumber)")</td></tr>
<tr><td class="muted">CPU / RAM</td><td>$cores logical CPUs, $([math]::Round($totalMemMB/1024,1)) GB</td><td class="muted">Uptime</td><td>$([math]::Round($uptime.TotalDays,1)) days (booted $(ConvertTo-HtmlText $os.LastBootUpTime))</td></tr>
<tr><td class="muted">Collected</td><td>$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')</td><td class="muted">Window</td><td>Counters sampled $SampleSeconds s; events from the last $EventHours h; changes from the last $ChangeDays days</td></tr>
</table></div>

<div class="badges"><span class="b-high">$($sevCount['HIGH']) high</span><span class="b-warn">$($sevCount['WARN']) warn</span><span class="b-info">$($sevCount['INFO']) info</span></div>

<h2>Findings</h2>
$(New-HtmlTable $sorted @('Severity', 'Area', 'Finding') 'Nothing flagged.')

<h2>How to read this</h2>
<div class="card">
$(New-HtmlTable @(
    [pscustomobject]@{ 'SMB share latency' = 'High';   'Disk latency' = 'High';   'Look at' = 'Storage: the array, VM host and datastore, a failing disk, or backup, shadow copy or dedup load' }
    [pscustomobject]@{ 'SMB share latency' = 'High';   'Disk latency' = 'Normal'; 'Look at' = 'Between SMB and the disk: AV, backup or DLP filter drivers, CPU, SMB signing or encryption (SMBServer event 1020 points here)' }
    [pscustomobject]@{ 'SMB share latency' = 'Normal'; 'Disk latency' = 'Normal'; 'Look at' = 'Network path or clients: retransmissions, NIC errors, link speed, VPN or SD-WAN path, DNS or authentication' }
))
<p class="muted">Latency: under 20 ms is normal for a file server, 20-50 ms is slow, over 50 ms users will notice. Run the script again during a normal period for a baseline.</p>
</div>

<h2>Latency: disks and SMB shares</h2>
$(New-HtmlTable $latencyRows @('Severity', 'Layer', 'Object', 'Metric', 'Avg ms', 'Max ms') 'No disk or SMB latency counters were sampled.')

<div class="grid">
<div class="card"><b>Disk latency over time (ms)</b>$(New-Sparklines '\physicaldisk(*)\avg. disk sec/*' 1000 'ms')</div>
<div class="card"><b>SMB share latency over time (ms)</b>$(New-Sparklines '\smb server shares(*)\avg. sec/data request' 1000 'ms')</div>
<div class="card"><b>CPU % over time</b>$(New-Sparklines '\processor(_total)\% processor time' 1 '%' @())</div>
<div class="card"><b>Network throughput over time (Mbps)</b>$(New-Sparklines '\network interface(*)\bytes total/sec' (8 / 1000000) 'Mbps' @() 4)</div>
</div>

<h2>CPU, memory and network</h2>
$(New-HtmlTable $resourceRows @('Metric', 'Average', 'Peak'))

<div class="grid">
<div><h2>Top processes by CPU (% of server)</h2>$(New-HtmlTable $topCpu $null 'No process samples.')</div>
<div><h2>Top processes by I/O</h2>$(New-HtmlTable $topIo $null 'No process samples.')</div>
</div>

<h2>Volumes</h2>
$(New-HtmlTable $vols $null 'No volumes read.')

<h2>Network adapters</h2>
$(New-HtmlTable $nicRows $null 'No adapters read.')
<p class="muted">Error and discard counts since the link came up:</p>
$(New-HtmlTable $nicStatRows $null 'No adapter statistics read.')

<h2>SMB server</h2>
<div class="grid">
<div>$(New-HtmlTable $smbCfgRows @('Setting', 'Value'))</div>
<div>
<p>$($sessions.Count) sessions, $($openFiles.Count) open files, $($tcp445.Count) TCP 445 connections from $($clients445.Count) addresses.</p>
<b>Clients with the most open files</b>
$(New-HtmlTable $openByClient @('Client', 'Count') 'No open files.')
</div>
</div>
$(New-HtmlTable $shares @('Name', 'Path', 'EncryptData', 'CachingMode', 'FolderEnumerationMode', 'ContinuouslyAvailable', 'CurrentUsers') 'No shares read.')

<h2>Event log summary (last $EventHours h, top 40 by count)</h2>
$(New-HtmlTable $eventTop $null 'No warnings or errors in the selected logs.')

<h2>Files in this collection</h2>
$(New-HtmlTable $fileList @('Name', 'KB'))

<div class="foot">Generated by Collect-FileServerDiag.ps1 (Informanix). The script only reads data and changed nothing on this server.
This report contains server, user and client computer names, share paths and event log text: share it only through a secure channel.</div>
</div></body></html>
"@
$html | Out-File -FilePath $htmlPath -Encoding UTF8

Stop-Transcript | Out-Null
$zip = "$OutDir.zip"
Compress-Archive -Path (Join-Path $OutDir '*') -DestinationPath $zip -Force

Write-Host ''
Get-Content $summaryPath | Select-Object -First 40
Write-Host ''
Write-Host 'Done.' -ForegroundColor Green
Write-Host "Summary: $summaryPath"
Write-Host "Report:  $htmlPath"
Write-Host "Zip:     $zip"
Write-Host ''
Write-Host "Please send $zip to your Informanix contact through your agreed secure channel." -ForegroundColor Yellow
Write-Host 'It contains server, user and client computer names, share paths and event log text from this server.' -ForegroundColor Gray

if (-not $NoLaunch -and [Environment]::UserInteractive) {
    # Open through Explorer so the browser runs as the signed-in user, not as Administrator.
    try { Start-Process -FilePath "$env:SystemRoot\explorer.exe" -ArgumentList ('"{0}"' -f $htmlPath) -ErrorAction Stop }
    catch { Write-Host "Could not open the report automatically. Copy $htmlPath to a workstation to view it." -ForegroundColor Yellow }
}
