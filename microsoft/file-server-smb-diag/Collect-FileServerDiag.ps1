<#
.SYNOPSIS
    Read-only data collector for slow SMB file shares on Windows Server 2022.

.DESCRIPTION
    Run this on the file server in an elevated PowerShell window while users are
    seeing the slowness. It changes nothing on the server. It collects:
      - Live performance counters (CPU, memory, disk latency, NIC, TCP, SMB share read and write latency, per-process CPU/IO)
      - Storage health, free space, VSS shadow storage, dedup jobs
      - NIC link speed/duplex, errors/discards, RSS, driver versions, advanced properties
      - SMB server config, shares, sessions, open files, multichannel
      - File-system filter drivers mapped to their vendor, driver versions and dates,
        security/backup agent services with versions and start times, Defender status
      - Critical, error and warning events from System, Application and the SMB server/client,
        storage, NTFS, VSS, DFS, Defender, backup, Task Scheduler, Group Policy and time logs:
        grouped summary, hour-by-hour timeline, raw CSV and .evtx export
      - SMB access-denied, logon-failure and reopen-failure events broken down by user, share and client
      - Security log summary: failed logons, lockouts and log clearing, by account and source
      - File Server Resource Manager: classification rules, file management jobs, quotas,
        file screens, and SRMSVC warnings/errors mapped to drive letters
      - Recent changes: hotfixes, newly installed software, reboot state
      - Domain secure channel, DNS lookup time, time sync
      - Optionally (-FilterTrace), a short Windows Performance Recorder trace of
        file-system filter driver (minifilter) delays
    It writes Summary.txt with flagged findings, then zips the whole folder.
    Nothing is sent to Informanix automatically: send the zip to your Informanix contact yourself.

.PARAMETER SampleSeconds
    How long to sample performance counters. Default 180 seconds.

.PARAMETER EventHours
    How far back to read the event logs. Default 72 hours.

.PARAMETER ChangeDays
    How far back to look for updates and newly installed software. Default 30 days.

.PARAMETER FilterTrace
    Also record a Windows Performance Recorder (WPR) minifilter trace, after the
    counter sampling. It shows how long each file-system filter driver (antivirus,
    backup, DLP) adds to every file operation. Off by default. Starting a trace
    session is the only thing this script does that adds load, and the .etl file
    contains the names of files opened during the trace.

.PARAMETER FilterTraceSeconds
    How long to record the -FilterTrace trace. Default 60 seconds.

.PARAMETER NoEventExport
    Skip the raw event export (10_EventsRaw.csv and the 10_Evtx folder) to keep the zip small.
    The grouped event summary, breakdowns and timeline are still written.

.EXAMPLE
    .\Collect-FileServerDiag.ps1
.EXAMPLE
    .\Collect-FileServerDiag.ps1 -SampleSeconds 300 -EventHours 168 -OutputRoot D:\Diag
.EXAMPLE
    .\Collect-FileServerDiag.ps1 -FilterTrace -FilterTraceSeconds 90
#>
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [int]$SampleSeconds      = 180,
    [int]$SampleInterval     = 2,
    [int]$EventHours         = 72,
    [int]$ChangeDays         = 30,
    [string]$OutputRoot      = 'C:\Temp',
    [switch]$FilterTrace,
    [int]$FilterTraceSeconds = 60,
    [switch]$NoEventExport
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
$traceNote = ''
if ($FilterTrace) { $traceNote = " Then a $FilterTraceSeconds s minifilter trace." }
$expectMinutes = [math]::Ceiling(($SampleSeconds + $(if ($FilterTrace) { $FilterTraceSeconds + 60 } else { 0 })) / 60) + 2
Write-Host "Counter sampling: $SampleSeconds s.$traceNote Expect about $expectMinutes minutes in total. Nothing on the server is changed."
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
# Packets Received Errors / Received Discarded / Outbound Discarded are running totals since the
# adapter came up, not rates. Only growth during the sampling window means packets were lost now.
foreach ($s in @(Get-Stat '\network interface(*)\packets received errors') + @(Get-Stat '\network interface(*)\packets*discarded')) {
    $growth = [math]::Round($s.Max - $s.Min)
    if ($growth -gt 0) { Add-Finding 'WARN' 'Network' "$($s.Counter) [$($s.Instance)] grew by $growth during the $SampleSeconds s sample (total since link up: $([math]::Round($s.Max)))." }
}
$sent = Get-Stat '\tcpv4\segments sent/sec' | Select-Object -First 1
$retr = Get-Stat '\tcpv4\segments retransmitted/sec' | Select-Object -First 1
if ($sent -and $retr -and $sent.Avg -gt 0) {
    $ratio = [math]::Round(100 * $retr.Avg / $sent.Avg, 2)
    if     ($ratio -ge 2)   { Add-Finding 'WARN' 'Network' "TCP retransmission rate $ratio% of segments sent (packet loss between clients and server)." }
    elseif ($ratio -ge 0.5) { Add-Finding 'INFO' 'Network' "TCP retransmission rate $ratio% of segments sent." }
}

# --- SMB share latency, reads and writes separately
# Reads and writes fail differently: slow reads with fast writes and fast disks point at on-access
# scanning in a filter driver, or at sending data back to clients over slow or lossy links.
$slowReadSamples = @{}
foreach ($r in $rows) {
    if ($r.Counter -like '\smb server shares(*)\avg. sec/read' -and $r.Value -ge 1) {
        $slowReadSamples[$r.Counter] = 1 + [int]$slowReadSamples[$r.Counter]
    }
}
$sampleCount = @($samples).Count
function Get-ShareStat([string]$Share, [string]$Name) {
    Get-Stat ("\smb server shares($Share)\$Name") | Select-Object -First 1
}
$shareLatency = @(Get-Stat '\smb server shares(*)\avg. sec/data request' |
    Where-Object { $_.Instance -ne '_total' } | ForEach-Object {
        $inst  = $_.Instance
        $rd    = Get-ShareStat $inst 'avg. sec/read'
        $wr    = Get-ShareStat $inst 'avg. sec/write'
        $pend  = Get-ShareStat $inst 'current pending requests'
        $bytes = Get-ShareStat $inst 'data bytes/sec'
        [pscustomobject]@{
            Share             = $inst
            RequestAvgMs      = [math]::Round($_.Avg * 1000, 1)
            RequestMaxMs      = [math]::Round($_.Max * 1000, 1)
            ReadAvgMs         = $(if ($rd) { [math]::Round($rd.Avg * 1000, 1) })
            ReadMaxMs         = $(if ($rd) { [math]::Round($rd.Max * 1000, 1) })
            ReadSamplesOver1s = $(if ($rd) { [int]$slowReadSamples[$rd.Counter] })
            WriteAvgMs        = $(if ($wr) { [math]::Round($wr.Avg * 1000, 1) })
            WriteMaxMs        = $(if ($wr) { [math]::Round($wr.Max * 1000, 1) })
            PendingAvg        = $(if ($pend) { [math]::Round($pend.Avg, 1) })
            DataKBps          = $(if ($bytes) { [math]::Round($bytes.Avg / 1KB, 1) })
        }
    })
$shareLatency | Sort-Object RequestAvgMs -Descending |
    Export-Csv (Join-Path $OutDir '11_SmbShareLatency.csv') -NoTypeInformation -Encoding UTF8

foreach ($s in $shareLatency) {
    $detail = "requests avg $($s.RequestAvgMs) ms (max $($s.RequestMaxMs) ms)"
    if ($s.ReadAvgMs -ne $null)  { $detail += "; reads avg $($s.ReadAvgMs) ms (max $($s.ReadMaxMs) ms, $($s.ReadSamplesOver1s) of $sampleCount samples over 1 s)" }
    if ($s.WriteMaxMs -gt 0)     { $detail += "; writes avg $($s.WriteAvgMs) ms (max $($s.WriteMaxMs) ms)" }
    elseif ($s.WriteAvgMs -ne $null) { $detail += '; no writes measured' }
    if     ($s.RequestAvgMs -ge 50) { Add-Finding 'HIGH' 'SMB latency' "Share [$($s.Share)] $detail." }
    elseif ($s.RequestAvgMs -ge 20) { Add-Finding 'WARN' 'SMB latency' "Share [$($s.Share)] $detail." }
}
# Pending requests include long-lived change notifications held by every open Explorer window,
# so a busy share always shows some. Treat it as context and judge by latency.
foreach ($s in $shareLatency) {
    if ($s.PendingAvg -gt 5) { Add-Finding 'INFO' 'SMB latency' "Share [$($s.Share)] averages $($s.PendingAvg) pending requests. This includes change notifications held open by Explorer windows; judge by the latency figures first." }
}

# --- pattern: slow SMB reads, fast SMB writes, fast disks
$diskReadAvgMs = @(Get-Stat '\physicaldisk(*)\avg. disk sec/read' | Where-Object { $_.Instance -ne '_total' } |
    ForEach-Object { $_.Avg * 1000 } | Measure-Object -Maximum).Maximum
if ($diskReadAvgMs -eq $null) { $diskReadAvgMs = 0 }
# A share with no writes during sampling shows 0 ms write latency; that is no evidence, so the
# pattern needs at least one slow-read share where writes were actually measured and were fast.
$slowReadShares = @($shareLatency | Where-Object { $_.ReadAvgMs -ne $null -and $_.ReadAvgMs -ge 50 -and ($_.WriteMaxMs -eq 0 -or $_.WriteAvgMs -lt 20) })
$fastWriteSeen  = @($slowReadShares | Where-Object { $_.WriteMaxMs -gt 0 }).Count -gt 0
if ($fastWriteSeen -and $diskReadAvgMs -lt 20) {
    $list = ($slowReadShares | ForEach-Object {
        $w = $(if ($_.WriteMaxMs -gt 0) { "writes $($_.WriteAvgMs) ms" } else { 'no writes' })
        "$($_.Share) reads $($_.ReadAvgMs) ms / $w"
    }) -join '; '
    Add-Finding 'HIGH' 'Pattern' ("SMB reads are slow while SMB writes and the disks are fast ($list; slowest disk read average $([math]::Round($diskReadAvgMs,1)) ms). " +
        "The delay is on the read path above the disk: on-access scanning by a file-system filter driver (see 05_FilterDriverVendors.csv), " +
        "or sending data back to clients over slow or lossy links (see the TCP retransmission finding). " +
        "To separate them, time the same file copy from a client on the server's subnet and from a remote site, and run again with -FilterTrace.")
}
foreach ($s in @(Get-Stat '\server\work item shortages') + @(Get-Stat '\server\pool*failures')) {
    if ($s.Max -gt 0) { Add-Finding 'HIGH' 'SMB server' "$($s.Counter) is non-zero ($($s.Max))." }
}

# ================================================================ 1b. optional minifilter trace
if ($FilterTrace) {
    Write-Step "Recording a $FilterTraceSeconds s minifilter trace (Windows Performance Recorder)"
    $wpr = Get-Command wpr.exe -ErrorAction SilentlyContinue
    $etl = Join-Path $OutDir '12_MinifilterTrace.etl'
    if (-not $wpr) {
        Add-Finding 'INFO' 'Filter trace' 'wpr.exe was not found on this server, so no minifilter trace was recorded.'
    }
    elseif ((& $wpr.Source -status 2>&1 | Out-String) -match 'WPR is recording') {
        Add-Finding 'INFO' 'Filter trace' 'Another Windows Performance Recorder trace is already running, so no minifilter trace was recorded. Stop it and run again with -FilterTrace.'
    }
    else {
        $startOut = & $wpr.Source -start minifilter -filemode 2>&1 | Out-String
        if ($LASTEXITCODE -ne 0) {
            Add-Finding 'INFO' 'Filter trace' "wpr could not start the minifilter trace: $($startOut.Trim())"
        }
        else {
            try {
                Start-Sleep -Seconds $FilterTraceSeconds
                $stopOut = & $wpr.Source -stop $etl 2>&1 | Out-String
                if (Test-Path $etl) {
                    $etlMB = [math]::Round((Get-Item $etl).Length / 1MB, 1)
                    Add-Finding 'INFO' 'Filter trace' "Minifilter trace recorded: 12_MinifilterTrace.etl ($etlMB MB, $FilterTraceSeconds s). Open it in Windows Performance Analyzer, Storage > Mini-Filter Delays, grouped by filter name, to see how long each filter driver added."
                }
                else {
                    Add-Finding 'INFO' 'Filter trace' "wpr did not save the trace: $($stopOut.Trim())"
                }
            }
            finally {
                # Never leave a trace session running if the script is interrupted.
                if (-not (Test-Path $etl)) { & $wpr.Source -cancel 2>&1 | Out-Null }
            }
        }
    }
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

# Known filter driver names by vendor. Unlisted third-party filters are reported as 'Unknown';
# the driver file's company name usually identifies them.
$filterVendors = @{
    'tmeyes' = 'Trend Micro'; 'TmKmSnsr' = 'Trend Micro'; 'tmevtmgr' = 'Trend Micro'; 'tmactmon' = 'Trend Micro'
    'TmXPFlt' = 'Trend Micro'; 'TmPreFilter' = 'Trend Micro'; 'tmumh' = 'Trend Micro'
    'CSAgent' = 'CrowdStrike'; 'SentinelMonitor' = 'SentinelOne'; 'SophosED' = 'Sophos'; 'savonaccess' = 'Sophos'
    'WdFilter' = 'Microsoft Defender'; 'MsSecFlt' = 'Microsoft Defender'; 'mfehidk' = 'Trellix/McAfee'
    'carbonblackk' = 'Carbon Black'; 'CyOptics' = 'Cylance'; 'CyProtectDrv' = 'Cylance'
}
$fltRows = @($flt | Select-Object -Skip 3 | ForEach-Object {
    $parts = $_.Trim() -split '\s+'
    if ($parts.Count -ge 3 -and $parts[0] -notmatch '^-+$') {
        $name    = $parts[0]
        $drv     = Get-CimInstance Win32_SystemDriver -Filter "Name='$name'" -ErrorAction SilentlyContinue
        $file    = $null
        if ($drv -and $drv.PathName) {
            $p = $drv.PathName -replace '^\\\?\?\\', '' -replace '^\\SystemRoot', $env:SystemRoot -replace '^System32', (Join-Path $env:SystemRoot 'System32')
            $file = Get-Item -LiteralPath $p -ErrorAction SilentlyContinue
        }
        $vendor = $filterVendors[$name]
        if (-not $vendor) { $vendor = $(if ($msFilters -contains $name) { 'Microsoft' } else { 'Unknown' }) }
        [pscustomobject]@{
            Filter        = $name
            Instances     = $parts[1]
            Altitude      = $parts[2]
            Vendor        = $vendor
            Company       = $(if ($file) { $file.VersionInfo.CompanyName })
            FileVersion   = $(if ($file) { $file.VersionInfo.FileVersion })
            FileDate      = $(if ($file) { $file.LastWriteTime })
            DriverPath    = $(if ($drv) { $drv.PathName })
        }
    }
})
$fltRows | Export-Csv (Join-Path $OutDir '05_FilterDriverVendors.csv') -NoTypeInformation -Encoding UTF8
if ($thirdParty.Count -gt 0) {
    $desc = ($fltRows | Where-Object { $thirdParty -contains $_.Filter } | ForEach-Object {
        $v = $_.Vendor; if ($v -eq 'Unknown' -and $_.Company) { $v = $_.Company }
        "$($_.Filter) ($v)"
    }) -join ', '
    Add-Finding 'INFO' 'Filter drivers' "Non-Microsoft file-system filter drivers loaded: $desc. AV, backup, DLP and auditing filters sit in every SMB read/write and are a common cause of sudden slowness after an agent update."
}
foreach ($f in $fltRows) {
    if ($f.Vendor -ne 'Microsoft' -and $f.FileDate -and ([datetime]$f.FileDate) -ge $cutoff) {
        Add-Finding 'WARN' 'Filter drivers' "Filter driver $($f.Filter) ($($f.Vendor)) changed on $(([datetime]$f.FileDate).ToString('yyyy-MM-dd HH:mm')), version $($f.FileVersion). Compare with when the slowness started."
    }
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

$agentPattern = 'Veeam|Rubrik|Commvault|^cv|Cohesity|Acronis|Datto|beremote|bengine|ArcServe|wbengine|Unitrends|Druva|NetBackup|bpbkar|Avamar|Carbonite|CrowdStrike|CSFalcon|SentinelAgent|Sentinel|Sophos|SavService|Cylance|ccSvcHst|McAfee|Trellix|mfe|Trend|ds_agent|^dsa$|coreServiceShell|Amsp|CloudEndpointService|EndpointBasecamp|PccNTMon|TmListen|ntrtscan|TmCCSF|Carbon ?Black|RepMgr|Varonis|Netwrix|Lepide|Zscaler|ZSA'
$agents = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match $agentPattern } |
    Group-Object ProcessName | ForEach-Object { $_.Name })
if ($agents.Count -gt 0) { Add-Finding 'INFO' 'Agents' "Security/backup/auditing agent processes running: $($agents -join ', '). Check for a backup job or scan running during business hours, or a recent agent update." }

# Agent services with version and when their process last started. A security agent that
# restarted days after the last reboot has usually been updated or reconfigured.
$agentServices = Save-Csv '05_SecurityAgents.csv' {
    Get-CimInstance Win32_Service | Where-Object {
        $_.State -eq 'Running' -and ("$($_.Name) $($_.DisplayName) $($_.PathName)" -match $agentPattern)
    } | ForEach-Object {
        $svc  = $_
        $proc = Get-Process -Id $svc.ProcessId -ErrorAction SilentlyContinue
        $exe  = $null
        if ($svc.PathName -match '^\s*"([^"]+)"') { $exe = $Matches[1] }
        elseif ($svc.PathName) { $exe = ($svc.PathName -split '\s+')[0] }
        $item = $(if ($exe) { Get-Item -LiteralPath $exe -ErrorAction SilentlyContinue })
        [pscustomobject]@{
            Service      = $svc.Name
            DisplayName  = $svc.DisplayName
            Company      = $(if ($item) { $item.VersionInfo.CompanyName })
            FileVersion  = $(if ($item) { $item.VersionInfo.FileVersion })
            ProcessStart = $(if ($proc) { $proc.StartTime })
            Executable   = $exe
        }
    } | Sort-Object Company, Service
}
$bootPlusHour = $os.LastBootUpTime.AddHours(1)
$restarted = @($agentServices | Where-Object { $_.ProcessStart -and ([datetime]$_.ProcessStart) -gt $bootPlusHour -and ([datetime]$_.ProcessStart) -ge $cutoff })
if ($restarted.Count -gt 0) {
    $list = ($restarted | Sort-Object ProcessStart | ForEach-Object { "$($_.DisplayName) $($_.FileVersion) at $(([datetime]$_.ProcessStart).ToString('yyyy-MM-dd HH:mm'))" }) -join '; '
    Add-Finding 'WARN' 'Agents' "Security/backup agent services started after the last boot (usually an update or reconfiguration): $list. Compare with when the slowness started."
}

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
if ($cores -gt 1) {
    $upNames = @($nics | Where-Object { $_.Status -eq 'Up' } | ForEach-Object { $_.Name })
    foreach ($r in @(Get-NetAdapterRss -ErrorAction SilentlyContinue | Where-Object { $upNames -contains $_.Name })) {
        if (-not $r.Enabled) {
            Add-Finding 'WARN' 'Network' "Receive Side Scaling is disabled on adapter '$($r.Name)', so all incoming network processing runs on one of the $cores CPUs. On a busy file server enable it (Enable-NetAdapterRss) in a maintenance window."
        }
    }
}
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
$maxEventsPerLog = 50000
$cappedLogs = New-Object System.Collections.Generic.List[string]
$allEvents  = New-Object System.Collections.Generic.List[object]   # every event read, for the raw export and timeline
$logsRead   = New-Object System.Collections.Generic.List[object]
function Get-EventSummary([string]$LogName, [int[]]$Levels) {
    $info = Get-WinEvent -ListLog $LogName -ErrorAction SilentlyContinue
    if (-not $info) {
        $logsRead.Add([pscustomobject]@{ Log = $LogName; Exists = $false; Enabled = $null; Levels = ($Levels -join ','); EventsRead = 0; Capped = $false; RecordCount = $null; MaxSizeMB = $null })
        return
    }
    $filter = @{ LogName = $LogName; StartTime = $since }
    if ($Levels) { $filter.Level = $Levels }
    # Get-WinEvent returns newest first. If the cap is reached, the oldest events in the window are
    # missing, so FirstSeen is only the oldest event read, not when the problem started.
    $ev = @(Get-WinEvent -FilterHashtable $filter -MaxEvents $maxEventsPerLog -ErrorAction SilentlyContinue)
    $capped = $ev.Count -ge $maxEventsPerLog
    if ($capped) { $cappedLogs.Add($LogName) }
    $logsRead.Add([pscustomobject]@{ Log = $LogName; Exists = $true; Enabled = $info.IsEnabled; Levels = ($Levels -join ','); EventsRead = $ev.Count; Capped = $capped; RecordCount = $info.RecordCount; MaxSizeMB = [math]::Round($info.MaximumSizeInBytes / 1MB) })
    foreach ($x in $ev) { $allEvents.Add($x) }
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
            LogCapped     = $capped
            SampleMessage = $msg
        }
    }
}

# SMB server events that name a user, share and client: break them down so one noisy service
# account or client stands out, instead of keeping a single sample message.
#   551  SMB session authentication failure      1006 share denied access (share permissions)
#   1016 durable/resilient handle reopen failed  1020 file system answered slowly
function Get-SmbEventBreakdown([string]$LogName, [int[]]$Ids) {
    $ev = @(Get-WinEvent -FilterHashtable @{ LogName = $LogName; Id = $Ids; StartTime = $since } -MaxEvents $maxEventsPerLog -ErrorAction SilentlyContinue)
    $capped = $ev.Count -ge $maxEventsPerLog
    $parsed = foreach ($e in $ev) {
        $data = @{}
        try {
            $x = [xml]$e.ToXml()
            foreach ($d in @($x.Event.EventData.Data)) { if ($d.Name) { $data[$d.Name] = [string]$d.'#text' } }
        } catch { }
        $msg = [string]$e.Message
        $pick = {
            param([string[]]$Keys, [string]$Label)
            foreach ($k in $Keys) { if ($data[$k]) { return $data[$k] } }
            if ($msg -match ($Label + ':[ \t]*([^\r\n]*)')) { return $Matches[1].Trim() }
            return ''
        }
        [pscustomobject]@{
            EventId = $e.Id
            Time    = $e.TimeCreated
            User    = & $pick @('UserName', 'User') 'User Name'
            Share   = & $pick @('ShareName', 'Share') 'Share Name'
            Client  = & $pick @('ClientName', 'ClientAddress') 'Client Name'
        }
    }
    @($parsed) | Group-Object EventId, User, Share, Client | ForEach-Object {
        $g = @($_.Group | Sort-Object Time)
        [pscustomobject]@{
            Log       = $LogName
            EventId   = $g[0].EventId
            User      = $g[0].User
            Share     = $g[0].Share
            Client    = $g[0].Client
            Count     = $_.Count
            FirstSeen = $g[0].Time
            LastSeen  = $g[-1].Time
            LogCapped = $capped
        }
    }
}
# Critical, error and warning events from every log that bears on a slow file server. Logs that
# do not exist on this server are skipped and listed in 10_EventLogsRead.csv.
$eventLogs = @(
    'System', 'Application',
    # SMB server and client
    'Microsoft-Windows-SMBServer/Operational', 'Microsoft-Windows-SMBServer/Connectivity', 'Microsoft-Windows-SMBServer/Security',
    'Microsoft-Windows-SMBServer/Audit', 'Microsoft-Windows-SMBClient/Operational', 'Microsoft-Windows-SMBClient/Connectivity',
    'Microsoft-Windows-SMBClient/Security',
    # storage, file system, snapshots
    'Microsoft-Windows-Storage-Storport/Operational', 'Microsoft-Windows-Storage-ClassPnP/Operational', 'Microsoft-Windows-Ntfs/Operational',
    'Microsoft-Windows-Kernel-PnP/Configuration', 'Microsoft-Windows-VolumeSnapshot-Driver/Operational',
    'Microsoft-Windows-Resource-Exhaustion-Detector/Operational',
    # DFS
    'DFS Replication', 'Microsoft-Windows-DFSN-Server/Operational', 'Microsoft-Windows-DFSN-Server/Admin',
    # security software and backup
    'Microsoft-Windows-Windows Defender/Operational', 'Microsoft-Windows-Backup', 'Veeam Backup', 'Veeam Agent',
    # scheduled work, policy, time
    'Microsoft-Windows-TaskScheduler/Operational', 'Microsoft-Windows-GroupPolicy/Operational', 'Microsoft-Windows-Time-Service/Operational'
)
$eventSummary = @()
foreach ($log in $eventLogs) { $eventSummary += Get-EventSummary $log @(1, 2, 3) }
$eventSummary = @($eventSummary | Where-Object { $_ } | Sort-Object Count -Descending)
$eventSummary | Export-Csv (Join-Path $OutDir '10_EventSummary.csv') -NoTypeInformation -Encoding UTF8
$logsRead | Export-Csv (Join-Path $OutDir '10_EventLogsRead.csv') -NoTypeInformation -Encoding UTF8
foreach ($l in @($logsRead | Where-Object { $_.Exists -and $_.Enabled -eq $false })) {
    if ($l.Log -match 'SMBServer|SMBClient|Storport|Ntfs') { Add-Finding 'INFO' 'Events' "Event log $($l.Log) exists but is disabled, so it recorded nothing." }
}

# --- raw export of every event read (CSV for filtering, plus .evtx per log for Event Viewer)
if (-not $NoEventExport) {
    $allEvents | Sort-Object TimeCreated | ForEach-Object {
        $m = ([string]$_.Message) -replace '\s+', ' '
        [pscustomobject]@{
            Time     = $_.TimeCreated
            Log      = $_.LogName
            Provider = $_.ProviderName
            EventId  = $_.Id
            Level    = $_.LevelDisplayName
            Message  = $(if ($m.Length -gt 2000) { $m.Substring(0, 2000) } else { $m })
        }
    } | Export-Csv (Join-Path $OutDir '10_EventsRaw.csv') -NoTypeInformation -Encoding UTF8

    $evtxDir = Join-Path $OutDir '10_Evtx'
    New-Item -ItemType Directory -Path $evtxDir -Force | Out-Null
    $windowMs = [int64]$EventHours * 3600000
    $xpath = "*[System[(Level=1 or Level=2 or Level=3) and TimeCreated[timediff(@SystemTime) <= $windowMs]]]"
    foreach ($l in @($logsRead | Where-Object { $_.EventsRead -gt 0 })) {
        $file = Join-Path $evtxDir (($l.Log -replace '[\\/:*?"<>| ]', '_') + '.evtx')
        wevtutil epl "$($l.Log)" "$file" "/q:$xpath" 2>&1 | Out-Null
    }
}

# --- hour-by-hour timeline of critical/error/warning events per source
$timeline = @($allEvents | Group-Object { $_.TimeCreated.ToString('yyyy-MM-dd HH:00') }, LogName, ProviderName, Id, LevelDisplayName | ForEach-Object {
    $f = $_.Group[0]
    [pscustomobject]@{ Hour = $f.TimeCreated.ToString('yyyy-MM-dd HH:00'); Log = $f.LogName; Provider = $f.ProviderName; EventId = $f.Id; Level = $f.LevelDisplayName; Count = $_.Count }
} | Sort-Object Hour, Log, Provider, EventId)
$timeline | Export-Csv (Join-Path $OutDir '10_EventTimeline.csv') -NoTypeInformation -Encoding UTF8
$hourTotals = @($allEvents | Group-Object { $_.TimeCreated.ToString('yyyy-MM-dd HH:00') } | ForEach-Object {
    [pscustomobject]@{ Hour = $_.Name; Count = $_.Count }
} | Sort-Object Hour)

# Spikes: an hour where one source logged at least 50 events and at least 5 times its usual hourly count.
foreach ($src in ($timeline | Group-Object Log, Provider, EventId)) {
    $counts = @($src.Group | ForEach-Object { $_.Count } | Sort-Object)
    $median = $counts[[int][math]::Floor(($counts.Count - 1) / 2)]
    $peak   = $src.Group | Sort-Object Count -Descending | Select-Object -First 1
    if ($peak.Count -ge 50 -and $counts.Count -ge 3 -and $peak.Count -ge 5 * [math]::Max(1, $median)) {
        Add-Finding 'INFO' 'Events: spike' "$($peak.Provider) $($peak.EventId) ($($peak.Log)) spiked to $($peak.Count) in the hour from $($peak.Hour) (usual $median per hour with events). See 10_EventTimeline.csv."
    }
}

foreach ($l in ($cappedLogs | Select-Object -Unique)) {
    Add-Finding 'INFO' 'Events' "Log $l returned the maximum $maxEventsPerLog events for the last $EventHours h, so its FirstSeen times are the oldest event read, not when the events started."
}

# Events that only began partway through the window often mark the change that caused the problem.
foreach ($e in $eventSummary) {
    if (-not $e.LogCapped -and $e.Count -ge 50 -and ([datetime]$e.FirstSeen) -gt $since.AddHours(2)) {
        Add-Finding 'INFO' 'Events: onset' "$($e.Provider) $($e.EventId) ($($e.Log)) began at $(([datetime]$e.FirstSeen).ToString('yyyy-MM-dd HH:mm')) and has occurred $($e.Count) times since. Check what changed at that time."
    }
}

$smbBreakdown = @()
$smbBreakdown += Get-SmbEventBreakdown 'Microsoft-Windows-SMBServer/Security' @(551, 1006)
$smbBreakdown += Get-SmbEventBreakdown 'Microsoft-Windows-SMBServer/Operational' @(1016, 1020)
$smbBreakdown = @($smbBreakdown | Where-Object { $_ } | Sort-Object Count -Descending)
if ($smbBreakdown.Count -gt 0) {
    $smbBreakdown | Export-Csv (Join-Path $OutDir '10_SmbEventBreakdown.csv') -NoTypeInformation -Encoding UTF8
}
$smbEventNames = @{ 551 = 'SMB logon failure'; 1006 = 'share access denied'; 1016 = 'handle reopen failed'; 1020 = 'slow file system under SMB' }
foreach ($grp in ($smbBreakdown | Group-Object EventId)) {
    $total = ($grp.Group | Measure-Object Count -Sum).Sum
    $top   = @($grp.Group | Sort-Object Count -Descending | Select-Object -First 3 | ForEach-Object {
        $who = @($_.User, $_.Share, $_.Client | Where-Object { $_ }) -join ' / '
        if (-not $who) { $who = '(no user, share or client recorded)' }
        "$who x$($_.Count) (from $(([datetime]$_.FirstSeen).ToString('MM-dd HH:mm')))"
    }) -join '; '
    $sev = $(if ((@(551, 1006) -contains [int]$grp.Name) -and $total -ge 100) { 'WARN' } else { 'INFO' })
    Add-Finding $sev 'Events: SMB detail' "Event $($grp.Name) ($($smbEventNames[[int]$grp.Name])) x$total in $($grp.Count) user/share/client combinations. Top: $top. See 10_SmbEventBreakdown.csv."
}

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

# ================================================================ 9a. Security log summary
# Only counts and the accounts and sources involved; the Security log itself is not exported.
#   4625 failed logon   4740 account locked out   4771 Kerberos pre-authentication failed
#   4776 NTLM credential validation (failures only)   1102 Security log cleared
Write-Step 'Security log summary'
$secNames = @{ 4625 = 'failed logon'; 4740 = 'account locked out'; 4771 = 'Kerberos pre-auth failed'; 4776 = 'NTLM validation failed'; 1102 = 'Security log cleared' }
$secEvents = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625, 4740, 4771, 4776, 1102; StartTime = $since } -MaxEvents $maxEventsPerLog -ErrorAction SilentlyContinue)
$secCapped = $secEvents.Count -ge $maxEventsPerLog
$secParsed = foreach ($e in $secEvents) {
    $d = @{}
    try { foreach ($n in @(([xml]$e.ToXml()).Event.EventData.Data)) { if ($n.Name) { $d[$n.Name] = [string]$n.'#text' } } } catch { }
    $status = "$($d['Status'])"
    if ($d['SubStatus'] -and $d['SubStatus'] -ne '0x0') { $status = "$status/$($d['SubStatus'])" }
    if ($e.Id -eq 4776) { $status = "$($d['Status'])"; if ($status -eq '0x0') { continue } }
    $source = $(switch ($e.Id) {
        4740    { $d['TargetDomainName'] }                       # caller computer for lockouts
        4776    { $d['Workstation'] }
        default { @($d['IpAddress'], $d['WorkstationName']) | Where-Object { $_ -and $_ -ne '-' } | Select-Object -First 1 }
    })
    [pscustomobject]@{
        EventId   = $e.Id
        Time      = $e.TimeCreated
        Account   = $(if ($e.Id -eq 1102) { $d['SubjectUserName'] } elseif ($d['TargetDomainName'] -and $e.Id -eq 4625) { "$($d['TargetDomainName'])\$($d['TargetUserName'])" } else { $d['TargetUserName'] })
        Source    = "$source"
        LogonType = $d['LogonType']
        Status    = $status
    }
}
$secSummary = @(@($secParsed) | Group-Object EventId, Account, Source, LogonType, Status | ForEach-Object {
    $g = @($_.Group | Sort-Object Time)
    [pscustomobject]@{
        EventId   = $g[0].EventId
        Meaning   = $secNames[[int]$g[0].EventId]
        Account   = $g[0].Account
        Source    = $g[0].Source
        LogonType = $g[0].LogonType
        Status    = $g[0].Status
        Count     = $_.Count
        FirstSeen = $g[0].Time
        LastSeen  = $g[-1].Time
        LogCapped = $secCapped
    }
} | Sort-Object Count -Descending)
if ($secSummary.Count -gt 0) { $secSummary | Export-Csv (Join-Path $OutDir '10_SecuritySummary.csv') -NoTypeInformation -Encoding UTF8 }
else { "No failed logons, lockouts or log clearing in the last $EventHours h (or the Security log could not be read)." | Out-File (Join-Path $OutDir '10_SecuritySummary.csv') -Encoding UTF8 }
foreach ($grp in ($secSummary | Group-Object EventId)) {
    $id    = [int]$grp.Name
    $total = ($grp.Group | Measure-Object Count -Sum).Sum
    $top   = @($grp.Group | Select-Object -First 3 | ForEach-Object {
        $who = @($_.Account, $_.Source | Where-Object { $_ }) -join ' from '
        "$who x$($_.Count)$(if ($_.Status) { " ($($_.Status))" })"
    }) -join '; '
    $sev = $(if ((@(4740, 1102) -contains $id) -or ((@(4625, 4771, 4776) -contains $id) -and $total -ge 100)) { 'WARN' } else { 'INFO' })
    Add-Finding $sev 'Events: security' "Security $id ($($secNames[$id])) x$total$(if ($secCapped) { ' (log read capped)' }). Top: $top. See 10_SecuritySummary.csv."
}

# ================================================================ 9b. File Server Resource Manager
# Events name volumes by GUID (\\?\Volume{...}\); keep a map so they can be tied to drive letters.
$volumeIds = Save-Csv '03_VolumeIds.csv' {
    Get-Volume | Where-Object { $_.UniqueId } | Select-Object DriveLetter, FileSystemLabel, FileSystem,
        @{n='SizeGB';e={[math]::Round($_.Size/1GB,1)}}, UniqueId
}
function Resolve-VolumeGuid([string]$Text) {
    $out = @()
    foreach ($m in [regex]::Matches($Text, '\{([0-9a-fA-F-]{36})\}')) {
        $guid = $m.Groups[1].Value
        $v = $volumeIds | Where-Object { $_.UniqueId -like "*$guid*" } | Select-Object -First 1
        if ($v) { $out += $(if ($v.DriveLetter) { "$($v.DriveLetter): ($($v.FileSystemLabel))" } else { "volume $guid ($($v.FileSystemLabel), no drive letter)" }) }
    }
    ($out | Select-Object -Unique) -join ', '
}

if (Get-Command Get-FsrmClassificationRule -ErrorAction SilentlyContinue) {
    Write-Step 'File Server Resource Manager'
    $fsrm = [ordered]@{
        ClassificationRules = @(Get-FsrmClassificationRule -ErrorAction SilentlyContinue)
        FileManagementJobs  = @(Get-FsrmFileManagementJob -ErrorAction SilentlyContinue)
        Quotas              = @(Get-FsrmQuota -ErrorAction SilentlyContinue)
        AutoQuotas          = @(Get-FsrmAutoQuota -ErrorAction SilentlyContinue)
        FileScreens         = @(Get-FsrmFileScreen -ErrorAction SilentlyContinue)
    }
    Save-Text '07_Fsrm.txt' {
        foreach ($k in $fsrm.Keys) { "{0,-20} {1}" -f $k, $fsrm[$k].Count }
        ''
        'Classification rules:'
        $fsrm.ClassificationRules | Select-Object Name, Disabled, Namespace, ClassificationMechanism, Property, ReevaluateProperty | Format-Table -AutoSize
        'File management jobs:'
        $fsrm.FileManagementJobs | Select-Object Name, Disabled, Namespace, Continuous, @{n='Schedule';e={$_.Schedule.Time}}, LastRun, RunningStatus | Format-Table -AutoSize
        'Classification schedule and settings:'
        Get-FsrmClassification -ErrorAction SilentlyContinue | Format-List *
        Get-FsrmSetting -ErrorAction SilentlyContinue | Select-Object ReportLocationIncident, ReportLocationScheduled, ReportLocationOnDemand | Format-List
    }

    # SRMSVC warnings and errors (the event summary keeps only Application errors, not warnings).
    $srmEvents = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'SRMSVC'; Level = 1, 2, 3; StartTime = $since } -MaxEvents $maxEventsPerLog -ErrorAction SilentlyContinue)
    $srmSummary = @($srmEvents | Group-Object Id | ForEach-Object {
        $g    = @($_.Group | Sort-Object TimeCreated)
        $msg  = ([string]$g[-1].Message) -replace '\s+', ' '
        $vols = (@($g | ForEach-Object { Resolve-VolumeGuid ([string]$_.Message) } | Where-Object { $_ }) | Select-Object -Unique) -join ', '
        [pscustomobject]@{
            EventId       = $g[0].Id
            Level         = $g[-1].LevelDisplayName
            Count         = $_.Count
            FirstSeen     = $g[0].TimeCreated
            LastSeen      = $g[-1].TimeCreated
            Volumes       = $vols
            SampleMessage = $(if ($msg.Length -gt 300) { $msg.Substring(0, 300) } else { $msg })
        }
    } | Sort-Object Count -Descending)
    if ($srmSummary.Count -gt 0) { $srmSummary | Export-Csv (Join-Path $OutDir '10_FsrmEvents.csv') -NoTypeInformation -Encoding UTF8 }

    $classInUse = @($fsrm.ClassificationRules | Where-Object { -not $_.Disabled }).Count + @($fsrm.FileManagementJobs | Where-Object { -not $_.Disabled }).Count
    foreach ($s in $srmSummary) {
        $where = $(if ($s.Volumes) { " on $($s.Volumes)" } else { '' })
        $text  = "SRMSVC $($s.EventId) ($($s.Level)) x$($s.Count)$where, first $(([datetime]$s.FirstSeen).ToString('yyyy-MM-dd HH:mm')), last $(([datetime]$s.LastSeen).ToString('yyyy-MM-dd HH:mm'))."
        if ($s.EventId -eq 8228) {
            $text += ' FSRM could not open its change-tracking file under System Volume Information\SRM (locked by another program, usually antivirus or backup, or SYSTEM lacks access).'
            if ($classInUse -gt 0) { $text += " Classification rules or file management jobs are in use ($classInUse enabled), so check that antivirus excludes System Volume Information\SRM." }
            else                   { $text += ' No classification rules or file management jobs are enabled, so this is usually harmless.' }
        }
        $sev = $(if ($s.Level -match 'Error|Critical' -or ($s.EventId -eq 8228 -and $classInUse -gt 0 -and $s.Count -ge 10)) { 'WARN' } else { 'INFO' })
        Add-Finding $sev 'FSRM' $text
    }

    # FSRM's own filter drivers sit in the I/O path only when screens or quotas are attached to a volume.
    $fsrmFilters = @($fltRows | Where-Object { $_.Filter -in 'Datascrn', 'Quota' } | ForEach-Object { "$($_.Filter) $($_.Instances) instance(s)" }) -join ', '
    Add-Finding 'INFO' 'FSRM' ("FSRM configuration: $($fsrm.ClassificationRules.Count) classification rules, $($fsrm.FileManagementJobs.Count) file management jobs, " +
        "$($fsrm.Quotas.Count) quotas, $($fsrm.AutoQuotas.Count) auto-quotas, $($fsrm.FileScreens.Count) file screens. Filter drivers: $(if ($fsrmFilters) { $fsrmFilters } else { 'not loaded' }). See 07_Fsrm.txt.")
    $runningJobs = @($fsrm.FileManagementJobs | Where-Object { "$($_.RunningStatus)" -match 'Running' })
    if ($runningJobs.Count -gt 0) { Add-Finding 'WARN' 'FSRM' "File management job(s) running now: $(($runningJobs.Name) -join ', '). They walk the whole namespace and add I/O." }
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
    @(Get-Stat '\physicaldisk(*)\avg. disk sec/*') |
        Where-Object { $_.Instance -ne '_total' } |
        ForEach-Object { "{0,-55} {1,10} ms / {2,-10} ms" -f "$($_.Counter) [$($_.Instance)]", [math]::Round($_.Avg*1000,1), [math]::Round($_.Max*1000,1) }
    ''
    'SMB SHARE LATENCY (ms; shares with activity; reads and writes separately)'
    '-----------------------------------------------------------------'
    $shareLatency | Where-Object { $_.RequestMaxMs -gt 0 -or $_.DataKBps -gt 0 } | Sort-Object RequestAvgMs -Descending |
        Select-Object Share, ReadAvgMs, ReadMaxMs, ReadSamplesOver1s, WriteAvgMs, WriteMaxMs, PendingAvg, DataKBps |
        Format-Table -AutoSize | Out-String -Width 200
    "BUSIEST HOURS FOR CRITICAL/ERROR/WARNING EVENTS (last $EventHours h; full detail in 10_EventTimeline.csv)"
    '-----------------------------------------------------------------'
    $hourTotals | Sort-Object Count -Descending | Select-Object -First 8 | ForEach-Object {
        $h = $_.Hour
        $topSrc = @($timeline | Where-Object { $_.Hour -eq $h } | Sort-Object Count -Descending | Select-Object -First 3 |
            ForEach-Object { "$($_.Provider) $($_.EventId) x$($_.Count)" }) -join ', '
        "{0}  {1,6}  {2}" -f $h, $_.Count, $topSrc
    }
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
    '- Slow SMB reads, fast SMB writes, fast disk      -> on-access scanning on the read path, or slow/lossy links back to the clients.'
    '                                                     Compare a local-subnet client with a remote one, and run with -FilterTrace.'
    '- Both latencies fine but users still slow        -> network path or the clients (retransmits, NIC errors, link speed, VPN/ZPA/SD-WAN path), or DNS/auth.'
    '- Run it again during a "good" period to get a baseline to compare against.'
} | Out-File -FilePath $summaryPath -Encoding UTF8 -Width 300

Stop-Transcript | Out-Null
$zip = "$OutDir.zip"
Compress-Archive -Path (Join-Path $OutDir '*') -DestinationPath $zip -Force

Write-Host ''
Get-Content $summaryPath | Select-Object -First 40
Write-Host ''
Write-Host 'Done.' -ForegroundColor Green
Write-Host "Summary: $summaryPath"
Write-Host "Zip:     $zip"
Write-Host ''
Write-Host "Please send $zip to your Informanix contact through your agreed secure channel." -ForegroundColor Yellow
Write-Host 'It contains server, user and client computer names, share paths and event log text from this server.' -ForegroundColor Gray
