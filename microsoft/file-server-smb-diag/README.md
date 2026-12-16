# File server SMB slowness diagnostics

`Collect-FileServerDiag.ps1` gathers the data needed to find out why SMB file
shares on a Windows file server have become slow. It samples live performance
counters, then collects storage, network, SMB, security-software, event log and
recent-change information, and writes a summary of anything that looks wrong.

The script only reads data. It changes nothing on the server and sends nothing
to Informanix automatically.

## Prerequisites

- Windows Server 2022 file server. It also works on Server 2016, 2019 and 2025;
  counters or cmdlets that are missing on an older version are skipped.
- **Windows PowerShell 5.1**, run **as Administrator** on the file server itself.
- About 5 minutes (about 7 with `-FilterTrace`). Run it **while users are seeing
  the slowness**: the counters describe the server only during the sampling window.
- The script writes to `C:\Temp` by default and needs a little free space there
  (usually under 50 MB).

## Run

Download the script to the file server, open an elevated Windows PowerShell
window in its folder and run:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\Collect-FileServerDiag.ps1
```

| Option | Effect |
| --- | --- |
| `-SampleSeconds 300` | How long to sample performance counters (default 180) |
| `-SampleInterval 2` | Seconds between counter samples (default 2) |
| `-EventHours 168` | How far back to read the event logs (default 72) |
| `-ChangeDays 30` | How far back to look for updates and newly installed software (default 30) |
| `-OutputRoot D:\Diag` | Folder for the results (default `C:\Temp`) |
| `-FilterTrace` | Also record a short Windows Performance Recorder trace of file-system filter driver delays (off by default, see below) |
| `-FilterTraceSeconds 90` | How long to record that trace (default 60) |
| `-NoEventExport` | Skip the raw event export (`10_EventsRaw.csv` and `10_Evtx\`) to keep the zip small |

If you can, run it a second time when the server is behaving normally. The
difference between the two runs is often the quickest way to the cause.

## What it collects

| Area | Data |
| --- | --- |
| Performance counters | CPU (total, kernel, DPC/interrupt, clock throttling), processor queue, memory and paging, pool memory, per-disk latency, queue and idle time, NIC throughput, errors and discards (growth during sampling), TCP retransmissions, per-share SMB read and write latency, slow-read samples and pending requests, SMB server resource shortages, per-process CPU and I/O |
| Platform | Hardware or hypervisor, CPU and memory, uptime, power plan, pending reboot |
| Recent changes | Updates and software installed in the last 30 days |
| Storage | Volume health and free space, physical disk health and reliability counters, shadow copy storage, running deduplication jobs |
| Filter drivers and agents | File-system filter drivers with their vendor, driver version and file date; Microsoft Defender scan state; running backup, security and auditing agent services with version and when each last started |
| Network | Adapter link speed, duplex, driver versions, error and discard counts, advanced properties, RSS (flagged when disabled), offload, TCP settings, NIC teaming |
| SMB | Server configuration (signing, encryption, SMB1), shares (encryption, caching, access-based enumeration), sessions and dialects, open files by client and by path, multichannel |
| File Server Resource Manager | When FSRM is installed: classification rules, file management jobs (and whether one is running), quotas, auto-quotas and file screens; SRMSVC warnings and errors from the Application log with the affected volume's drive letter |
| Domain, DNS, time | Domain secure channel, DNS lookup time for the domain, domain controller located, time sync status |
| What is running | Running scheduled tasks, running services, processes by memory |
| Event logs | Critical, error and warning events from System, Application, SMB server and client, StorPort, ClassPnP, NTFS, Kernel-PnP, VSS, resource exhaustion, DFS Replication and Namespace, Microsoft Defender, Windows Server Backup, Veeam, Task Scheduler, Group Policy and time service logs (logs that don't exist are skipped). Grouped by source and event ID, with an hour-by-hour timeline, spikes and events that began partway through the window flagged, and a raw CSV and per-log .evtx export. SMB logon failures (551), share access denials (1006), handle reopen failures (1016) and slow file system events (1020) broken down by user, share and client |
| Security log | Summary only, not exported: failed logons (4625), lockouts (4740), Kerberos pre-authentication failures (4771), failed NTLM validation (4776) and log clearing (1102), counted by account, source address and status code |
| Filter trace (optional) | With `-FilterTrace`, a Windows Performance Recorder minifilter trace showing how long each filter driver adds to file operations |

## How to read the results

Open `Summary.txt` first. It lists flagged findings in three levels, followed by
the key latency figures and the top processes by CPU and I/O during sampling.

| Severity | Meaning |
| --- | --- |
| HIGH | Very likely part of the problem: disk or SMB latency over 50 ms, memory exhaustion, SMB server resource failures, unhealthy disks |
| WARN | Worth investigating: latency over 20 ms, saturated disks or NICs, packet errors, retransmissions, storage or network driver events, slow DNS |
| INFO | Context: recent updates or software, third-party filter drivers, VM platform, signing or encryption on, session and open-file counts |

The most useful comparison is SMB share latency against disk latency:

| SMB share latency | Disk latency | Look at |
| --- | --- | --- |
| High | High | Storage: the array, the VM host and datastore, a failing disk, or backup, shadow copy or dedup load |
| High | Normal | Between SMB and the disk: AV, backup or DLP filter drivers, CPU, SMB signing or encryption. SMBServer event 1020 points here too |
| High for reads only, writes fast | Normal | On-access scanning on the read path, or slow or lossy links back to the clients. The summary flags this pattern. Time the same file copy from a client on the server's subnet and from a remote site, and run again with `-FilterTrace` |
| Normal | Normal | The network path or the clients: retransmissions, NIC errors, link speed, VPN or SD-WAN path, DNS or authentication |

If the server is a virtual machine and everything inside it looks normal, check
the host as well: datastore latency, CPU ready time, memory ballooning and old
snapshots.

A few counters need care:

- **NIC errors and discards** are running totals since the adapter came up. The
  script flags them only when they grow during the sampling window.
- **Pending requests** on a share include change notifications held open by every
  Explorer window browsing it, so a busy share always shows some. Judge by latency.
- **Event counts** are read up to 50,000 events per log. If a log reaches that
  limit, its `FirstSeen` times are only the oldest event read, and the summary says
  so.

## Filter driver trace (-FilterTrace)

Antivirus, backup and DLP products put a filter driver in front of every file
operation. When SMB is slow but the disks are fast, this trace shows how much
time each filter driver adds.

```powershell
.\Collect-FileServerDiag.ps1 -FilterTrace
```

After the counter sampling, the script records a Windows Performance Recorder
(`wpr -start minifilter -filemode`) trace for 60 seconds and saves it as
`12_MinifilterTrace.etl`. It does nothing if `wpr.exe` is missing or another WPR
trace is already running, and it cancels the trace if the script is interrupted.

- The trace adds a little load while it runs, and the file can reach a few
  hundred MB on a busy server.
- The .etl contains the names of files opened during the trace.
- To read it, open it in Windows Performance Analyzer (part of the Windows ADK,
  installed on a workstation, not the server) and go to **Storage > Mini-Filter
  Delays**, grouped by filter name.

## Output and what to send back

The script creates `C:\Temp\FileServerDiag_<server>_<yyyyMMdd_HHmmss>\` and a zip
of the same name next to it.

| File | Contents |
| --- | --- |
| `Summary.txt` | Flagged findings, key counters, top processes |
| `Findings.csv` | Every finding with severity and area |
| `01_` to `10_` files | Raw data for each area (system, changes, storage, filter drivers, network, SMB, domain, running processes, events) |
| `05_FilterDriverVendors.csv`, `05_SecurityAgents.csv` | Filter drivers with vendor, version and file date; agent services with version and start time |
| `03_VolumeIds.csv` | Volume GUIDs mapped to drive letters, for events that name a volume by GUID |
| `07_Fsrm.txt`, `10_FsrmEvents.csv` | FSRM configuration, and SRMSVC warnings and errors with the affected volumes |
| `10_EventLogsRead.csv` | Each log read: whether it exists and is enabled, events read, and whether the 50,000 cap was hit |
| `10_EventTimeline.csv` | Critical, error and warning events per hour, by log, source and event ID |
| `10_EventsRaw.csv`, `10_Evtx\` | Every event read, as CSV and as .evtx per log (open in Event Viewer). Not written with `-NoEventExport` |
| `10_SecuritySummary.csv` | Failed logons, lockouts and log clearing by account, source and status |
| `10_SmbEventBreakdown.csv` | SMB events 551, 1006, 1016 and 1020 by user, share and client |
| `11_Counter*.csv`, `11_TopProcesses*.csv` | Counter summary, raw samples and top processes |
| `11_SmbShareLatency.csv` | Per-share read and write latency, slow-read samples, pending requests and throughput |
| `12_MinifilterTrace.etl` | Only with `-FilterTrace`: the minifilter trace |
| `00_Transcript.txt` | Console output of the run |

The output contains server, user and client computer names, share paths, file
paths of open files, event log text, and account names and source addresses
of failed logons. Review it and send the zip to your
Informanix contact through your agreed secure channel. Do not commit it to this
public repository.

## Validation

Written for and reviewed against Windows Server 2022 and Windows PowerShell 5.1.
The earlier version has been run on a Windows Server 2016 file server. This
version parses cleanly with the PowerShell 7.4 parser, and its counter logic was
checked against the counter data from that run, but it has not yet been run live
as a whole. If it stops with an error, send the console output and
`00_Transcript.txt` to your Informanix contact.

MIT. See the repository [LICENSE](../../LICENSE).
