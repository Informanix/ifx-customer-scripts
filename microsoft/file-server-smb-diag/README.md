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
- About 5 minutes. Run it **while users are seeing the slowness**: the counters
  describe the server only during the sampling window.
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
| `-NoLaunch` | Do not open the HTML report when finished (for RMM or other unattended runs) |

If you can, run it a second time when the server is behaving normally. The
difference between the two runs is often the quickest way to the cause.

## What it collects

| Area | Data |
| --- | --- |
| Performance counters | CPU (total, kernel, DPC/interrupt, clock throttling), processor queue, memory and paging, pool memory, per-disk latency, queue and idle time, NIC throughput, errors and discards, TCP retransmissions, per-share SMB latency and pending requests, SMB server resource shortages, per-process CPU and I/O |
| Platform | Hardware or hypervisor, CPU and memory, uptime, power plan, pending reboot |
| Recent changes | Updates and software installed in the last 30 days |
| Storage | Volume health and free space, physical disk health and reliability counters, shadow copy storage, running deduplication jobs |
| Filter drivers and agents | File-system filter drivers (AV, backup, DLP, auditing), Microsoft Defender scan state, running backup, security and auditing agents |
| Network | Adapter link speed, duplex, driver versions, error and discard counts, advanced properties, RSS, offload, TCP settings, NIC teaming |
| SMB | Server configuration (signing, encryption, SMB1), shares (encryption, caching, access-based enumeration), sessions and dialects, open files by client and by path, multichannel |
| Domain, DNS, time | Domain secure channel, DNS lookup time for the domain, domain controller located, time sync status |
| What is running | Running scheduled tasks, running services, processes by memory |
| Event logs | System, Application, SMBServer (Operational, Connectivity, Security), StorPort and NTFS operational logs, grouped by source and event ID |

## How to read the results

`Report.html` opens automatically when the script finishes. It is self-contained
and needs no internet access; on Server Core with no browser, copy it to a
workstation. It shows the flagged findings, a latency table for every disk and
share, charts of disk latency, SMB latency, CPU and network throughput over the
sampling window, top processes, volumes, network adapters, SMB configuration and
an event log summary. `Summary.txt` has the findings and key figures as plain text.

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
| Normal | Normal | The network path or the clients: retransmissions, NIC errors, link speed, VPN or SD-WAN path, DNS or authentication |

If the server is a virtual machine and everything inside it looks normal, check
the host as well: datastore latency, CPU ready time, memory ballooning and old
snapshots.

## Output and what to send back

The script creates `C:\Temp\FileServerDiag_<server>_<yyyyMMdd_HHmmss>\` and a zip
of the same name next to it.

| File | Contents |
| --- | --- |
| `Report.html` | Readable report with findings, latency tables and charts; opens automatically through Explorer, so the browser does not run as Administrator |
| `Summary.txt` | Flagged findings, key counters, top processes as plain text |
| `Findings.csv` | Every finding with severity and area |
| `01_` to `10_` files | Raw data for each area (system, changes, storage, filter drivers, network, SMB, domain, running processes, events) |
| `11_Counter*.csv`, `11_TopProcesses*.csv` | Counter summary, raw samples and top processes |
| `00_Transcript.txt` | Console output of the run |

The output contains server, user and client computer names, share paths, file
paths of open files and event log text. Review it and send the zip to your
Informanix contact through your agreed secure channel. Do not commit it to this
public repository.

## Validation

Written for and reviewed against Windows Server 2022 and Windows PowerShell 5.1.
It has not yet been run live, and its syntax has not been checked with a
PowerShell parser. If it stops with an error, send the console output and
`00_Transcript.txt` to your Informanix contact.

MIT. See the repository [LICENSE](../../LICENSE).
