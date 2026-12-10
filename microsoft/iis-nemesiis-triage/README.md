# IIS NemesIIS triage (CVE-2026-142748 and CVE-2026-105519)

`Check-NemesIIS.ps1` checks one Windows IIS server for two separate, actively
exploited flaws and answers three questions:

1. **Is this server vulnerable now to NemesIIS (CVE-2026-142748)?**
2. **Is this server vulnerable now to the IIS flaw CVE-2026-105519?**
3. **Is there evidence it was exploited?**

| Flaw | What it is | Fixed by |
| --- | --- | --- |
| NemesIIS, CVE-2026-142748 | Pre-authentication remote code execution in classic ASP.NET on .NET Framework. ASP.NET Core and .NET 5 or later are not affected. | December 8, 2026 .NET Framework updates |
| CVE-2026-105519 | IIS path-equivalence flaw that lets an unauthenticated attacker bypass application access restrictions. Per CISA, exploitation requires an application that uses ASP.NET Forms authentication with configuration-based access restrictions. | December 10, 2026 out-of-band Windows updates |

Each update fixes only its own flaw, so a server needs both. A patched server can
still have been compromised before it was patched, and an unpatched server may
never have been touched, so exposure and exploitation are reported separately.

The script only reads data. It changes nothing on the server and sends nothing
to Informanix automatically.

## Prerequisites

- Windows Server running IIS (or any Windows machine with IIS and ASP.NET).
- **Windows PowerShell 5.1**, run **as Administrator**. PowerShell 7 also runs it,
  but it loads the IIS module through a compatibility session, which can miss
  custom log folders. Without Administrator rights, the Security log, Sysmon and
  some folders are skipped and the script warns you.

## Run

Download the script to the server, open an elevated Windows PowerShell window in
its folder and run:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\Check-NemesIIS.ps1
```

| Option | Effect |
| --- | --- |
| `-Since '2026-12-01'` | Start of the hunt window (default `2026-12-08`, the patch release date) |
| `-OutputPath C:\IR` | Folder for the HTML and CSV reports (default: current folder) |
| `-NoLaunch` | Do not open the HTML report when finished (for RMM or other unattended runs) |

Run it on every IIS server, internet-facing servers first. On busy servers, run it
off-peak: it reads every IIS log since the start of the window and every file in
the web roots.

### Verify your download

Before running it, check that the script matches the published version:

```powershell
(Get-FileHash .\Check-NemesIIS.ps1 -Algorithm SHA256).Hash
```

Expected for this version: `3C4CF08F2EF11AF413A2DD3E17FCD41E39FBC590ACEA4ADA83319A8492D06351`

If the hash differs, do not run the file. Download it again from this repository.

## What it checks

**Part 1 - vulnerable now?**

| Area | Checks |
| --- | --- |
| IIS and ASP.NET | Whether W3SVC and the IIS ASP.NET role service (Web Server > Application Development > ASP.NET; `Web-Asp-Net45` / `Web-Asp-Net`) are installed. No IIS means not exposed; no ASP.NET role service means likely not exposed. The separate .NET Framework "ASP.NET 4.8" feature (`NET-Framework-45-ASPNET`), which Windows Server installs by default and which shows under Features in Server Manager, is reported for context but does not by itself let IIS run ASP.NET pages |
| Patch | Every `System.Web.dll` copy against the fixed builds; Windows Server 2012/2012 R2 (no fix listed); whether the server needs a restart |
| Fix timing (NemesIIS) | When the update was installed (Setup event log matched on the KB number, so any OS language works, or `Get-HotFix`) and the first restart after it, which is when the fix took effect |

| IIS update (CVE-2026-105519) | OS build (build.revision) against the fixed build of the December 10 out-of-band Windows update for that OS (table below). Server 2025 with hotpatch is checked for KB5143588. Windows Server 2012 / 2012 R2: no update listed |
| Forms authentication (CVE-2026-105519) | `<authentication mode="Forms">` in the .NET root `web.config` / `machine.config` and in every `web.config` under the IIS site and application folders (comments ignored). None found means CVE-2026-105519 is likely not exploitable on this server, but the update is still recommended |

**Part 2 - exploited?**

| Area | Checks |
| --- | --- |
| Exploit attempts (IIS and HTTPERR logs) | Published exploit request patterns: quote + `,1)` path breakout, Unicode line separator, injected VB code, WinSxS `aspnet_webadmin` traversal, `o_xxxxxx.txt` read-backs, very long padding paths. Each hit is compared to when the fix took effect: hits before then are High (may have succeeded), hits after are Medium (attempt only). If there are no IIS site (W3C) logs in the window, that is listed as a coverage gap even when HTTPERR logs exist |
| Files | `o_xxxxxx.txt` command output and `gp.exe` (GodPotato) in `C:\Windows\Temp`; new scripts/executables there; new or changed server-side files in web roots; new files in Temporary ASP.NET Files |
| Process history | `w3wp.exe` starting `cmd`, `whoami`, `certutil`, `vbc` and similar (Security event 4688 and Sysmon event 1, if enabled). High when the command line carries a published indicator or the child is a discovery tool (`whoami`, `hostname`, `ipconfig`, `net`, `certutil` and so on); Medium for shells with no indicator, which some apps start legitimately; Info for compiler runs |
| Live processes | Current children of `w3wp.exe` (same severity rules as process history); XMRig, GodPotato and NukeRAT names |
| Persistence | Scheduled tasks created/changed in the window (for built-in `\Microsoft\` tasks, which Windows Update rewrites, only new registrations or actions outside the Windows and Program Files folders count); new local accounts (4720); additions to Administrators / Remote Desktop Users (4732); non-Microsoft native IIS global modules (managed modules and handlers in `web.config` are not checked). These are Medium review items, because they also happen for legitimate reasons |
| Network | DNS cache and hosts file entries for the NukeRAT download host |

### Fixed builds

**NemesIIS:** the script treats the server as patched when every `System.Web.dll`
copy is at or above these builds and the server has been restarted since they
were installed:

| .NET Framework | Fixed build |
| --- | --- |
| 4.8.1 | 4.8.9366.0 (4.8.10011.0 on Windows 11 26H2) |
| 4.8 | 4.8.4813.0 |
| 4.6.2 to 4.7.2 | 4.7.4152.0 |
| 3.5 (2.0 runtime) | 2.0.50727.8990 (Server 2016), .9077 (Server 2019), .9192 (Server 2022 / 2025) |

**CVE-2026-105519:** the out-of-band updates are cumulative, so the server is
patched when its OS build is at or above the fixed build:

| OS | Update | Fixed OS build | Source |
| --- | --- | --- | --- |
| Windows Server 2025 | KB5143580 | 26100.34034 | Microsoft KB |
| Windows Server 2025 (hotpatch) | KB5143588 | 26100.33922 | Third-party reports; the script also requires the KB |
| Windows Server 2022 | KB5143584 | 20348.6019 | Microsoft KB |
| Windows Server 2019 / Windows 10 1809 | KB5143582 | 17763.9625 | CVE record |
| Windows Server 2016 / Windows 10 1607 | KB5143581 | 14393.9784 | Microsoft KB |
| Windows 10 21H2 / 22H2 | KB5143583 | 19044.7943 / 19045.7943 | Microsoft KB |
| Windows 11 24H2 | KB5143579 | 26100.10251 | CVE record |
| Windows 11 25H2 / 26H2 | KB5143579 | 26200.10251 / 26300.10251 | Third-party reports |
| Windows 11 26H1 | KB5143578 | 28000.3782 | Third-party reports |

A restart is needed for the new build to take effect (a hotpatch does not need
one).

## How to read the results

The HTML report opens automatically when the script finishes. It leads with the
three answers, each with a next step, then lists what the run could not check and
the details behind each answer.

| Answer 1: vulnerable to NemesIIS? | Meaning |
| --- | --- |
| VULNERABLE | Unpatched `System.Web.dll`, or Windows Server 2012 / 2012 R2 |
| VULNERABLE UNTIL RESTART | Fixed files are present but a restart is pending |
| NOT VULNERABLE | All copies at or above the fixed builds, no restart pending |
| NOT EXPOSED | IIS is not installed (patch .NET anyway) |
| LIKELY NOT EXPOSED | IIS is installed without the ASP.NET role service (`Web-Asp-Net45` / `Web-Asp-Net`). Public reporting implies it is required, but Microsoft has not confirmed it. Patch anyway. |
| UNKNOWN | Versions could not be read; check manually |

| Answer 2: vulnerable to CVE-2026-105519? | Meaning |
| --- | --- |
| VULNERABLE | OS build below the fixed build, and Forms authentication is in use or could not be checked |
| UNPATCHED - LIKELY NOT EXPLOITABLE | OS build below the fixed build, but no Forms authentication found. Install the update anyway |
| VERIFY | Server 2025 at the hotpatch build, but KB5143588 is not in the installed updates |
| NOT VULNERABLE | OS build at or above the fixed build |
| NOT EXPOSED / LIKELY NOT EXPOSED | IIS not installed / no ASP.NET role service. Install the update anyway |
| NO UPDATE LISTED | Windows Server 2012 / 2012 R2 |
| UNKNOWN | OS build not in the table; check manually |

| Answer 3: exploited? | Meaning |
| --- | --- |
| POSSIBLE COMPROMISE | Exploit-specific evidence on the host: `o_xxxxxx.txt` output files, GodPotato, `w3wp.exe` running discovery tools or commands with published indicators, miner/RAT processes, or the NukeRAT host in the DNS cache |
| TARGETED - NO HOST EVIDENCE FOUND | Exploit requests arrived while the server may have been vulnerable, but no exploit-specific evidence was found on the host. Any host review items are counted in the answer |
| NO STRONG INDICATORS - REVIEW ITEMS | Only medium items, such as changed web files or attempts after the fix |
| NO INDICATORS FOUND | Nothing in the window |

The "What this run could not check" box lists coverage gaps, such as process
auditing being off, no Sysmon, or missing logs. It also lists any part of the
script that hit an unexpected error (access denied, for example), so a failed
check never looks like a clean result. Each gap weakens answer 3.

The log patterns are the published NemesIIS request patterns. No log indicators
specific to CVE-2026-105519 had been published when this version was written; the
host checks (files, processes, accounts, tasks, modules, network) apply to both.

| Severity | Meaning |
| --- | --- |
| High | Investigate now: an unpatched build, an exploit request before the fix took effect, an exploit artifact or exploit-specific `w3wp.exe` activity. Not proof of compromise on its own. |
| Medium | Review against change, deployment and reboot records: new accounts, admin group changes, scheduled tasks, changed web files, shells under `w3wp.exe` with no indicator, unknown IIS modules. Recompiled pages after patching are normal. |
| Info / OK | Context and passed checks. |

No findings does not prove the server is clean: logging may be off, logs may have
rotated, or an attacker may have cleaned up. HTTP status codes in the logs do not
show whether an attempt succeeded.

If there are High findings, isolate the server and preserve logs, the
`o_xxxxxx.txt` files and memory before cleaning anything up. If compromise is
confirmed, rotate the application pool and service credentials and the ASP.NET
machine keys, including auto-generated ones. Microsoft warns that attackers may use
stolen machine keys to keep access after the security update is installed, so
patching alone does not remove them.

## Output and what to send back

The script prints findings to the screen and writes two files to the output
folder:

| File | Contents |
| --- | --- |
| `NemesIIS-Triage-<server>-<yyyyMMdd-HHmm>.html` | Readable report with the two answers; opens automatically through Explorer, so the browser does not run as Administrator. It is self-contained and needs no internet access. On Server Core with no browser, copy it to a workstation. |
| `NemesIIS-Triage-<server>-<yyyyMMdd-HHmm>.csv` | Every finding with its category (Exposure, Attempt, Host, Coverage, Verdict) and full evidence. Detail and Evidence values that start with `=`, `+`, `-`, `@`, a tab or a carriage return are prefixed with a single quote so Excel does not run them as formulas. |

Both files can contain log lines, command lines, file paths and the first lines of
any `o_xxxxxx.txt` file, which may include secrets an attacker searched for.
Review them and send both to your Informanix contact through your agreed secure
channel. Do not commit it to this public repository.

## Validation

The script parses without errors in PowerShell 7.4. Its log patterns (read in a
single pass) and the before/after-fix timing were tested against sample IIS log
lines. A full run with mocked Windows data produced both verdicts, the HTML report,
a formula-guarded CSV, the new severity rules and error coverage findings.

Live runs (2026-12-09) on Windows Server 2025 Standard Evaluation (26100.32230),
Windows PowerShell 5.1, elevated, December update not installed:

| Server state | Result |
| --- | --- |
| IIS without the ASP.NET role service | LIKELY NOT EXPOSED; all four `System.Web.dll` copies (4.8.9316.0) reported below the fixed build; 19 seconds; no script errors |
| ASP.NET role service just added, Windows servicing still busy | Feature query timed out after 2 minutes and was reported as a coverage gap; the IIS registry fallback found the role service; VULNERABLE |
| ASP.NET role service installed | VULNERABLE; NO INDICATORS FOUND; missing IIS site logs reported as a coverage gap; 6.5 seconds; HTML report opened automatically |

Not yet run live after patching (VULNERABLE UNTIL RESTART, NOT VULNERABLE), with
exploit artifacts present, or on Server 2016 / 2019 / 2022. The NemesIIS fixed
builds are from third-party summaries and have not been checked against
Microsoft's KB file information; the KB numbers match Microsoft's December 2026
.NET Framework release notes.

The CVE-2026-105519 checks (added 2026-12-10) have not been run live. They were
tested in PowerShell 7.4 with mocked OS builds for Server 2025 (regular, hotpatch
with and without KB5143588, December 8 build), Server 2022, Server 2019,
Windows 11 24H2 and Server 2012 R2, and with `web.config` files with and without
Forms authentication (including a commented-out one).

## References

- [Huntress: Exploitation of NemesIIS (CVE-2026-142748)](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet)
- [SOCRadar: NemesIIS fix table](https://socradar.io/blog/nemesiis-iis-aspnet-rce-cve-2026-142748-patched/)
- [NemesIIS fixed builds by Windows version](https://nemesiis.org/)
- Microsoft Security Update Guide: CVE-2026-142748 (confirm KBs and builds here)
- [Microsoft: Customer guidance for the out-of-band IIS security update CVE-2026-105519](https://www.microsoft.com/en-us/msrc/blog/2026/12/customer-guidance-for-the-out-of-band-iis-security-update-cve-2026-105519)
- [Microsoft KB5143580 (Windows Server 2025)](https://support.microsoft.com/en-us/servicing/os/windows-server/2026/12/kb5143580-windows-server-2025-security-update)
- [Microsoft KB5143584 (Windows Server 2022)](https://support.microsoft.com/en-us/servicing/os/windows-server/2026/12/kb5143584-windows-server-2022-security-update)
- [BleepingComputer: Microsoft releases emergency patch for new IIS zero-day](https://www.bleepingcomputer.com/news/security/microsoft-releases-emergency-patch-for-new-iis-zero-day-exploited-in-attacks/)
- Microsoft Security Update Guide: CVE-2026-105519

MIT. See the repository [LICENSE](../../LICENSE).
