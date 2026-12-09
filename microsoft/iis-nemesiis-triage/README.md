# IIS NemesIIS triage (CVE-2026-142748)

`Check-NemesIIS.ps1` checks one Windows IIS server for exposure to NemesIIS
(CVE-2026-142748) and for signs that it was exploited. NemesIIS is a
pre-authentication remote code execution flaw in classic ASP.NET on .NET
Framework, fixed in Microsoft's December 8, 2026 .NET Framework updates.
ASP.NET Core and .NET 5 or later are not affected.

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
| `-OutputPath C:\IR` | Folder for the CSV report (default: current folder) |

Run it on every IIS server, internet-facing servers first.

## What it checks

| Area | Checks |
| --- | --- |
| Patch | Every `System.Web.dll` copy against the fixed builds; Windows Server 2012/2012 R2 (no fix listed); whether the server needs a restart; expected KBs in `Get-HotFix` (information only, since .NET updates are often missing there) |
| IIS and HTTPERR logs | Published exploit request patterns: quote + `,1)` path breakout, Unicode line separator, injected VB code, WinSxS `aspnet_webadmin` traversal, `o_xxxxxx.txt` read-backs, very long padding paths |
| Files | `o_xxxxxx.txt` command output and `gp.exe` (GodPotato) in `C:\Windows\Temp`; new scripts/executables there; new or changed server-side files in web roots; new files in Temporary ASP.NET Files |
| Process history | `w3wp.exe` starting `cmd`, `whoami`, `certutil`, `vbc` and similar (Security event 4688 and Sysmon event 1, if enabled) |
| Live processes | Current children of `w3wp.exe`; XMRig, GodPotato and NukeRAT names |
| Persistence | Scheduled tasks created/changed in the window; new local accounts (4720); additions to Administrators / Remote Desktop Users (4732); non-Microsoft IIS global modules |
| Network | DNS cache and hosts file entries for the NukeRAT download host |

### Fixed builds

The script treats the server as patched when every `System.Web.dll` copy is at
or above these builds and the server has been restarted since they were
installed:

| .NET Framework | Fixed build |
| --- | --- |
| 4.8.1 | 4.8.9366.0 (4.8.10011.0 on Windows 11 26H2) |
| 4.8 | 4.8.4813.0 |
| 4.6.2 to 4.7.2 | 4.7.4152.0 |
| 3.5 (2.0 runtime) | 2.0.50727.8990 (Server 2016), .9077 (Server 2019), .9192 (Server 2022 / 2025) |

## How to read the results

| Severity | Meaning |
| --- | --- |
| High | Investigate now: an unpatched build, an exploit request pattern, an exploit artifact or suspicious `w3wp.exe` activity. Not proof of compromise on its own. |
| Medium | Review against change, deployment and reboot records. Recompiled pages after patching are normal. |
| Info / OK | Context and passed checks. |

No findings does not prove the server is clean: logging may be off, logs may have
rotated, or an attacker may have cleaned up. HTTP status codes in the logs do not
show whether an attempt succeeded.

If there are High findings, isolate the server and preserve logs, the
`o_xxxxxx.txt` files and memory before cleaning anything up. If compromise is
confirmed, rotate the application pool and service credentials and regenerate
the ASP.NET machine keys.

## Output and what to send back

The script prints findings to the screen and writes
`NemesIIS-Triage-<server>-<yyyyMMdd-HHmm>.csv` to the output folder.

The CSV can contain log lines, command lines, file paths and the first lines of
any `o_xxxxxx.txt` file, which may include secrets an attacker searched for.
Review it and send it to your Informanix contact through your agreed secure
channel. Do not commit it to this public repository.

## Validation

The script parses without errors in PowerShell 7.4. Its log patterns were tested
against sample IIS log lines, and its evidence handling was tested offline. It
has not yet been run on a live Windows IIS server from this repository.

## References

- [Huntress: Exploitation of NemesIIS (CVE-2026-142748)](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet)
- [SOCRadar: NemesIIS fix table](https://socradar.io/blog/nemesiis-iis-aspnet-rce-cve-2026-142748-patched/)
- [NemesIIS fixed builds by Windows version](https://nemesiis.org/)
- Microsoft Security Update Guide: CVE-2026-142748 (confirm KBs and builds here)

MIT. See the repository [LICENSE](../../LICENSE).
