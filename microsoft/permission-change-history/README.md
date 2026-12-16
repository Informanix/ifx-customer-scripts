# Folder and share permission change history

`Get-PermissionChangeHistory.ps1` collects every record a Windows file server
holds of folder and share permission changes in a period, with times, so you can
work out what changed, when, and (where auditing allows) who changed it.

Windows only records **who** changed a permission if auditing was set up before
the change. The script therefore checks every source that exists and reports what
each one shows:

| Section | Source | Shows |
| --- | --- | --- |
| 1 | Audit configuration: audit policy, folder auditing (SACL), Global Object Access Auditing, Security log size and age, log clears | Whether Windows was recording permission changes at all |
| 2 | Security log: 4670 / 4907 NTFS permission or auditing changes, 5142 / 5143 / 5144 share added, changed or deleted, optionally 4663 opens with change-permission or take-ownership rights | **Who**, when and what (before and after) |
| 3 | Share permissions now, and registry time stamps of the last share and share-permission change | Current share permissions and when any of them last changed |
| 4 | NTFS change journal (USN journal) | **When** and **what** folder, even with no auditing. Not who. Only as far back as the journal reaches |
| 5 | Shadow copies | Folder permissions in each snapshot compared with the next one and with now: **what** changed and between which two snapshots. Not who |
| 6 | Other tools | Points to installed file-auditing or EDR products that may name the account |

The script does not change permissions, settings or data. Apart from its output
folder, the only thing it creates is temporary directory links to the shadow
copies under `%SystemDrive%\PermAuditSnap_<time>`, which it removes at the end.
It sends nothing to Informanix automatically.

## Prerequisites

- Windows Server file server with NTFS volumes (tested target: Windows Server 2022).
  ReFS volumes are reported as not readable in section 4.
- **Windows PowerShell 5.1**, run **as Administrator** on the file server itself.
- The folders must be local paths with a drive letter (`D:\Shares\Finance`), not
  UNC paths.

## Run

Download the script to the file server, open an elevated Windows PowerShell
window in its folder and run:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\Get-PermissionChangeHistory.ps1 -Path 'D:\Shares\Finance' -Start '2026-03-02 08:00' -End '2026-03-02 17:00'
```

| Option | Effect |
| --- | --- |
| `-Path` | **Required.** One or more folders to investigate. Their drives are the volumes whose change journal is read |
| `-Start` / `-End` | Period of interest (default: the last 3 days up to now). Shadow-copy comparison starts from the last snapshot before `-Start` |
| `-Depth 1` | Folder levels compared in the shadow copies: 0 = the folder only, 1 = plus its subfolders, 2 = plus their subfolders (default 2, max 6) |
| `-Include4663` | Also read 4663 object-access events that used change-permission or take-ownership rights. Slow on a busy Security log |
| `-Max4663 500000` | Cap on 4663 events read (default 200,000). The summary says if the cap cut the period short |
| `-IncludeFileChanges` | Also export journal security changes on files, not only folders. Large on a busy server |
| `-BurstThreshold 100` | Minutes with at least this many security changes are listed as bursts (default 100) |
| `-SkipUsnJournal` / `-SkipShadowCopies` | Skip section 4 or 5 |
| `-OutputRoot D:\Diag` | Folder for the results (default `C:\Temp`) |

Run it as soon as possible after the change: the Security log, the change journal
and old shadow copies are all overwritten over time.

## How to read the results

Start with `Summary.txt`, which walks through sections 1 to 6.

- **Section 1** says whether the Security log can name anyone. If file permission
  auditing was not set up, section 2's NTFS results will be empty and the answer
  to "who" has to come from section 6 tools or from comparing the times in
  sections 4 and 5 with sign-in and admin activity.
- **Section 2** is the only section that names the account. 4670 events list the
  permissions before and after.
- **Section 4** lists each folder whose security changed in the period with its
  time. A burst of thousands of changes in one minute is usually one change on a
  parent folder being pushed down to everything below it; the busiest parent
  folders for that minute are listed.
- **Section 5** shows before and after permissions per folder.
  `EditedOnThisFolder = True` means someone changed that folder's own (explicit)
  permissions; `False` means it only changed through inheritance from above.

## Output and what to send back

The script creates `C:\Temp\PermAudit_<server>_<yyyyMMdd_HHmmss>\` and a zip of the
same name next to it.

| File | Contents |
| --- | --- |
| `Summary.txt` | Findings for every section |
| `01_*` | Audit policy, folder SACLs, Global Object Access Auditing, Security log clear events |
| `02_*` | Permission, auditing and share change events, and 4663 opens if requested |
| `03_SharePermissions_Now.csv` | Current share permissions |
| `04_Journal_<drive>_*` | Folder security changes, changes per minute, and all security changes if requested |
| `05_ShadowCopy_PermissionDiff.csv` | Folder permission differences between snapshots |
| `00_Transcript.txt` | Console output of the run |

The output contains user and group names, folder paths and permission entries.
Review it and send the zip to your Informanix contact through your agreed secure
channel. Do not commit it to this public repository.

## Validation

Reviewed for Windows Server 2022 and Windows PowerShell 5.1. The embedded C#
(change journal and registry readers) has not been compiled outside Windows, and
this version has not yet been run live. If it stops with an error, send the
console output and `00_Transcript.txt` to your Informanix contact.

MIT. See the repository [LICENSE](../../LICENSE).
