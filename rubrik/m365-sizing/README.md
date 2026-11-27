# Microsoft 365 sizing for Rubrik

`Get-RubrikM365SizingInfo.ps1` reports how many mailboxes, OneDrive accounts and
SharePoint sites a Microsoft 365 tenant has and how much storage they use. It
produces an HTML report that Informanix uses to size Rubrik protection for
Microsoft 365.

The script only reads data. It makes no changes to the tenant.

This is a modified version of Rubrik's
[microsoft-365-sizing](https://github.com/rubrikinc/microsoft-365-sizing) script,
used under the MIT License.

## Prerequisites

- PowerShell 7 is recommended. Windows PowerShell 5.1 works with the browser
  sign-in and with app access, but not with device code sign-in for Exchange Online.
- PowerShell modules:

```powershell
Install-Module Microsoft.Graph.Reports, Microsoft.Graph.Groups, ExchangeOnlineManagement
```

  ExchangeOnlineManagement must be version 3.4.0 or later.

## Permissions

- Microsoft Graph: `Reports.Read.All`, `User.Read.All`, `Group.Read.All`
  (the Reports Reader admin role covers the usage reports).
- Exchange Online: an account that can run `Get-EXOMailboxStatistics` and
  `Get-MailboxFolderStatistics`. This is only needed for In-Place Archive and
  Recoverable Items sizes.

## Before you run it

Microsoft 365 can hide user names in usage reports. If it does, the script still
reports mailbox, OneDrive and SharePoint totals, but it cannot size In-Place
Archives. To include them, turn the setting off for the run:

1. Microsoft 365 Admin Center → Settings → Org Settings → Services → Reports.
2. Clear "Display concealed user, group, and site names in all reports" and save.

You can turn it back on afterwards.

## Run

```powershell
./Get-RubrikM365SizingInfo.ps1
```

A browser sign-in opens for Microsoft Graph and again for Exchange Online. If the
browser sign-in fails, the script retries with a device code (PowerShell 7).

Common options:

| Option | Effect |
| --- | --- |
| `-SkipArchiveMailbox $true` | Skip In-Place Archive sizing (much faster on large tenants) |
| `-SkipRecoverableItems $false` | Also size the Recoverable Items folders (slow; skipped by default) |
| `-SkipSharedMailbox $true` | Leave shared mailboxes out |
| `-ADGroup "<group name>"` | Size only the members of one group (user mailboxes and OneDrive) |
| `-ExcludeADGroup "<group name>"` | Leave the members of one group out |
| `-UseDeviceAuth $true` | Use device code sign-in from the start (PowerShell 7) |
| `-UseAppAccess $true` | Sign in with an app registration (tenant ID, client ID, client secret) |
| `-ResumeArchiveCsv <file>` | Continue an earlier run using its `ArchiveMailboxStats-*.csv` |
| `-ResumeRecoverableItemsCsv <file>` | Continue an earlier run using its `RecoverableItemsStats-*.csv` |

Run `Get-Help ./Get-RubrikM365SizingInfo.ps1 -Full` for every option.

## Output

Files are written to the folder you run the script from.

| File | Contents | Send to Informanix? |
| --- | --- | --- |
| `Rubrik-M365-Sizing-<date>.html` | Summary totals. No user names. | Yes |
| `get*.csv` | Microsoft usage reports, including per-user rows | No |
| `ArchiveMailboxStats-<date>.csv` | Archive size per mailbox | No |
| `RecoverableItemsStats-<date>.csv` | Recoverable Items size per mailbox | No |
| `ExchangeStatsFailures-<date>.csv` | Mailboxes that could not be measured, with the error | Only if asked |
| `adgrouplist.csv` | Members of the group used with `-ADGroup` | No |

The CSV files contain user names. Delete them when you are finished.

If the report footer says "INCOMPLETE" or lists mailboxes that could not be
measured, the console output explains why and how to resume.
