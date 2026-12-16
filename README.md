# Informanix customer scripts

Scripts that Informanix customers run in their own environment, either to gather
the information we need for sizing, scoping and assessments, or to configure a
service we are deploying.

Each script runs under your own account and does only what its README lists.
Nothing is sent to Informanix automatically.

- **Gathering scripts** only read data and write their results to files on the
  machine you run them from. You review the output and send it to your Informanix
  contact yourself.
- **Configuration scripts** change settings. They are marked in the table below and
  preview their changes by default.

## Scripts

Scripts are grouped by vendor, one folder per script.

| Vendor | Script | What it does |
| --- | --- | --- |
| Microsoft | [entra-account-review](microsoft/entra-account-review/) | All current Entra user accounts, guest/member types and successful sign-in activity for inactivity reviews |
| Microsoft | [file-server-smb-diag](microsoft/file-server-smb-diag/) | Read-only data collection on a Windows file server with slow SMB shares: counters, storage, network, SMB, filter drivers, events and recent changes, with a findings summary |
| Microsoft | [iis-nemesiis-triage](microsoft/iis-nemesiis-triage/) | Read-only check of an IIS server for NemesIIS (CVE-2026-142748) and IIS CVE-2026-105519: vulnerable now to each, and signs of exploitation, with an HTML report |
| Microsoft | [permission-change-history](microsoft/permission-change-history/) | Who, when and what for folder and share permission changes on a Windows file server: audit settings, Security log events, NTFS change journal and shadow-copy comparison |
| Rubrik | [m365-sizing](rubrik/m365-sizing/) | Microsoft 365 usage (Exchange, OneDrive, SharePoint) for sizing Rubrik protection |
| Zscaler | [dlp-storage-firewall](zscaler/dlp-storage-firewall/) | **Changes settings.** Adds the Azure storage firewall rules that Zscaler DLP incident forwarding and Workflow Automation need |

```
<vendor>/
  <script-name>/
    README.md      prerequisites, permissions, how to run, what to send back
    <script>
```

## Running a script

1. Open the script's folder and read its README for prerequisites and permissions.
2. Download the script, review it, and run it from the shell its README names.
3. If the README names an output file, send it to your Informanix contact.

If PowerShell blocks the script with an execution policy error, allow it for the
current session only:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

## License

MIT. See [LICENSE](LICENSE). Scripts derived from other projects keep the
original copyright notice in their own folder.
