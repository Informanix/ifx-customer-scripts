# Informanix customer scripts

Scripts that Informanix customers run in their own environment to gather the
information we need for sizing, scoping and assessments.

Each script runs under your own account, reads only what its README lists, and
writes its results to files on the machine you run it from. Nothing is sent to
Informanix automatically: you review the output and send it to your Informanix
contact yourself.

## Scripts

Scripts are grouped by vendor, one folder per script.

| Vendor | Script | What it gathers |
| --- | --- | --- |
| Microsoft | [entra-account-review](microsoft/entra-account-review/) | All current Entra user accounts, guest/member types and successful sign-in activity for inactivity reviews |
| Rubrik | [m365-sizing](rubrik/m365-sizing/) | Microsoft 365 usage (Exchange, OneDrive, SharePoint) for sizing Rubrik protection |

```
<vendor>/
  <script-name>/
    README.md      prerequisites, permissions, how to run, what to send back
    <script>
```

## Running a script

1. Open the script's folder and read its README for prerequisites and permissions.
2. Download the script, review it, and run it from a PowerShell prompt.
3. Send the output file named in the README to your Informanix contact.

If PowerShell blocks the script with an execution policy error, allow it for the
current session only:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

## License

MIT. See [LICENSE](LICENSE). Scripts derived from other projects keep the
original copyright notice in their own folder.
