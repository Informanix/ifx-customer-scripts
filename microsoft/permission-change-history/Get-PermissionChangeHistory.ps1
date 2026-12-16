<#
.SYNOPSIS
    Collects every record this server holds of folder and share permission changes, with times. Read-only.

.DESCRIPTION
    Windows only logs who changed a permission if auditing was set up beforehand, so this script checks
    every source that exists and reports what each one shows:

      1. Audit configuration  - is Windows recording permission changes at all (audit policy, SACLs, Security log span)
      2. Security log         - 4670/4907 NTFS permission or auditing changes, 5142/5143/5144 share added/changed/deleted,
                                optionally 4663 opens that used change-permission or take-ownership rights. Shows WHO.
      3. Share permissions    - current share permissions, and the registry time stamp of the last share permission change
      4. NTFS change journal  - every security change on the volume with its time, even with no auditing.
                                Shows WHEN and WHAT, not who. Covers only as far back as the journal reaches.
      5. Shadow copies        - folder permissions in each snapshot compared with the next and with now.
                                Shows WHAT changed and between which two snapshots, not who.

    Nothing on the server is changed. The only things created are the output folder, and temporary directory
    links to the shadow copies under %SystemDrive%\PermAuditSnap_<time>, which are removed at the end.

.PARAMETER Path
    Local folders to investigate, with a drive letter (for example D:\Shares\Finance), not UNC paths.
    Their drives are also the volumes whose change journal is read.

.PARAMETER Start
    Start of the period of interest. The shadow-copy comparison starts from the last snapshot before this time.

.PARAMETER End
    End of the period of interest. Default: now.

.PARAMETER Depth
    Folder levels to compare in the shadow copies: 0 = only the given folder, 1 = plus its subfolders,
    2 = plus their subfolders (default).

.PARAMETER Include4663
    Also pull 4663 events (object access) that requested change-permission or take-ownership rights.
    Can be slow on a busy Security log; capped by -Max4663.

.PARAMETER IncludeFileChanges
    Also export journal security changes on files, not only folders. Large on a busy file server.

.PARAMETER BurstThreshold
    Minutes with at least this many security changes in the journal are reported as bursts
    (a parent folder change being pushed down to everything below it looks like this).

.EXAMPLE
    .\Get-PermissionChangeHistory.ps1 -Path 'D:\Shares\Finance' -Start '2026-12-15 06:00' -End '2026-12-15 18:00'

.EXAMPLE
    .\Get-PermissionChangeHistory.ps1 -Path 'D:\Shares\Finance','D:\Shares\Home' -Start '2026-12-14' -Depth 1 -Include4663
#>
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string[]]$Path,
    [datetime]$Start = (Get-Date).AddDays(-3),
    [datetime]$End = (Get-Date),
    [ValidateRange(0, 6)][int]$Depth = 2,
    [string]$OutputRoot = 'C:\Temp',
    [switch]$Include4663,
    [int]$Max4663 = 200000,
    [switch]$SkipShadowCopies,
    [switch]$SkipUsnJournal,
    [switch]$IncludeFileChanges,
    [int]$BurstThreshold = 100
)

$ErrorActionPreference = 'Continue'
$stamp    = Get-Date -Format 'yyyyMMdd_HHmmss'
$out      = Join-Path $OutputRoot "PermAudit_$($env:COMPUTERNAME)_$stamp"
$snapRoot = Join-Path $env:SystemDrive "PermAuditSnap_$stamp"
New-Item -ItemType Directory -Path $out -Force | Out-Null
Start-Transcript -Path (Join-Path $out '00_Transcript.txt') | Out-Null

$summary = New-Object System.Collections.Generic.List[string]
function Say([string]$m)         { Write-Host ('[{0:HH:mm:ss}] {1}' -f (Get-Date), $m) }
function Add-Summary([string]$m) { $summary.Add($m) }
function Save($obj, [string]$name) {
    $file = Join-Path $out $name
    if ($null -eq $obj -or @($obj).Count -eq 0) { '(no rows)' | Out-File -FilePath $file -Encoding utf8 }
    else { $obj | Export-Csv -Path $file -NoTypeInformation -Encoding UTF8 }
}

$Path = @($Path | ForEach-Object {
    if ($_ -match '^[A-Za-z]:\\?$') { $_.Substring(0, 2) + '\' } else { $_.TrimEnd('\') }
})
$bad = @($Path | Where-Object { $_ -notmatch '^[A-Za-z]:\\' })
if ($bad.Count -gt 0) { Stop-Transcript | Out-Null; throw "Use local paths with a drive letter, not UNC or relative paths: $($bad -join ', ')" }
if ($Start -ge $End) { Stop-Transcript | Out-Null; throw "-Start ($Start) must be before -End ($End)." }
foreach ($p in $Path) { if (-not (Test-Path -LiteralPath $p)) { Write-Warning "Path not found: $p" } }

Say "Permission change history on $($env:COMPUTERNAME)"
Say "Paths: $($Path -join ', ')   Period: $Start to $End"
Say "Output: $out   (nothing on the server is changed)"

# ---------------------------------------------------------------------------------------------
# Native helpers: registry key last-write time, and the NTFS change journal (USN journal)
# ---------------------------------------------------------------------------------------------
if (-not ('PermAuditV2.Usn' -as [type])) {
Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace PermAuditV2 {
    public static class Reg {
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        static extern int RegOpenKeyEx(UIntPtr hKey, string subKey, int options, int sam, out UIntPtr result);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        static extern int RegQueryInfoKey(UIntPtr hKey, IntPtr cls, IntPtr clsLen, IntPtr reserved, IntPtr subKeys,
            IntPtr maxSubKeyLen, IntPtr maxClassLen, IntPtr values, IntPtr maxValueNameLen, IntPtr maxValueLen,
            IntPtr securityDescriptor, out long lastWriteTime);
        [DllImport("advapi32.dll")]
        static extern int RegCloseKey(UIntPtr hKey);

        public static DateTime LastWrite(string subKey) {
            UIntPtr h;
            if (RegOpenKeyEx(new UIntPtr(0x80000002u), subKey, 0, 0x20019, out h) != 0) return DateTime.MinValue;
            long ft = 0;
            RegQueryInfoKey(h, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero,
                IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out ft);
            RegCloseKey(h);
            return ft == 0 ? DateTime.MinValue : DateTime.FromFileTime(ft);
        }
    }

    public class UsnRecord {
        public DateTime Time;
        public long Usn;
        public ulong Frn;
        public ulong ParentFrn;
        public string Name;
        public uint Reason;
        public uint Attributes;
        public bool IsDirectory { get { return (Attributes & 0x10) != 0; } }
    }

    public class UsnResult {
        public string Drive;
        public ulong JournalId;
        public long FirstUsn;
        public long NextUsn;
        public ulong MaximumSize;
        public DateTime OldestRecord = DateTime.MinValue;
        public DateTime From = DateTime.MinValue;
        public DateTime To = DateTime.MaxValue;
        public long TotalMatching;
        public long SkippedRecords;
        public List<UsnRecord> Records = new List<UsnRecord>();
        public string Error;
    }

    public static class Usn {
        const uint GENERIC_READ = 0x80000000;
        const uint SHARE_ALL = 7;
        const uint OPEN_EXISTING = 3;
        const uint FSCTL_QUERY_USN_JOURNAL = 0x000900f4;
        const uint FSCTL_READ_USN_JOURNAL = 0x000900bb;
        const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
        const uint FILE_READ_ATTRIBUTES = 0x80;

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr sa, uint disposition, uint flags, IntPtr template);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool DeviceIoControl(SafeFileHandle h, uint code, IntPtr inBuf, int inSize, IntPtr outBuf, int outSize, out int returned, IntPtr overlapped);

        [StructLayout(LayoutKind.Explicit, Size = 24)]
        struct FILE_ID_DESCRIPTOR {
            [FieldOffset(0)] public uint dwSize;
            [FieldOffset(4)] public int Type;
            [FieldOffset(8)] public long FileId;
        }
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern SafeFileHandle OpenFileById(SafeFileHandle volume, ref FILE_ID_DESCRIPTOR id, uint access, uint share, IntPtr sa, uint flags);
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern uint GetFinalPathNameByHandle(SafeFileHandle h, StringBuilder buffer, uint length, uint flags);

        static SafeFileHandle volumeHandle;
        static Dictionary<ulong, string> pathCache = new Dictionary<ulong, string>();

        // Reads every record whose reason includes reasonMask. Keeps the volume open for ResolvePath until Close().
        public static UsnResult Read(string drive, uint reasonMask, DateTime from, DateTime to) {
            Close();
            UsnResult r = new UsnResult();
            r.From = from; r.To = to;
            string letter = drive.TrimEnd(':', '\\').ToUpper();
            r.Drive = letter + ":";
            SafeFileHandle h = CreateFile(@"\\.\" + letter + ":", GENERIC_READ, SHARE_ALL, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
            if (h.IsInvalid) { r.Error = "Could not open volume " + letter + ": (error " + Marshal.GetLastWin32Error() + ")"; return r; }
            volumeHandle = h;

            IntPtr q = Marshal.AllocHGlobal(256);
            try {
                int ret;
                if (!DeviceIoControl(h, FSCTL_QUERY_USN_JOURNAL, IntPtr.Zero, 0, q, 256, out ret, IntPtr.Zero)) {
                    r.Error = "Change journal not available on " + letter + ": (error " + Marshal.GetLastWin32Error() + ")";
                    return r;
                }
                r.JournalId = (ulong)Marshal.ReadInt64(q, 0);
                r.FirstUsn = Marshal.ReadInt64(q, 8);
                r.NextUsn = Marshal.ReadInt64(q, 16);
                r.MaximumSize = (ulong)Marshal.ReadInt64(q, 40);
            } finally { Marshal.FreeHGlobal(q); }

            List<UsnRecord> first = ReadRange(h, r, 0xFFFFFFFF, 0, true);
            if (first.Count > 0) r.OldestRecord = first[0].Time;
            r.Records = ReadRange(h, r, reasonMask, 1, false);
            return r;
        }

        static List<UsnRecord> ReadRange(SafeFileHandle h, UsnResult r, uint mask, uint onlyOnClose, bool firstOnly) {
            List<UsnRecord> list = new List<UsnRecord>();
            const int bufSize = 1024 * 1024;
            IntPtr buf = Marshal.AllocHGlobal(bufSize);
            IntPtr inp = Marshal.AllocHGlobal(40);
            long start = r.FirstUsn;
            try {
                while (true) {
                    Marshal.WriteInt64(inp, 0, start);              // StartUsn
                    Marshal.WriteInt32(inp, 8, unchecked((int)mask)); // ReasonMask
                    Marshal.WriteInt32(inp, 12, (int)onlyOnClose);  // ReturnOnlyOnClose
                    Marshal.WriteInt64(inp, 16, 0);                 // Timeout
                    Marshal.WriteInt64(inp, 24, 0);                 // BytesToWaitFor (0 = do not wait)
                    Marshal.WriteInt64(inp, 32, unchecked((long)r.JournalId));
                    int ret;
                    if (!DeviceIoControl(h, FSCTL_READ_USN_JOURNAL, inp, 40, buf, bufSize, out ret, IntPtr.Zero)) {
                        int err = Marshal.GetLastWin32Error();
                        if (err != 38) r.Error = "Journal read stopped at USN " + start + " (error " + err + ")";
                        break;
                    }
                    if (ret < 8) break;
                    long next = Marshal.ReadInt64(buf, 0);
                    int off = 8;
                    while (off + 60 <= ret) {
                        int len = Marshal.ReadInt32(buf, off);
                        if (len <= 0) break;
                        int major = (ushort)Marshal.ReadInt16(buf, off + 4);
                        if (major == 2) {
                            UsnRecord rec = new UsnRecord();
                            rec.Frn = unchecked((ulong)Marshal.ReadInt64(buf, off + 8));
                            rec.ParentFrn = unchecked((ulong)Marshal.ReadInt64(buf, off + 16));
                            rec.Usn = Marshal.ReadInt64(buf, off + 24);
                            rec.Time = DateTime.FromFileTimeUtc(Marshal.ReadInt64(buf, off + 32)).ToLocalTime();
                            rec.Reason = unchecked((uint)Marshal.ReadInt32(buf, off + 40));
                            rec.Attributes = unchecked((uint)Marshal.ReadInt32(buf, off + 52));
                            int nameLen = (ushort)Marshal.ReadInt16(buf, off + 56);
                            int nameOff = (ushort)Marshal.ReadInt16(buf, off + 58);
                            rec.Name = Marshal.PtrToStringUni(new IntPtr(buf.ToInt64() + off + nameOff), nameLen / 2);
                            if (firstOnly) { list.Add(rec); return list; }
                            r.TotalMatching++;
                            if (rec.Time >= r.From && rec.Time <= r.To) list.Add(rec);
                        } else if (!firstOnly) {
                            r.SkippedRecords++;
                        }
                        off += len;
                    }
                    if (next <= start || next >= r.NextUsn) break;
                    start = next;
                }
            } finally {
                Marshal.FreeHGlobal(buf);
                Marshal.FreeHGlobal(inp);
            }
            return list;
        }

        // Full path of a file or folder by its file reference number, or null if it no longer exists.
        public static string ResolvePath(ulong frn) {
            if (volumeHandle == null || volumeHandle.IsInvalid) return null;
            string p;
            if (pathCache.TryGetValue(frn, out p)) return p;
            p = null;
            FILE_ID_DESCRIPTOR d = new FILE_ID_DESCRIPTOR();
            d.dwSize = 24; d.Type = 0; d.FileId = unchecked((long)frn);
            using (SafeFileHandle fh = OpenFileById(volumeHandle, ref d, FILE_READ_ATTRIBUTES, SHARE_ALL, IntPtr.Zero, FILE_FLAG_BACKUP_SEMANTICS)) {
                if (!fh.IsInvalid) {
                    StringBuilder sb = new StringBuilder(4096);
                    uint n = GetFinalPathNameByHandle(fh, sb, 4096, 0);
                    if (n > 0 && n < 4096) {
                        p = sb.ToString();
                        if (p.StartsWith(@"\\?\UNC\")) p = @"\\" + p.Substring(8);
                        else if (p.StartsWith(@"\\?\")) p = p.Substring(4);
                    }
                }
            }
            pathCache[frn] = p;
            return p;
        }

        public static void Close() {
            if (volumeHandle != null) { volumeHandle.Dispose(); volumeHandle = null; }
            pathCache.Clear();
        }
    }
}
'@
}

# ---------------------------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------------------------
function Format-Sddl([string]$Sddl) {
    if ([string]::IsNullOrEmpty($Sddl)) { return '' }
    try { ((ConvertFrom-SddlString -Sddl $Sddl -Type FileSystemRights).DiscretionaryAcl) -join '; ' } catch { $Sddl }
}

# Only the entries someone set directly on the folder (inherited entries removed), plus the DACL flags.
# If this differs between two points in time, someone edited this folder itself, not just a parent above it.
function Get-ExplicitDacl([string]$Sddl) {
    if ([string]::IsNullOrEmpty($Sddl)) { return '' }
    $m = [regex]::Match($Sddl, 'D:(?<flags>[A-Z]*)(?<aces>(\([^)]*\))*)')
    if (-not $m.Success) { return $Sddl }
    $aces = [regex]::Matches($m.Groups['aces'].Value, '\(([^)]*)\)') | ForEach-Object { $_.Groups[1].Value } |
        Where-Object { $_.Split(';')[1] -notmatch 'ID' }
    'D:' + $m.Groups['flags'].Value + (($aces | ForEach-Object { "($_)" }) -join '')
}

function Get-EventRows {
    param([string]$LogName = 'Security', [int[]]$Id, [datetime]$From, [datetime]$To, [int]$Max = 0)
    $p = @{ FilterHashtable = @{ LogName = $LogName; Id = $Id; StartTime = $From; EndTime = $To }; ErrorAction = 'SilentlyContinue' }
    if ($Max -gt 0) { $p.MaxEvents = $Max }
    Get-WinEvent @p | ForEach-Object {
        $o = [ordered]@{ Time = $_.TimeCreated; EventId = $_.Id }
        foreach ($d in ([xml]$_.ToXml()).Event.EventData.Data) { if ($d.Name) { $o[$d.Name] = $d.'#text' } }
        [pscustomobject]$o
    }
}

function Get-ReasonText([uint32]$r) {
    $names = [ordered]@{ 0x1='DataOverwrite'; 0x2='DataExtend'; 0x4='DataTruncation'; 0x100='Create'; 0x200='Delete';
        0x400='EaChange'; 0x800='SecurityChange'; 0x1000='RenameOld'; 0x2000='RenameNew'; 0x8000='BasicInfoChange';
        0x80000000='Close' }
    (@($names.Keys | Where-Object { ($r -band $_) -ne 0 } | ForEach-Object { $names[$_] })) -join '|'
}

# =============================================================================================
# 1. Audit configuration
# =============================================================================================
Say 'Audit policy, folder auditing (SACL) and Security log coverage'
$auditOn = $false
try {
    $subcats = [ordered]@{
        'File System'                 = '{0CCE921D-69AE-11D9-BED3-505054503030}'
        'Handle Manipulation'         = '{0CCE9223-69AE-11D9-BED3-505054503030}'
        'File Share'                  = '{0CCE9224-69AE-11D9-BED3-505054503030}'
        'Detailed File Share'         = '{0CCE9244-69AE-11D9-BED3-505054503030}'
        'Authorization Policy Change' = '{0CCE9231-69AE-11D9-BED3-505054503030}'
    }
    $auditRows = foreach ($k in $subcats.Keys) {
        $setting = 'unknown'
        try {
            $csv = @(auditpol /get /subcategory:"$($subcats[$k])" /r 2>$null | Where-Object { $_ -match '\S' } | ConvertFrom-Csv)
            if ($csv.Count -gt 0) { $setting = $csv[0].'Inclusion Setting' }
        } catch { }
        [pscustomobject]@{ Subcategory = $k; Setting = $setting }
    }
    Save $auditRows '01_AuditPolicy.csv'
    $fsSetting    = ($auditRows | Where-Object Subcategory -eq 'File System').Setting
    $shareSetting = ($auditRows | Where-Object Subcategory -eq 'File Share').Setting
    $auditOn = ($fsSetting -match 'Success')

    $saclRows = foreach ($p in $Path) {
        try {
            $acl = Get-Acl -LiteralPath $p -Audit -ErrorAction Stop
            $rules = @($acl.GetAuditRules($true, $true, [System.Security.Principal.NTAccount]))
            if ($rules.Count -eq 0) { [pscustomobject]@{ Path = $p; Identity = '(no auditing entries)'; Rights = ''; AuditFlags = ''; Inherited = '' } }
            foreach ($r in $rules) {
                [pscustomobject]@{ Path = $p; Identity = "$($r.IdentityReference)"; Rights = "$($r.FileSystemRights)"; AuditFlags = "$($r.AuditFlags)"; Inherited = $r.IsInherited }
            }
        } catch { [pscustomobject]@{ Path = $p; Identity = "error: $($_.Exception.Message)"; Rights = ''; AuditFlags = ''; Inherited = '' } }
    }
    Save $saclRows '01_FolderAuditing_SACL.csv'
    $saclAuditsPermChanges = @($saclRows | Where-Object { $_.Rights -match 'ChangePermissions|TakeOwnership|FullControl' -and $_.AuditFlags -match 'Success' }).Count -gt 0
    $goaa = @(auditpol /resourceSACL /type:File /view 2>$null)
    $goaa | Out-File -FilePath (Join-Path $out '01_GlobalObjectAccessAuditing.txt') -Encoding utf8
    $goaaOn = (($goaa -join "`n") -match 'Accesses')
    if ($goaaOn) { $saclAuditsPermChanges = $true }
    $authzSetting = ($auditRows | Where-Object Subcategory -eq 'Authorization Policy Change').Setting

    $secLog = Get-WinEvent -ListLog Security -ErrorAction SilentlyContinue
    $oldest = Get-WinEvent -LogName Security -MaxEvents 1 -Oldest -ErrorAction SilentlyContinue
    $cleared = @(Get-EventRows -Id 1102 -From $Start.AddDays(-30) -To (Get-Date))
    Save $cleared '01_SecurityLogCleared_1102.csv'

    Add-Summary '1. IS WINDOWS RECORDING PERMISSION CHANGES?'
    Add-Summary ('   Audit policy: File System = {0}; File Share = {1}; Authorization Policy Change = {2}' -f $fsSetting, $shareSetting, $authzSetting)
    Add-Summary ('   Global Object Access Auditing for files: {0}' -f $(if ($goaaOn) { 'configured (see 01_GlobalObjectAccessAuditing.txt)' } else { 'not configured' }))
    foreach ($s in $saclRows) { Add-Summary ('   Folder auditing on {0}: {1} {2} {3}' -f $s.Path, $s.Identity, $s.Rights, $s.AuditFlags) }
    if ($oldest) {
        Add-Summary ('   Security log: {0:N0} MB max, oldest event {1:yyyy-MM-dd HH:mm}' -f ($secLog.MaximumSizeInBytes / 1MB), $oldest.TimeCreated)
        if ($oldest.TimeCreated -gt $Start) { Add-Summary ('   NOTE: the Security log does not reach back to {0:yyyy-MM-dd HH:mm}; earlier events are gone.' -f $Start) }
    }
    if ($cleared.Count -gt 0) { Add-Summary ('   WARNING: Security log was cleared {0} time(s); last at {1}' -f $cleared.Count, ($cleared | Sort-Object Time | Select-Object -Last 1).Time) }
    if (-not $auditOn -or -not $saclAuditsPermChanges) {
        Add-Summary '   => File permission auditing is not fully set up here, so the Security log will not name who changed NTFS permissions.'
        Add-Summary '      Sections 4 and 5 (change journal and snapshots) still show what changed and when.'
    }
    Add-Summary ''
} catch { Say "Audit configuration section failed: $($_.Exception.Message)" }

# =============================================================================================
# 2. Security log events
# =============================================================================================
Say 'Security log: permission changes (4670/4907) and share changes (5142/5143/5144)'
try {
    $perm = @(Get-EventRows -Id 4670, 4907 -From $Start -To $End | ForEach-Object {
        [pscustomobject]@{
            Time = $_.Time; EventId = $_.EventId
            Change = $(if ($_.EventId -eq 4907) { 'Auditing (SACL) changed' } else { 'Permissions changed' })
            User = "$($_.SubjectDomainName)\$($_.SubjectUserName)"
            Object = $_.ObjectName; ObjectType = $_.ObjectType; Process = $_.ProcessName
            Before = Format-Sddl $_.OldSd; After = Format-Sddl $_.NewSd
            OldSddl = $_.OldSd; NewSddl = $_.NewSd
        } })
    Save $perm '02_PermissionChanges_4670_4907.csv'

    $shareEv = @(Get-EventRows -Id 5142, 5143, 5144 -From $Start -To $End | ForEach-Object {
        [pscustomobject]@{
            Time = $_.Time; EventId = $_.EventId
            Change = $(switch ($_.EventId) { 5142 { 'Share added' } 5143 { 'Share modified' } 5144 { 'Share deleted' } })
            User = "$($_.SubjectDomainName)\$($_.SubjectUserName)"
            Share = $_.ShareName; LocalPath = $_.ShareLocalPath
            Before = Format-Sddl $_.OldSD; After = Format-Sddl $_.NewSD
            OldSddl = $_.OldSD; NewSddl = $_.NewSD
        } })
    Save $shareEv '02_ShareChanges_5142_5143_5144.csv'

    Add-Summary '2. SECURITY LOG (shows who)'
    Add-Summary ('   NTFS permission/auditing changes (4670/4907): {0}' -f $perm.Count)
    foreach ($e in ($perm | Sort-Object Time | Select-Object -First 25)) { Add-Summary ('     {0:yyyy-MM-dd HH:mm:ss}  {1,-28} {2}  [{3}]' -f $e.Time, $e.User, $e.Object, $e.Process) }
    Add-Summary ('   Share added/modified/deleted (5142/5143/5144): {0}' -f $shareEv.Count)
    foreach ($e in ($shareEv | Sort-Object Time)) { Add-Summary ('     {0:yyyy-MM-dd HH:mm:ss}  {1,-15} {2,-28} {3}  now: {4}' -f $e.Time, $e.Change, $e.User, $e.Share, $e.After) }

    if ($Include4663) {
        Say "Security log: 4663 opens using change-permission or take-ownership rights (up to $Max4663 events)"
        $raw4663 = @(Get-EventRows -Id 4663 -From $Start -To $End -Max $Max4663)
        $wd = @($raw4663 | Where-Object {
                try { ([Convert]::ToInt64($_.AccessMask, 16) -band 0xC0000) -ne 0 } catch { $false } } | ForEach-Object {
                [pscustomobject]@{ Time = $_.Time; User = "$($_.SubjectDomainName)\$($_.SubjectUserName)"; Object = $_.ObjectName; AccessMask = $_.AccessMask; Process = $_.ProcessName } })
        Save $wd '02_ChangePermissionOpens_4663.csv'
        Add-Summary ('   Opens with change-permission/take-ownership rights (4663): {0}' -f $wd.Count)
        if ($raw4663.Count -ge $Max4663) {
            Add-Summary ('   NOTE: the -Max4663 cap of {0:N0} events was reached, so 4663 events before {1:yyyy-MM-dd HH:mm} were not read. Raise -Max4663 or narrow -Start/-End.' -f $Max4663, ($raw4663 | Sort-Object Time | Select-Object -First 1).Time)
        }
    }
    Add-Summary ''
} catch { Say "Security log section failed: $($_.Exception.Message)" }

# =============================================================================================
# 3. Share permissions now, and when they last changed
# =============================================================================================
Say 'Share permissions and registry time stamps'
try {
    $regBase = 'SYSTEM\CurrentControlSet\Services\LanmanServer\Shares'
    $tShares = [PermAuditV2.Reg]::LastWrite($regBase)
    $tSec    = [PermAuditV2.Reg]::LastWrite("$regBase\Security")
    $secKey  = Get-Item "HKLM:\$regBase\Security" -ErrorAction SilentlyContinue
    $secNames = @(); if ($secKey) { $secNames = $secKey.GetValueNames() }

    $shareRows = foreach ($s in (Get-SmbShare -ErrorAction SilentlyContinue | Sort-Object Name)) {
        $sddl = ''
        if ($secNames -contains $s.Name) {
            try { $bytes = [byte[]]$secKey.GetValue($s.Name); $sddl = ([System.Security.AccessControl.RawSecurityDescriptor]::new($bytes, 0)).GetSddlForm('All') } catch { }
        }
        $acc = (Get-SmbShareAccess -Name $s.Name -ErrorAction SilentlyContinue | ForEach-Object { "$($_.AccountName): $($_.AccessControlType) $($_.AccessRight)" }) -join '; '
        [pscustomobject]@{ Share = $s.Name; Path = $s.Path; SharePermissions = $acc; Sddl = $sddl }
    }
    Save $shareRows '03_SharePermissions_Now.csv'

    Add-Summary '3. SHARE PERMISSIONS'
    Add-Summary ('   Last change to ANY share''s permissions (registry Shares\Security key): {0:yyyy-MM-dd HH:mm:ss}' -f $tSec)
    Add-Summary ('   Last share added/removed/edited (registry Shares key):                   {0:yyyy-MM-dd HH:mm:ss}' -f $tShares)
    Add-Summary '   (These keys hold every share, so the time is the most recent change to any of them.)'
    foreach ($s in $shareRows) { Add-Summary ('     {0,-15} {1,-28} {2}' -f $s.Share, $s.Path, $s.SharePermissions) }
    Add-Summary ''
} catch { Say "Share section failed: $($_.Exception.Message)" }

# =============================================================================================
# 4. NTFS change journal
# =============================================================================================
if (-not $SkipUsnJournal) {
    Add-Summary '4. NTFS CHANGE JOURNAL (shows when and what, not who)'
    $drives = @($Path | ForEach-Object { $_.Substring(0, 1).ToUpper() } | Sort-Object -Unique)
    foreach ($drv in $drives) {
        Say "Change journal on ${drv}: reading security-change records"
        try {
            $res = [PermAuditV2.Usn]::Read($drv, 0x800, $Start, $End)
            if ($res.Error -and $res.TotalMatching -eq 0) { Add-Summary "   ${drv}: $($res.Error)"; continue }
            if ($res.TotalMatching -eq 0 -and $res.SkippedRecords -gt 0) {
                Add-Summary "   ${drv}: the journal uses a record format this script cannot read (ReFS volume?); $($res.SkippedRecords) records skipped."
                continue
            }
            if ($res.Error) { Add-Summary "   ${drv}: $($res.Error) (results below are partial)" }
            Add-Summary ('   {0}: journal max {1:N0} MB, oldest record {2:yyyy-MM-dd HH:mm:ss}, {3:N0} security-change records in the whole journal' -f $res.Drive, ($res.MaximumSize / 1MB), $res.OldestRecord, $res.TotalMatching)
            if ($res.OldestRecord -gt $Start) { Add-Summary ('   NOTE: the journal on {0} only reaches back to {1:yyyy-MM-dd HH:mm}.' -f $res.Drive, $res.OldestRecord) }

            $inWin = @($res.Records)   # already limited to -Start..-End
            $targets = @($Path | Where-Object { $_.Substring(0, 1).ToUpper() -eq $drv })

            $folderRows = foreach ($r in ($inWin | Where-Object { $_.IsDirectory })) {
                $full = [PermAuditV2.Usn]::ResolvePath($r.Frn)
                if (-not $full) {
                    $parent = [PermAuditV2.Usn]::ResolvePath($r.ParentFrn)
                    $full = $(if ($parent) { "$parent\$($r.Name)  (folder since deleted)" } else { "<unknown parent>\$($r.Name)" })
                }
                $under = @($targets | Where-Object {
                    $t = $_.TrimEnd('\')
                    $full.Equals($t, [StringComparison]::OrdinalIgnoreCase) -or $full.StartsWith($t + '\', [StringComparison]::OrdinalIgnoreCase)
                }).Count -gt 0
                [pscustomobject]@{ Time = $r.Time; Folder = $full; UnderTargetPath = $under; Reason = Get-ReasonText $r.Reason }
            }
            $folderRows = @($folderRows | Sort-Object Time)
            Save $folderRows "04_Journal_${drv}_FolderSecurityChanges.csv"

            $byMinute = foreach ($g in ($inWin | Group-Object { $_.Time.ToString('yyyy-MM-dd HH:mm') } | Sort-Object Name)) {
                $top = $g.Group | Group-Object ParentFrn | Sort-Object Count -Descending | Select-Object -First 3 | ForEach-Object {
                    $pp = [PermAuditV2.Usn]::ResolvePath([uint64]$_.Name); if (-not $pp) { $pp = '<deleted folder>' }
                    '{0} ({1})' -f $pp, $_.Count }
                [pscustomobject]@{ Minute = $g.Name; Changes = $g.Count; Folders = @($g.Group | Where-Object { $_.IsDirectory }).Count; TopParentFolders = ($top -join '; ') }
            }
            Save $byMinute "04_Journal_${drv}_ChangesPerMinute.csv"

            if ($IncludeFileChanges) {
                $all = foreach ($r in $inWin) {
                    $pp = [PermAuditV2.Usn]::ResolvePath($r.ParentFrn)
                    [pscustomobject]@{ Time = $r.Time; Name = $r.Name; ParentFolder = $pp; IsFolder = $r.IsDirectory; Reason = Get-ReasonText $r.Reason }
                }
                Save $all "04_Journal_${drv}_AllSecurityChanges.csv"
            }

            $underCount = @($folderRows | Where-Object UnderTargetPath).Count
            Add-Summary ('   {0} between {1:yyyy-MM-dd HH:mm} and {2:yyyy-MM-dd HH:mm}: {3:N0} security changes ({4:N0} on folders, {5:N0} of those under {6})' -f $res.Drive, $Start, $End, $inWin.Count, $folderRows.Count, $underCount, ($targets -join ', '))
            foreach ($f in ($folderRows | Where-Object UnderTargetPath | Select-Object -First 30)) { Add-Summary ('     {0:yyyy-MM-dd HH:mm:ss}  {1}' -f $f.Time, $f.Folder) }
            $bursts = @($byMinute | Where-Object { $_.Changes -ge $BurstThreshold } | Sort-Object Changes -Descending | Select-Object -First 15)
            if ($bursts.Count -gt 0) {
                Add-Summary "   Busiest minutes (>= $BurstThreshold changes; a parent folder change pushed down to everything below looks like this):"
                foreach ($b in ($bursts | Sort-Object Minute)) { Add-Summary ('     {0}  {1,7:N0} changes   {2}' -f $b.Minute, $b.Changes, $b.TopParentFolders) }
            }
        } catch { Add-Summary "   ${drv}: journal section failed: $($_.Exception.Message)" }
        finally { [PermAuditV2.Usn]::Close() }
    }
    Add-Summary ''
}

# =============================================================================================
# 5. Shadow copies: folder permissions per snapshot
# =============================================================================================
if (-not $SkipShadowCopies) {
    Add-Summary '5. SHADOW COPY COMPARISON (shows what changed, and between which snapshots)'
    $links = New-Object System.Collections.Generic.List[string]
    $diffRows = New-Object System.Collections.Generic.List[object]
    try {
        $vols = @(Get-CimInstance Win32_Volume -ErrorAction Stop | Where-Object DriveLetter)
        $allShadows = @(Get-CimInstance Win32_ShadowCopy -ErrorAction SilentlyContinue)
        New-Item -ItemType Directory -Path $snapRoot -Force | Out-Null
        $n = 0
        foreach ($p in $Path) {
            $drive = $p.Substring(0, 2).ToUpper()
            $vol = $vols | Where-Object { $_.DriveLetter -eq $drive } | Select-Object -First 1
            if (-not $vol) { Add-Summary "   ${p}: volume not found"; continue }
            $sc = @($allShadows | Where-Object { $_.VolumeName -eq $vol.DeviceID } | Sort-Object InstallDate)
            if ($sc.Count -eq 0) { Add-Summary "   ${p}: no shadow copies on $drive"; continue }
            $baseline = $sc | Where-Object { $_.InstallDate -lt $Start } | Select-Object -Last 1
            $window = @($sc | Where-Object { $_.InstallDate -ge $Start -and $_.InstallDate -le $End })

            $states = New-Object System.Collections.Generic.List[object]
            foreach ($s in (@($baseline) + $window)) {
                if (-not $s) { continue }
                $n++
                $link = Join-Path $snapRoot "s$n"
                cmd /c mklink /d "$link" "$($s.DeviceObject)\" 2>&1 | Out-Null
                if (Test-Path -LiteralPath $link) {
                    $links.Add($link)
                    $states.Add([pscustomobject]@{ Label = ('snapshot {0:yyyy-MM-dd HH:mm}' -f $s.InstallDate); Root = $link })
                } else { Add-Summary ('   could not open snapshot {0:yyyy-MM-dd HH:mm}' -f $s.InstallDate) }
            }
            $states.Add([pscustomobject]@{ Label = 'now'; Root = $drive })
            if ($states.Count -lt 2) { Add-Summary "   ${p}: no usable snapshot before or during the period"; continue }

            $folders = @($p)
            if ($Depth -ge 1) {
                $folders += @(Get-ChildItem -LiteralPath $p -Directory -Recurse -Depth ($Depth - 1) -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
            }
            Add-Summary ('   {0}: {1:N0} folders compared across {2}' -f $p, $folders.Count, (($states | ForEach-Object Label) -join ' -> '))

            $maps = New-Object System.Collections.Generic.List[hashtable]
            foreach ($st in $states) {
                Say "Shadow copies: reading $($folders.Count) folder permissions in $($st.Label)"
                $h = @{}
                foreach ($f in $folders) {
                    $rel = $f.Substring(2)
                    try { $h[$rel] = (Get-Acl -LiteralPath ($st.Root + $rel) -ErrorAction Stop).Sddl } catch { $h[$rel] = $null }
                }
                $maps.Add($h)
            }
            for ($k = 1; $k -lt $states.Count; $k++) {
                $changed = 0; $explicit = 0
                foreach ($f in $folders) {
                    $rel = $f.Substring(2)
                    $a = $maps[$k - 1][$rel]; $b = $maps[$k][$rel]
                    if ($a -ne $b) {
                        $exp = (Get-ExplicitDacl $a) -ne (Get-ExplicitDacl $b)
                        $changed++; if ($exp) { $explicit++ }
                        $diffRows.Add([pscustomobject]@{
                            Folder = $f; ChangedAfter = $states[$k - 1].Label; ChangedBefore = $states[$k].Label
                            EditedOnThisFolder = $exp
                            Before = $(if ($null -eq $a) { '(folder not present)' } else { Format-Sddl $a })
                            After  = $(if ($null -eq $b) { '(folder not present)' } else { Format-Sddl $b })
                            BeforeSddl = $a; AfterSddl = $b })
                    }
                }
                Add-Summary ('     between {0} and {1}: {2:N0} folders changed, {3:N0} edited directly' -f $states[$k - 1].Label, $states[$k].Label, $changed, $explicit)
            }
        }
        Save $diffRows '05_ShadowCopy_PermissionDiff.csv'
        $direct = @($diffRows | Where-Object EditedOnThisFolder | Select-Object -First 25)
        if ($direct.Count -gt 0) {
            Add-Summary '   Folders edited directly (first 25; full detail in 05_ShadowCopy_PermissionDiff.csv):'
            foreach ($d in $direct) {
                Add-Summary ('     {0}   changed between {1} and {2}' -f $d.Folder, $d.ChangedAfter, $d.ChangedBefore)
                Add-Summary ('        before: {0}' -f $d.Before)
                Add-Summary ('        after:  {0}' -f $d.After)
            }
        }
    } catch { Add-Summary "   Shadow copy section failed: $($_.Exception.Message)" }
    finally {
        foreach ($l in $links) { cmd /c rmdir "$l" 2>&1 | Out-Null }    # removes the link only, never the snapshot
        if (Test-Path -LiteralPath $snapRoot) {
            if (@(Get-ChildItem -LiteralPath $snapRoot -Force).Count -eq 0) { Remove-Item -LiteralPath $snapRoot -Force }
            else { Write-Warning "Snapshot links left in $snapRoot. Remove each with: cmd /c rmdir <link>  (do not delete recursively)" }
        }
    }
    Add-Summary ''
}

# =============================================================================================
# Other places that may hold the answer
# =============================================================================================
Add-Summary '6. OTHER SOURCES TO CHECK'
$services = @(Get-Service -ErrorAction SilentlyContinue)
$auditTools = [ordered]@{
    'ManageEngine ADAudit Plus' = 'ADAP|ADAudit'; 'Netwrix Auditor' = 'Netwrix'; 'Varonis' = 'Varonis'; 'Lepide' = 'Lepide'
}
foreach ($k in $auditTools.Keys) {
    if ($services | Where-Object { $_.Name -match $auditTools[$k] -or $_.DisplayName -match $auditTools[$k] }) {
        Add-Summary "   $k is installed: check its file-audit reports for permission changes on this server; it may name the account."
    }
}
$edrTools = [ordered]@{
    'Trend Micro' = 'ds_agent|Trend'; 'CrowdStrike Falcon' = 'CSFalcon'; 'Microsoft Defender for Endpoint' = '^Sense$'
    'SentinelOne' = 'SentinelAgent|Sentinel'; 'Sophos' = 'Sophos'
}
foreach ($k in $edrTools.Keys) {
    if ($services | Where-Object { $_.Name -match $edrTools[$k] -or $_.DisplayName -match $edrTools[$k] }) {
        Add-Summary "   $k is installed: search its process history for this server in the period for icacls.exe, takeown.exe, Set-Acl, Set-SmbShare, Grant-/Revoke-SmbShareAccess and ""net share""."
    }
}
Add-Summary '   If a change shows up in sections 4 or 5 without a name, those two are where the account will be.'

# ---------------------------------------------------------------------------------------------
$header = @(
    'PERMISSION CHANGE HISTORY'
    "Server:    $($env:COMPUTERNAME)"
    "Paths:     $($Path -join ', ')"
    ('Period:    {0:yyyy-MM-dd HH:mm} to {1:yyyy-MM-dd HH:mm}' -f $Start, $End)
    ('Collected: {0:yyyy-MM-dd HH:mm:ss}' -f (Get-Date))
    '-----------------------------------------------------------------'
    ''
)
($header + $summary) | Out-File -FilePath (Join-Path $out 'Summary.txt') -Encoding utf8
Say 'Summary written'
Stop-Transcript | Out-Null

$zip = "$out.zip"
try {
    Compress-Archive -Path (Join-Path $out '*') -DestinationPath $zip -Force
    Write-Host "`nDone. Send $zip to your Informanix contact through your agreed secure channel." -ForegroundColor Green
    Write-Host 'It contains user names, folder paths and permission entries from this server.' -ForegroundColor Gray
} catch { Write-Host "`nDone. Results are in $out" -ForegroundColor Green }
Get-Content (Join-Path $out 'Summary.txt')
