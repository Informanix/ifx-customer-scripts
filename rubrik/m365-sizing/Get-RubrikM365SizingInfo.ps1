<#
.SYNOPSIS
    Get-RubrikM365SizingInfo.ps1 returns M365 usage information for a subscription.
.DESCRIPTION
    Get-RubrikM365SizingInfo.ps1 returns M365 usage information for a subscription.
    Data is gathered using the Microsoft Graph APIs and Exchange module.

    The usage data should be similar to the metrics in the Admin Center under each
    workload's "Usage Reports" data. There could be some discrepancy between the
    "Total Users" shown in the Usage Charts and what the script gathers because the
    script uses the detailed user .CSV and summarizes that information.

    The M365 Usage Reports do not contain information on Exchange In Place Archives.
    By default, the script gathers this information by looping through each mailbox
    (user and shared) that has an In Place Archive. With a lot of mailboxes this can
    take a long time; use -SkipArchiveMailbox $true to skip it.

    The M365 Usage Reports do not contain information on the Exchange Recoverable Items
    folder. Gathering it requires a call per mailbox and is slow, so it is SKIPPED by
    default. Use -SkipRecoverableItems $false to gather it.

    Per-mailbox archive and Recoverable Items results are written to CSV as they are
    gathered, so a failure late in a long run does not lose the collected data.
    Mailboxes that could not be measured are listed in a separate failures CSV and
    flagged in the report footer. If a long run stops part-way, re-run with
    -ResumeArchiveCsv / -ResumeRecoverableItemsCsv pointing at the CSVs from the earlier
    run and the mailboxes already measured are not looked up again.

    Device code sign-in for Exchange Online needs PowerShell 7. Windows PowerShell 5.1
    can only use the interactive browser sign-in or app access for Exchange Online.

.EXAMPLE
    PS C:\> .\Get-RubrikM365SizingInfo.ps1
    Opens a browser window to authenticate to M365 Graph APIs and the Microsoft Exchange
    module to pull usage information. If the browser sign-in fails (for example on a
    machine with no usable browser), the script retries with device code sign-in.

    PS C:\> .\Get-RubrikM365SizingInfo.ps1 -UseDeviceAuth $true
    Uses device code sign-in (microsoft.com/devicelogin) for both Microsoft Graph and
    Exchange Online from the start. Note: some tenants block device code sign-in with
    Conditional Access.

    PS C:\> .\Get-RubrikM365SizingInfo.ps1 -UseAppAccess $true
    Prompts for tenant ID, app client ID and app client secret to authenticate to
    M365 Graph APIs and the Microsoft Exchange module to pull usage information.

    PS C:\> .\Get-RubrikM365SizingInfo.ps1 -SkipArchiveMailbox $true
    Skip gathering In Place Archive mailboxes.

    PS C:\> .\Get-RubrikM365SizingInfo.ps1 -SkipSharedMailbox $true
    Skip gathering Shared mailboxes.

    PS C:\> .\Get-RubrikM365SizingInfo.ps1 -SkipRecoverableItems $false
    Gather Recoverable Items folder sizes (skipped by default).

    PS C:\> .\Get-RubrikM365SizingInfo.ps1 -ADGroup <ad_group_name>
    Gather user mailbox and OneDrive info for only the members of the AD Group specified.

    PS C:\> .\Get-RubrikM365SizingInfo.ps1 -ExcludeADGroup <ad_group_name>
    Leave the members of the AD Group specified out of the user mailbox and OneDrive sizing.

    PS C:\> .\Get-RubrikM365SizingInfo.ps1 -ResumeArchiveCsv .\ArchiveMailboxStats-2026-01-01_0900.csv
    Continue an earlier run: archives already listed in that CSV are reused, the rest are looked up.
    -ResumeRecoverableItemsCsv does the same for Recoverable Items.
.NOTES
    Author:         Chris Lumnah
    Created Date:   6/17/2021
    Updated: 7/9/24
    By: Steven Tong
    Updated: 26/08/24
    By: Sameer Arora
    Modified: 2026 by Informanix Technology Group

    Based on Rubrik's Get-RubrikM365SizingInfo.ps1 (https://github.com/rubrikinc/microsoft-365-sizing),
    Copyright (c) 2021 Rubrik, Inc, used under the MIT License. See the LICENSE file in this folder.

    AD Group include/exclude filters apply to user mailboxes and OneDrive accounts.
    Shared mailboxes and SharePoint sites are not filtered by group.
#>

[CmdletBinding()]
param (
    [Parameter()]
    [bool]$EnableDebug = $false,
    # Estimated annual growth rate, eg '10' for 10%. Recorded for reference only;
    # it is not currently applied to the sizing totals.
    [Parameter(HelpMessage="Estimated annual growth rate, eg 10 for 10% (not applied to totals)")]
    [int]$AnnualGrowth,
    # Provide AD Group name if you only want to gather data for a specific AD Group
    [Parameter()]
    [String]$ADGroup,
    # Provide AD Group name to exclude if you want to exclude it from sizing
    [Parameter()]
    [String]$ExcludeADGroup,
    # If gathering AD Group, CSV file to output AD Group membership info
    [Parameter()]
    [String]$ADGroupCSVFilename = './adgrouplist.csv',
    # Whether or not to skip gathering archived mailboxes, which can take a long time
    [Parameter()]
    [bool]$SkipArchiveMailbox = $false,
    # Whether or not to skip gathering shared mailboxes
    [Parameter()]
    [bool]$SkipSharedMailbox = $false,
    # Whether or not to skip gathering Recoverable Items folder items (skipped by default; slow)
    [Parameter()]
    [bool]$SkipRecoverableItems = $true,
    # Number of days to get historical stats for: 7, 30, 90, 180
    [Parameter()]
    [Int]$Period = 180,
    # UseAppAccess indicates that the user wants to access Exchange through App access
    # instead of delegated user access.
    [Parameter(HelpMessage="Set this to true when you want to access Exchange through App access instead of delegated user access.")]
    [bool]$UseAppAccess = $false,
    # UseDeviceAuth forces device code sign-in for delegated Graph and Exchange Online.
    # When false (default), an interactive sign-in is tried first and device code is
    # used as a fallback if it fails.
    [Parameter(HelpMessage="Use device code sign-in from the start instead of the interactive browser sign-in.")]
    [bool]$UseDeviceAuth = $false,
    # ArchiveMailboxStats CSV from an earlier run; mailboxes listed in it are not looked up again
    [Parameter()]
    [String]$ResumeArchiveCsv,
    # RecoverableItemsStats CSV from an earlier run; mailboxes listed in it are not looked up again
    [Parameter()]
    [String]$ResumeRecoverableItemsCsv
)

$date = Get-Date
$dateString = $date.ToString("yyyy-MM-dd")
$dateStringHH = $date.ToString("yyyy-MM-dd_HHmm")

# Folder to export CSVs to
$ExportFolder = '.'

# Filename to export the html report to
$outFilename = Join-Path -Path $ExportFolder -ChildPath "Rubrik-M365-Sizing-$dateStringHH.html"

# Per-mailbox results, written as they are gathered
$ArchiveStatsCsv = Join-Path -Path $ExportFolder -ChildPath "ArchiveMailboxStats-$dateStringHH.csv"
$RIFStatsCsv = Join-Path -Path $ExportFolder -ChildPath "RecoverableItemsStats-$dateStringHH.csv"
$ExoFailuresCsv = Join-Path -Path $ExportFolder -ChildPath "ExchangeStatsFailures-$dateStringHH.csv"

$Version = "6.3-ifx.1"

$ProgressPreference = 'SilentlyContinue'

# Define the capacity metric conversions
$GB = 1000000000
$GiB = 1073741824
$TB = 1000000000000
$TiB = 1099511627776

# Set which capacity metric to use. Console output and the HTML report both use this.
$capacityMetric = $GB
$capacityDisplay = 'GB'

# App-only Exchange Online tokens cannot refresh themselves, so the connection is
# rebuilt on this interval during the per-mailbox loops.
$ExoTokenRefreshMinutes = 45

Write-Host "Starting the Rubrik Microsoft 365 sizing script ($Version)."

$ExchangeHTMLTitle = "User"

if (-not $PSBoundParameters.ContainsKey('AnnualGrowth')) {
  $AnnualGrowth = 30
}

$NeedExo = ($SkipArchiveMailbox -eq $false) -or ($SkipRecoverableItems -eq $false)

# Connect-ExchangeOnline -Device (device code sign-in) is only available in PowerShell 7.
$ExoDeviceCodeSupported = $PSVersionTable.PSVersion.Major -ge 7

# A per-mailbox stage stops when this many lookups in a row fail (for example when the
# account has no Exchange permissions), instead of failing its way through every mailbox.
$MaxConsecutiveFailures = 20

# Set when the Exchange Online connection is lost and cannot be re-established.
$script:ExoStopReason = $null
$script:ExoConnected = $false

#region Helper functions

function Test-IsNumber {
  param ($Value)
  if ($null -eq $Value) { return $false }
  $parsed = 0.0
  return [double]::TryParse([string]$Value, [System.Globalization.NumberStyles]::Float,
    [System.Globalization.CultureInfo]::InvariantCulture, [ref]$parsed)
}

# Bytes -> display units, rounded. Non-numeric placeholders ('_', '-') are passed through.
function Format-Size {
  param ($Bytes)
  if ($null -eq $Bytes) { return 0 }
  if (-not (Test-IsNumber $Bytes)) { return $Bytes }
  return [math]::Round([double]$Bytes / $capacityMetric, 2)
}

# Bytes per unit (mailbox, account, site) in display units; 'n/a' when the count is 0.
function Format-PerUnit {
  param ($Bytes, $Count)
  if ($null -ne $Bytes -and -not (Test-IsNumber $Bytes)) { return 'n/a' }
  if (-not (Test-IsNumber $Count) -or [double]$Count -le 0) { return 'n/a' }
  return [math]::Round(([double]$Bytes) / $capacityMetric / [double]$Count, 2)
}

# Parse an Exchange size such as "1.234 GB (1,325,000,000 bytes)" into a byte count.
# Returns $null when the value cannot be parsed, so callers never reuse a stale match.
function ConvertTo-ByteCount {
  param ($SizeValue)
  if ($null -eq $SizeValue) { return $null }
  $text = [string]$SizeValue
  if ($text -match '\(([\d\.,\s\u00A0]+) bytes\)') {
    return [long]($Matches[1] -replace '[^\d]', '')
  }
  try { return [long]$SizeValue.ToBytes() } catch { }
  return $null
}

# Heuristic: the mailbox is flagged as having an archive but the archive is not there.
function Test-ArchiveMissingError {
  param ([string]$Message)
  if (-not $Message -or $Message -notmatch 'archive') { return $false }
  return ($Message -match "isn't enabled|is not enabled|not enabled|doesn't have an archive|does not have an archive|no archive|archive.*(couldn't|could not) be found")
}

# Throttling and other errors worth retrying after a wait.
function Test-ExoTransientError {
  param ([string]$Message)
  if (-not $Message) { return $false }
  return ($Message -match '\b429\b|\b50[234]\b|throttl|too many requests|server (is )?busy|timed? ?out|temporarily|try again later|connection (was )?(closed|reset)')
}

# Load a per-mailbox CSV from an earlier run into a lookup keyed by UPN.
function Get-ResumeLookup {
  param ([string]$Path, [string[]]$Columns)
  $lookup = @{}
  if (-not $Path) { return $lookup }
  if (-not (Test-Path -LiteralPath $Path)) { throw "Resume file not found: $Path" }
  $rows = @(Import-Csv -LiteralPath $Path)
  if ($rows.Count -gt 0) {
    $have = @($rows[0].PSObject.Properties.Name)
    foreach ($column in $Columns) {
      if ($have -notcontains $column) { throw "Resume file $Path does not have the expected column '$column'." }
    }
  }
  foreach ($row in $rows) {
    if ($row.UserPrincipalName) { $lookup[[string]$row.UserPrincipalName] = $row }
  }
  Write-Host "[INFO] Loaded $($lookup.Count) previously measured mailboxes from $Path"
  return $lookup
}

function Write-ConcealedNamesHelp {
  param ([string]$Field, [string]$CsvPath, [string]$Level = 'ERROR')
  $color = if ($Level -eq 'ERROR') { 'red' } else { 'yellow' }
  Write-Host "[$Level] The usage reports hide user names ('$Field' holds anonymized values, not real user names)." -foregroundcolor $color
  Write-Host "[$Level] This is the Microsoft 365 setting 'Display concealed user, group, and site names in all reports'." -foregroundcolor $color
  Write-Host "[$Level] To turn it off: M365 Admin Center -> Settings -> Org Settings -> Services -> Reports," -foregroundcolor $color
  Write-Host "[$Level] clear 'Display concealed user, group, and site names in all reports', select Save, then re-run this script." -foregroundcolor $color
  Write-Host "[$Level] You can confirm by opening $CsvPath and looking at the '$Field' column." -foregroundcolor $color
  Write-Host "[$Level] See: https://learn.microsoft.com/en-us/microsoft-365/troubleshoot/miscellaneous/reports-show-anonymous-user-name" -foregroundcolor $color
}

#endregion

# Function to use Graph APIs to download report info
Function Get-MgReport {
  [CmdletBinding()]
  param (
    # MS Graph API report name
    [Parameter(Mandatory)]
    [String]$ReportName,
    # Report Period (Days)
    [Parameter()]
    [ValidateSet("7", "30", "90", "180")]
    [String]$Period
  )
  try {
    $graphApiVersion = "Beta"
    $outputFile = Join-Path -Path $ExportFolder -ChildPath "$ReportName.csv"
    if ($Period -ne '') {
      Invoke-MgGraphRequest -Uri "https://graph.microsoft.com/$($graphApiVersion)/reports/$($ReportName)(period=`'D$($Period)`')" -OutputFilePath $outputFile
    } else {
      Invoke-MgGraphRequest -Uri "https://graph.microsoft.com/$($graphApiVersion)/reports/$($ReportName)" -OutputFilePath $outputFile
    }
    return $outputFile
  }
  catch {
    $errorMessage = $_.Exception | Out-String
    if ($errorMessage -match 'Forbidden') {
      Disconnect-MgGraph | Out-Null
      throw "The user account used for authentication must have permissions covered by Reports Reader admin role."
    }
    throw $_.Exception
  }
}

# Function to calculate annual growth based on historical report
# This may not be a good representation of actual growth in an environment
# if many changes are happening - for example, a migration event which would
# inflate steady state growth numbers.
function Measure-AverageGrowth {
  param (
    [Parameter(Mandatory)]
    [string]$ReportCSV,
    [Parameter(Mandatory)]
    [string]$ReportName
  )
  $UsageReport = @(Import-Csv -Path $ReportCSV | Sort-Object -Property "Report Date" -Descending)
  if ($UsageReport.Count -eq 0) {
    Write-Host "$ReportName historical storage usage: no data returned, growth not calculated."
    return $null
  }
  $ReportDays = 0
  [void][int]::TryParse([string]$UsageReport[0].'Report Period', [ref]$ReportDays)
  $LatestUsage = [math]::Round([double]$UsageReport[0].'Storage Used (Byte)' / $capacityMetric, 2)
  $EarliestUsage = [math]::Round([double]$UsageReport[-1].'Storage Used (Byte)' / $capacityMetric, 2)
  $GrowthOverPeriod = [math]::Round($LatestUsage - $EarliestUsage, 2)
  Write-Host "$ReportName historical storage usage:"
  Write-Host "  - Usage on $($UsageReport[0].'Report Date'): $LatestUsage $capacityDisplay"
  Write-Host "  - Usage on $($UsageReport[-1].'Report Date'): $EarliestUsage $capacityDisplay"
  if ($ReportDays -le 0 -or $LatestUsage -le 0) {
    Write-Host "  - Not enough data to annualize growth."
    return $null
  }
  $AvgGrowthPerDay = $GrowthOverPeriod / $ReportDays
  $GrowthPerYear = [math]::Round($AvgGrowthPerDay * 365, 2)
  $GrowthPerYearPct = [math]::Round($GrowthPerYear / $LatestUsage, 2)
  Write-Host "  - Growth over $ReportDays days: $GrowthOverPeriod $capacityDisplay"
  Write-Host "  - Growth annualized per year: $GrowthPerYear $capacityDisplay, $($GrowthPerYearPct * 100)%"
  return $GrowthPerYearPct
}


# Get size and item count of the supported Recoverable Items folders in the primary
# (and optionally In-Place Archive) mailbox for a single user. Throws on failure so
# the caller can record the mailbox as not measured instead of counting a partial.
function Get-RecoverableItemsInfo {
    param (
        [Parameter(Mandatory = $true)]
        [string]$Mailbox,
        [Parameter(Mandatory = $true)]
        [bool]$IncludeArchiveMailbox,
        [Parameter()]
        [bool]$EnableDebug = $false
    )

    $RIFItemsStatistics = [PSCustomObject] @{
        "UserPrincipalName" = $Mailbox
        "RIFSize" = [long]0
        "RIFItems" = [long]0
    }

    $recoverableItemsSpecialFolders = @(
        "/Deletions",
        "/Purges",
        "/Versions",
        "/DiscoveryHolds"
    )

    $folderStats = @(Get-MailboxFolderStatistics -Identity $Mailbox -FolderScope RecoverableItems -ErrorAction Stop |
        Where-Object { $recoverableItemsSpecialFolders -contains $_.FolderPath })
    if ($folderStats.Count -eq 0) {
        Write-Verbose "No Recoverable Items folders found for primary mailbox $Mailbox."
    }

    if ($IncludeArchiveMailbox) {
        $archiveStats = @()
        try {
            $archiveStats = @(Get-MailboxFolderStatistics -Identity $Mailbox -FolderScope RecoverableItems -Archive -ErrorAction Stop |
                Where-Object { $recoverableItemsSpecialFolders -contains $_.FolderPath })
        } catch {
            # Flagged as having an archive but none is provisioned: size the primary mailbox only.
            if (-not (Test-ArchiveMissingError -Message $_.Exception.Message)) { throw }
            Write-Verbose "No In-Place archive is provisioned for $Mailbox."
        }
        $folderStats += $archiveStats
    }

    foreach ($stats in $folderStats) {
        $sizeInBytes = ConvertTo-ByteCount $stats.FolderSize
        if ($null -eq $sizeInBytes) {
            throw "Could not read folder size '$($stats.FolderSize)' for $($stats.FolderPath)"
        }
        $RIFItemsStatistics.RIFSize += $sizeInBytes
        $RIFItemsStatistics.RIFItems += [long]$stats.ItemsInFolder
        if ($EnableDebug) {
            Write-Host "[DEBUG] $Mailbox folder $($stats.FolderPath): $sizeInBytes bytes, $($stats.ItemsInFolder) items"
        }
    }
    return $RIFItemsStatistics
}

function Get-AccessToken {
    param (
        [string]$ClientId,
        [string]$ClientSecret,
        [string]$TenantId,
        [string]$Scope = "https://outlook.office365.com/.default"
    )

    $body = @{
        client_id     = $ClientId
        scope         = $Scope
        client_secret = $ClientSecret
        grant_type    = "client_credentials"
    }

    $url = "https://login.microsoftonline.com/$tenantId/oauth2/v2.0/token"
    try {
        $response = Invoke-RestMethod -Method Post -Uri $url -ContentType "application/x-www-form-urlencoded" -Body $body
        return $response.access_token
    } catch {
        Write-Host "[ERROR] Failed to get access token: $($_.Exception.Message)" -ForegroundColor Red
        return $null
    }
}

#region Exchange Online connection helpers

# Stale Microsoft.Identity.Client assembly loaded into the session.
function Test-ExoBrokerAssemblyConflict {
  param ([string]$Message)
  if (-not $Message) { return $false }
  return ($Message -match 'WithBroker' -or
          $Message -match 'BrokerExtension' -or
          ($Message -match 'Method not found' -and $Message -match 'Identity\.Client'))
}

function Write-ExoBrokerRemediation {
  Write-Host ""
  Write-Host "[ERROR] Exchange Online connect failed due to a stale Microsoft.Identity.Client assembly." -ForegroundColor Red
  Write-Host "        An older Microsoft.Identity.Client.dll is already loaded into this PowerShell session" -ForegroundColor Red
  Write-Host "        (commonly from the legacy AzureAD/AzureADPreview modules or an outdated Microsoft.Graph)." -ForegroundColor Red
  Write-Host "        PowerShell cannot unload it, so this session cannot recover." -ForegroundColor Red
  Write-Host ""
  Write-Host "To fix: open a FRESH PowerShell session and run:" -ForegroundColor Yellow
  Write-Host "  Uninstall-Module AzureAD -AllVersions -ErrorAction SilentlyContinue" -ForegroundColor Yellow
  Write-Host "  Uninstall-Module AzureADPreview -AllVersions -ErrorAction SilentlyContinue" -ForegroundColor Yellow
  Write-Host "  Update-Module ExchangeOnlineManagement -Force" -ForegroundColor Yellow
  Write-Host "  Update-Module Microsoft.Graph -Force" -ForegroundColor Yellow
  Write-Host "Then close ALL PowerShell windows, open a new one, and re-run this script." -ForegroundColor Yellow
  Write-Host ""
}

# Connect to Exchange Online.
#  - App access: connect with the access token.
#  - -UseDeviceAuth (or -ForceDevice): device code sign-in.
#  - Otherwise: interactive sign-in first. If that fails for any reason, including the
#    stale MSAL broker assembly, retry with device code sign-in, which
#    does not use the broker. Device code needs PowerShell 7.
# The stale-assembly remediation is printed once, only when no sign-in method is left.
function Connect-ExchangeOnlineForSizing {
  param (
    [string]$AccessToken,
    [string]$Organization,
    [string]$UserPrincipalName,
    [switch]$ForceDevice
  )
  $useDevice = $UseDeviceAuth -or $ForceDevice
  try {
    if ($AccessToken) {
      Connect-ExchangeOnline -AccessToken $AccessToken -Organization $Organization -ShowBanner:$false -ErrorAction Stop
      return
    }
    $params = @{ ShowBanner = $false; ErrorAction = 'Stop' }
    if ($UserPrincipalName) { $params.UserPrincipalName = $UserPrincipalName }
    if ($useDevice) { $params.Device = $true }
    Connect-ExchangeOnline @params
    return
  } catch {
    $msg = $_.Exception.Message
    $isBroker = Test-ExoBrokerAssemblyConflict -Message $msg
    if ($AccessToken -or $useDevice) {
      if ($isBroker) { Write-ExoBrokerRemediation }
      throw
    }
    if (-not $ExoDeviceCodeSupported) {
      if ($isBroker) { Write-ExoBrokerRemediation }
      Write-Host "[ERROR] Interactive Exchange Online sign-in failed, and the device code fallback needs PowerShell 7." -ForegroundColor Red
      Write-Host "[ERROR] Re-run this script in PowerShell 7 (pwsh), or use -UseAppAccess `$true." -ForegroundColor Red
      throw
    }
    Write-Host "[WARN] Interactive Exchange Online sign-in failed ($msg); retrying with device code sign-in." -ForegroundColor Yellow
  }

  $params = @{ ShowBanner = $false; ErrorAction = 'Stop'; Device = $true }
  if ($UserPrincipalName) { $params.UserPrincipalName = $UserPrincipalName }
  try {
    Connect-ExchangeOnline @params
    $script:ExoUsedDeviceFallback = $true
  } catch {
    if (Test-ExoBrokerAssemblyConflict -Message $_.Exception.Message) {
      Write-ExoBrokerRemediation
    }
    throw
  }
}

# First Exchange Online connection of the run. Sets $script:ExoConnected on success.
function Connect-ExoForRun {
  Write-Host "Connecting to the Microsoft Exchange Online Module to gather per-mailbox stats."
  try {
    if ($UseAppAccess) {
      $token = Get-AccessToken -clientId $script:ExoClientId -clientSecret $script:ExoClientSecret -tenantId $script:ExoTenantId
      if (-not $token) { throw "Could not obtain an Exchange Online access token for app $($script:ExoClientId)." }
      Connect-ExchangeOnlineForSizing -AccessToken $token -Organization $script:ExoOrganization | Out-Null
      $script:ExoAuthMode = 'App'
    } else {
      Connect-ExchangeOnlineForSizing | Out-Null
      $script:ExoAuthMode = 'Delegate'
      $script:ExoUserPrincipalName = @(Get-ConnectionInformation)[0].UserPrincipalName
    }
    $script:ExoConnectedAt = Get-Date
    $script:ExoConnected = $true
  } catch {
    Write-Host "[ERROR] Unable to Connect to the Microsoft Exchange PowerShell Module: $($_.Exception.Message)" -ForegroundColor Red
  }
}

# Rebuild the EXO connection once with the cached auth mode. Throws on failure.
function Reset-ExoConnection {
  try { Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue | Out-Null } catch { }
  if ($script:ExoAuthMode -eq 'App') {
    $token = Get-AccessToken -clientId $script:ExoClientId -clientSecret $script:ExoClientSecret -tenantId $script:ExoTenantId
    if (-not $token) { throw "Could not obtain a new Exchange Online access token." }
    Connect-ExchangeOnlineForSizing -AccessToken $token -Organization $script:ExoOrganization | Out-Null
  } else {
    Write-Host "[INFO] Reconnecting to Exchange Online as $($script:ExoUserPrincipalName). A sign-in prompt may appear." -ForegroundColor Yellow
    Connect-ExchangeOnlineForSizing -UserPrincipalName $script:ExoUserPrincipalName -ForceDevice:([bool]$script:ExoUsedDeviceFallback) | Out-Null
  }
  $script:ExoConnectedAt = Get-Date
}

# Reconnect, waiting and retrying if it fails. The run is paused while this happens, so
# no mailboxes are skipped. If every attempt fails, $script:ExoStopReason is set and the
# per-mailbox loops stop instead of failing their way through the remaining mailboxes.
function Restore-ExoConnection {
  $lastError = ''
  foreach ($delaySeconds in @(0, 30, 120, 300)) {
    if ($delaySeconds -gt 0) {
      Write-Host "[WARN] Waiting $delaySeconds seconds before trying to reconnect to Exchange Online again." -ForegroundColor Yellow
      Start-Sleep -Seconds $delaySeconds
    }
    try {
      Reset-ExoConnection
      return
    } catch {
      $lastError = $_.Exception.Message
      Write-Host "[WARN] Exchange Online reconnect failed: $lastError" -ForegroundColor Yellow
    }
  }
  $script:ExoStopReason = "the Exchange Online connection was lost and could not be re-established ($lastError)"
}

# App-only tokens cannot refresh, so rebuild the connection before the token ages out
#. Delegated sessions are left to the module's own token refresh; if a
# call fails with an auth error, Invoke-ExoWithRetry reconnects instead.
function Update-ExoConnectionIfDue {
  if ($script:ExoAuthMode -ne 'App') { return }
  if (((Get-Date) - $script:ExoConnectedAt).TotalMinutes -lt $ExoTokenRefreshMinutes) { return }
  Write-Host "[INFO] Refreshing the Exchange Online app token ($ExoTokenRefreshMinutes-minute interval)."
  Restore-ExoConnection | Out-Null
}

# Errors that mean the session or token is no longer valid.
function Test-ExoAuthError {
  param ([string]$Message)
  if (-not $Message) { return $false }
  return ($Message -match 'Unauthorized|\b401\b|token.{0,20}expired|expired.{0,20}token|session.{0,20}expired|AADSTS\d+|Connect-ExchangeOnline')
}

# Run an EXO call.
#  - Throttling / transient errors: wait and retry (up to 3 times).
#  - Expired session: reconnect (with retries) and try the call once more.
# Anything else is thrown to the caller, which records the mailbox as not measured.
function Invoke-ExoWithRetry {
  param ([Parameter(Mandatory)][scriptblock]$Action)
  $transientDelays = @(15, 60, 180)
  $transientAttempt = 0
  $reconnected = $false
  while ($true) {
    try {
      return (& $Action)
    } catch {
      $msg = $_.Exception.Message
      if ((Test-ExoTransientError -Message $msg) -and $transientAttempt -lt $transientDelays.Count) {
        $delaySeconds = $transientDelays[$transientAttempt]
        $transientAttempt += 1
        Write-Host "[WARN] Exchange Online call was throttled or timed out; retrying in $delaySeconds seconds." -ForegroundColor Yellow
        Start-Sleep -Seconds $delaySeconds
        continue
      }
      if ((Test-ExoAuthError -Message $msg) -and -not $reconnected) {
        $reconnected = $true
        Write-Host "[WARN] Exchange Online call failed with an expired session; reconnecting." -ForegroundColor Yellow
        Restore-ExoConnection | Out-Null
        if (-not $script:ExoStopReason) { continue }
      }
      throw
    }
  }
}

#endregion

# Delegated Microsoft Graph sign-in with device code fallback.
function Connect-GraphForSizing {
  $params = @{ Scopes = @("Reports.Read.All", "User.Read.All", "Group.Read.All"); ErrorAction = 'Stop' }
  if ($GraphSupportsNoWelcome) { $params.NoWelcome = $true }
  if ($UseDeviceAuth) {
    Connect-MgGraph @params -UseDeviceAuthentication | Out-Null
    return
  }
  try {
    Connect-MgGraph @params | Out-Null
  } catch {
    Write-Host "[WARN] Interactive Microsoft Graph sign-in failed ($($_.Exception.Message)); retrying with device code sign-in." -ForegroundColor Yellow
    Connect-MgGraph @params -UseDeviceAuthentication | Out-Null
  }
}

# Return a case-insensitive set of the UPNs of all user members (transitive) of a group.
function Get-GroupUpnSet {
  param ([Parameter(Mandatory)][string]$GroupName)
  $escapedName = $GroupName -replace "'", "''"
  $groups = @(Get-MgGroup -Filter "displayName eq '$escapedName'" -All)
  if ($groups.Count -eq 0) {
    throw "The Azure AD Group '$GroupName' does not exist. Exiting script."
  }
  if ($groups.Count -gt 1) {
    throw "There are $($groups.Count) Azure AD Groups named '$GroupName'. Use a group with a unique name. Exiting script."
  }
  $members = Get-MgGroupTransitiveMember -GroupId $groups[0].Id -All
  if ($EnableDebug) {
    Write-Host "[DEBUG] Azure AD Group '$GroupName' members (all object types): $(@($members).Count)"
  }
  $set = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
  foreach ($member in $members) {
    if ($member.AdditionalProperties["@odata.type"] -eq "#microsoft.graph.user" -and $member.AdditionalProperties["userPrincipalName"]) {
      [void]$set.Add([string]$member.AdditionalProperties["userPrincipalName"])
    }
  }
  if ($set.Count -eq 0) {
    throw "The Azure AD Group '$GroupName' does not contain any User Principal Names."
  }
  return ,$set
}

# Apply the include/exclude group filters to report rows.
function Select-InGroupScope {
  param ($Rows, [Parameter(Mandatory)][string]$Field)
  $selected = foreach ($row in @($Rows)) {
    $upn = [string]$row.$Field
    if ($null -ne $IncludeUpns -and -not $IncludeUpns.Contains($upn)) { continue }
    if ($null -ne $ExcludeUpns -and $ExcludeUpns.Contains($upn)) { continue }
    $row
  }
  return @($selected)
}

# Validate that Period (days) for historical reports is valid
# Must be: 7, 30, 90, or 180
$PeriodValues = @(7, 30, 90, 180)
if ($Period -notin $PeriodValues) {
    throw "Error: Period (days) needs to be: 7, 30, 90, or 180"
}

# Validate the required 'Microsoft.Graph.Reports' is installed
# and provide a user friendly message when it's not.
if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Reports)) {
  throw "The 'Microsoft.Graph.Reports' module is required for this script. Run the follow command to install: Install-Module Microsoft.Graph.Reports"
}

# Validate the required 'ExchangeOnlineManagement' is installed and provide a user friendly message when it's not.
# Require >= 3.4.0 to avoid the MSAL broker mismatch
# ("Method not found ... BrokerExtension.WithBroker(..., BrokerOptions)") seen when an older
# Microsoft.Identity.Client.dll is loaded into the session via stale modules.
$MinEXOModuleVersion = [version]'3.4.0'
$exoModule = Get-Module -ListAvailable -Name ExchangeOnlineManagement |
  Sort-Object Version -Descending | Select-Object -First 1
if (-not $exoModule) {
  throw "The 'ExchangeOnlineManagement' module is required for this script. Run the follow command to install: Install-Module ExchangeOnlineManagement -MinimumVersion $MinEXOModuleVersion"
}
if ($exoModule.Version -lt $MinEXOModuleVersion) {
  throw "The 'ExchangeOnlineManagement' module is version $($exoModule.Version), but $MinEXOModuleVersion or later is required to avoid an MSAL broker mismatch. Run: Update-Module ExchangeOnlineManagement -Force, then start a fresh PowerShell session."
}
$loadedExo = Get-Module -Name ExchangeOnlineManagement
if ($loadedExo -and $loadedExo.Version -lt $MinEXOModuleVersion) {
  throw "ExchangeOnlineManagement $($loadedExo.Version) is already loaded in this session. Start a fresh PowerShell session so version $($exoModule.Version) is used."
}

$AzureAdRequired = $PSBoundParameters.ContainsKey('ADGroup') -or $PSBoundParameters.ContainsKey('ExcludeADGroup')

if ($AzureAdRequired) {
  if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Groups)) {
    throw "The 'Microsoft.Graph.Groups' module is required for filtering by a specific Azure AD Group. Run the follow command to install: Install-Module Microsoft.Graph.Groups"
  }
}

# -NoWelcome and -ClientSecretCredential only exist in Microsoft Graph SDK v2 and later.
$mgConnectCmd = Get-Command Connect-MgGraph -ErrorAction SilentlyContinue
if (-not $mgConnectCmd) {
  throw "Connect-MgGraph was not found. Run: Install-Module Microsoft.Graph.Authentication"
}
$GraphSupportsNoWelcome = $mgConnectCmd.Parameters.ContainsKey('NoWelcome')

if ($UseDeviceAuth -and $NeedExo -and -not $UseAppAccess -and -not $ExoDeviceCodeSupported) {
  throw "-UseDeviceAuth `$true needs PowerShell 7 for the Exchange Online sign-in. Re-run in PowerShell 7 (pwsh), use -UseDeviceAuth `$false, or skip the per-mailbox steps with -SkipArchiveMailbox `$true."
}

# Load results from an earlier run (checked now so a bad path fails before any sign-in).
$ArchiveResume = Get-ResumeLookup -Path $ResumeArchiveCsv -Columns @('UserPrincipalName', 'ArchiveSize', 'ArchiveItems')
$RIFResume = Get-ResumeLookup -Path $ResumeRecoverableItemsCsv -Columns @('UserPrincipalName', 'RIFSize', 'RIFItems')

if ($UseAppAccess) {
    if (-not $mgConnectCmd.Parameters.ContainsKey('ClientSecretCredential')) {
        throw "App access needs Microsoft Graph PowerShell SDK v2 or later. Run: Update-Module Microsoft.Graph -Force, then start a fresh PowerShell session."
    }
    Write-Host "You have chosen to authenticate through App access for accessing Exchange Online."
    Write-Host "[INFO] Please enter app info to authenticate for Graph Access that has the following permissions: "
    Write-Host "'Reports.Read.All', 'User.Read.All', and 'Group.Read.All'."
    $tenantId = Read-Host -Prompt "Enter your Tenant ID"
    $clientId = Read-Host -Prompt "Enter your Azure AD Application Client ID"
    Write-Host "[INFO] Enter the app's client secret as the password in the next prompt."
    $ClientSecretCredential = Get-Credential -Credential $clientId

    if ($NeedExo) {
        # Exchange Online identifies the tenant by its primary .onmicrosoft.com domain for app-only connections.
        $exoOrganization = Read-Host -Prompt "Enter your tenant's primary .onmicrosoft.com domain, e.g. contoso.onmicrosoft.com (press Enter to use the Tenant ID instead)"
        if ([string]::IsNullOrWhiteSpace($exoOrganization)) { $exoOrganization = $tenantId }
        # Cached so the Exchange Online token can be refreshed without re-prompting.
        # GetNetworkCredential works in Windows PowerShell 5.1 and PowerShell 7.
        $script:ExoTenantId = $tenantId
        $script:ExoClientId = $clientId
        $script:ExoClientSecret = $ClientSecretCredential.GetNetworkCredential().Password
        $script:ExoOrganization = $exoOrganization.Trim()
    }

    try {
        $mgParams = @{ TenantId = $tenantId; ClientSecretCredential = $ClientSecretCredential; ErrorAction = 'Stop' }
        if ($GraphSupportsNoWelcome) { $mgParams.NoWelcome = $true }
        Connect-MgGraph @mgParams | Out-Null
    }
    catch {
        Write-Host "[ERROR] Unable to Connect to the Microsoft Graph PowerShell Module: $($_.Exception.Message)"
        return
    }
} else {
    Write-Host "You have chosen to authenticate through delegate user access for accessing Exchange Online."
    Write-Host "[INFO] Please authenticate through an user with the following permissions:"
    Write-Host "'Reports.Read.All', 'User.Read.All', and 'Group.Read.All'."
    try {
        Connect-GraphForSizing
    }
    catch {
        Write-Host "[ERROR] Unable to Connect to the Microsoft Graph PowerShell Module: $($_.Exception.Message)"
        return
    }
}
# The Exchange Online sign-in happens a little later, once the mailbox report shows
# whether the per-mailbox lookups can run at all.

# If AD Groups are provided, get the group membership info
$IncludeUpns = $null
$ExcludeUpns = $null
if ($PSBoundParameters.ContainsKey('ADGroup') -and $ADGroup) {
  Write-Host "Looking up AD Group users in: $ADGroup" -foregroundcolor green
  $IncludeUpns = Get-GroupUpnSet -GroupName $ADGroup
  Write-Host "# of Azure AD Group members found: $($IncludeUpns.Count)" -foregroundcolor green
  Write-Host "AD Group user principal names exported to CSV: $ADGroupCSVFilename" -foregroundcolor green
  @($IncludeUpns) | Set-Content -Path $ADGroupCSVFilename -Encoding UTF8
}
if ($PSBoundParameters.ContainsKey('ExcludeADGroup') -and $ExcludeADGroup) {
  Write-Host "Looking up AD Group users to exclude in: $ExcludeADGroup" -foregroundcolor green
  $ExcludeUpns = Get-GroupUpnSet -GroupName $ExcludeADGroup
  Write-Host "# of Azure AD Group members to exclude: $($ExcludeUpns.Count)" -foregroundcolor green
}
$AzureAdRequired = ($null -ne $IncludeUpns) -or ($null -ne $ExcludeUpns)

$GroupScopeLabel = ''
if ($null -ne $IncludeUpns) { $GroupScopeLabel = "(AD Group: $ADGroup)" }
if ($null -ne $ExcludeUpns) { $GroupScopeLabel = ("$GroupScopeLabel (excluding AD Group: $ExcludeADGroup)").Trim() }
$GroupScopeLabelHtml = [System.Net.WebUtility]::HtmlEncode($GroupScopeLabel)

if ($EnableDebug -and -not $UseAppAccess) {
  try {
    $user = Invoke-MgGraphRequest -Uri "https://graph.microsoft.com/v1.0/me"
    $permissions = Get-MgUserOauth2PermissionGrant -UserId $user.id
    Write-Host "[DEBUG] The authenticated user account has the following permissions:$($permissions.Scope)"
  }
  catch {
    Write-Host "[DEBUG] Could not read the signed-in user's permissions: $($_.Exception.Message)"
  }
}

Write-Host ""
Write-Host "The data gathered here is the same as in the M365 Admin Center" -foreground green
Write-Host "under Reports -> Usage -> <Workload> -> Usage Reports"
Write-Host "Microsoft metrics could differ a bit depending on what you are looking at"
Write-Host ""

### Exchange - Get reports for Exchange and process them
Write-Host "*** Retrieving usage info for: Exchange ***" -foregroundcolor green
Write-Host "Data will be gathered from the chart data and per-mailbox usage report" -foregroundcolor green

Write-Host "Getting chart data - this should match the chart for the Users drop-down and Total mailboxes" -foregroundcolor green
$ReportCSV = Get-MgReport -ReportName 'getMailboxUsageMailboxCounts' -Period $Period
Write-Host "Exchange chart CSV saved to: $ReportCSV" -foregroundcolor green
$ExchangeChartData = @(Import-Csv -Path $ReportCSV)
Write-Host "Total # of User (non-shared mailboxes) - chart data: $($ExchangeChartData[0].total)" -foregroundcolor green
Write-Host ""

# Get Exchange per user usage report
Write-Host "Getting the per-mailbox usage report - this should match the details in the Admin Center reports" -foregroundcolor green
$ExchangeDetailCSV = Get-MgReport -ReportName 'getMailboxUsageDetail' -Period $Period
Write-Host "Exchange per-mailbox usage CSV saved to: $ExchangeDetailCSV" -foregroundcolor green

$ExchangeUsageReport = @(Import-Csv -Path $ExchangeDetailCSV)
$ExchangeTotalUsersCount = $ExchangeUsageReport.Count
$ExchangeNonDeletedUsersCount = @($ExchangeUsageReport | Where-Object { $_.'Is Deleted' -eq 'FALSE' }).Count
$ExchangeDeletedUsersCount = @($ExchangeUsageReport | Where-Object { $_.'Is Deleted' -eq 'TRUE' }).Count

Write-Host "Total # of mailboxes - from usage report: $ExchangeTotalUsersCount"
Write-Host "Total # of deleted mailboxes - from usage report: $ExchangeDeletedUsersCount"
Write-Host "Total # of active (non-deleted) mailboxes - from usage report: $ExchangeNonDeletedUsersCount"
Write-Host "Now performing additional filtering..."
Write-Host ""

# List of all active (non-deleted) user mailboxes
$ExchangeUsageReportUsers = @($ExchangeUsageReport | Where-Object { $_.'Is Deleted' -eq 'FALSE' -and
  $_.'Recipient Type' -ne 'Shared'})

# Detect concealed user names in the usage reports (UPNs replaced by hashes). Group
# filtering and the per-mailbox Exchange lookups both need real UPNs.
$ReportNamesConcealed = $false
$sampleRows = @($ExchangeUsageReportUsers | Select-Object -First 200)
if ($sampleRows.Count -gt 0 -and @($sampleRows[0].PSObject.Properties.Name) -notcontains 'User Principal Name') {
  # A missing column is a different problem from concealed names; do not report it as one.
  throw "The mailbox usage report ($ExchangeDetailCSV) has no 'User Principal Name' column. Columns found: $(@($sampleRows[0].PSObject.Properties.Name) -join ', ')"
}
if ($sampleRows.Count -gt 0) {
  $noUpnCount = @($sampleRows | Where-Object { [string]$_.'User Principal Name' -notmatch '@' }).Count
  $ReportNamesConcealed = ($noUpnCount / $sampleRows.Count) -gt 0.5
}
$ConcealedSkippedExo = $false
if ($ReportNamesConcealed) {
  if ($AzureAdRequired) {
    Write-ConcealedNamesHelp -Field 'User Principal Name' -CsvPath $ExchangeDetailCSV
    throw "Error running script with Azure AD group option - user names in the usage reports are concealed. Exiting script."
  }
  if ($NeedExo) {
    Write-ConcealedNamesHelp -Field 'User Principal Name' -CsvPath $ExchangeDetailCSV -Level 'WARN'
    Write-Host "[WARN] The script will continue, but In Place Archive and Recoverable Items sizes need real user names and will be SKIPPED." -foregroundcolor yellow
    Write-Host "[WARN] The report will not include archive sizes. Turn the setting off and re-run to include them." -foregroundcolor yellow
    $SkipArchiveMailbox = $true
    $SkipRecoverableItems = $true
    $NeedExo = $false
    $ConcealedSkippedExo = $true
  } else {
    Write-Host "[INFO] The usage reports conceal user names. That does not affect this run."
  }
}

# Sign in to Exchange Online now that we know the per-mailbox lookups can run.
if ($NeedExo) {
  Connect-ExoForRun
  if (-not $script:ExoConnected) {
    Disconnect-MgGraph | Out-Null
    return
  }
}

if ($AzureAdRequired) {
  Write-Host "Filtering user mailboxes by Azure AD Group $GroupScopeLabel"
  $ExchangeUsageReportUsers = Select-InGroupScope -Rows $ExchangeUsageReportUsers -Field 'User Principal Name'
  if ($ExchangeUsageReportUsers.Count -eq 0) {
    Write-Host "[ERROR] No user mailboxes are left after applying the Azure AD Group filter" -foregroundcolor red
    Write-Host "[ERROR] Check the Azure AD group csv ($ADGroupCSVFilename) to see what users are part of the Azure AD Group" -foregroundcolor red
    throw "Error running script with Azure AD group option - could not find any matching users. Exiting script."
  }
  Write-Host "Matched $($ExchangeUsageReportUsers.Count) user mailboxes in scope" -foregroundcolor green
}

# List of all active (non-deleted) shared mailboxes (not filtered by group)
if ($SkipSharedMailbox -eq $false) {
  $ExchangeUsageReportShared = @($ExchangeUsageReport | Where-Object { $_.'Is Deleted' -eq 'FALSE' -and
    $_.'Recipient Type' -eq 'Shared'})
} else {
  $ExchangeUsageReportShared = @()
}
# Built after group filtering so the per-mailbox lookups follow the same scope.
$ExchangeActiveUsers = @($ExchangeUsageReportUsers) + @($ExchangeUsageReportShared)

# Calculate metrics for user mailboxes
$userMailboxStorageSum = [double](($ExchangeUsageReportUsers | Measure-Object -Property 'Storage Used (Byte)' -Sum).Sum)
$userMailboxItems = [double](($ExchangeUsageReportUsers | Measure-Object -Property 'Item Count' -Sum).Sum)

# Calculate metrics for shared mailboxes
if ($SkipSharedMailbox -eq $false) {
  $sharedMailboxStorageSum = [double](($ExchangeUsageReportShared | Measure-Object -Property 'Storage Used (Byte)' -Sum).Sum)
  $sharedMailboxItems = [double](($ExchangeUsageReportShared | Measure-Object -Property 'Item Count' -Sum).Sum)
} else {
  Write-Host "Skipping gathering Shared mailbox usage" -foregroundcolor green
  $sharedMailboxStorageSum = 0
  $sharedMailboxItems = 0
}

Write-Host "Total # of active user mailboxes - from usage report: $($ExchangeUsageReportUsers.Count)" -foregroundcolor green
Write-Host "Active users storage used (not including in-place archive, Recoverable Items Folder): $(Format-Size $userMailboxStorageSum) $capacityDisplay" -foregroundcolor green
Write-Host "Active users item count (not including in-place archive, Recoverable Items Folder): $userMailboxItems" -foregroundcolor green
Write-Host "Total # of active shared mailboxes - from usage report: $($ExchangeUsageReportShared.Count)" -foregroundcolor green
Write-Host "Shared mailboxes storage used: $(Format-Size $sharedMailboxStorageSum) $capacityDisplay" -foregroundcolor green
Write-Host "Shared mailboxes item count (not including in-place archive, Recoverable Items Folder): $sharedMailboxItems" -foregroundcolor green
Write-Host ""

Write-Host "Getting historical Exchange storage growth" -foregroundcolor green
$ReportCSV = Get-MgReport -ReportName 'getMailboxUsageStorage' -Period $Period
$CalculatedGrowth = Measure-AverageGrowth -ReportCSV $ReportCSV -ReportName 'Exchange'

$ExchangeDetails = [PSCustomObject] @{
  "Chart User Mailboxes" = $ExchangeChartData[0].total
  "Total Mailboxes" = $($ExchangeUsageReportUsers.Count + $ExchangeUsageReportShared.Count)
  "User Mailboxes" = $ExchangeUsageReportUsers.Count
  "User Storage Used No Archive" = $userMailboxStorageSum
  "User Items No Archive" = $userMailboxItems
  "Shared Mailboxes" = if ($SkipSharedMailbox -eq $false) { $ExchangeUsageReportShared.Count } else { "Skipped" }
  "Shared Storage Used No Archive" = if ($SkipSharedMailbox -eq $false) { $sharedMailboxStorageSum } else { '_' }
  "Shared Items No Archive" = if ($SkipSharedMailbox -eq $false) { $sharedMailboxItems } else { '_' }
  "Total Storage Used" = [double]($userMailboxStorageSum + $sharedMailboxStorageSum)
  "Total Items" = [double]($userMailboxItems + $sharedMailboxItems)
  "Calculated Growth %" = $CalculatedGrowth
}

### OneDrive - Get reports for OneDrive and process them
Write-Host "*** Retrieving usage info for: OneDrive ***" -foregroundcolor green
Write-Host "Data will be gathered from the chart data and per-account usage report" -foregroundcolor green

Write-Host "Getting chart data - this should match the chart for Total Accounts" -foregroundcolor green
$ReportCSV = Get-MgReport -ReportName 'getOneDriveUsageAccountCounts' -Period $Period
Write-Host "OneDrive account chart CSV saved to: $ReportCSV" -foregroundcolor green
$OneDriveChartAccount = @(Import-Csv -Path $ReportCSV)
Write-Host "Total # of OneDrive accounts - chart data: $($OneDriveChartAccount[0].total)" -foregroundcolor green
Write-Host ""

Write-Host "Getting chart data - this should match the chart for Total Storage" -foregroundcolor green
$ReportCSV = Get-MgReport -ReportName 'getOneDriveUsageStorage' -Period $Period
Write-Host "OneDrive storage chart CSV saved to: $ReportCSV" -foregroundcolor green
$OneDriveChartStorage = @(Import-Csv -Path $ReportCSV)
Write-Host "Total # of OneDrive storage - chart data: $(Format-Size $OneDriveChartStorage[0].'Storage Used (Byte)') $capacityDisplay" -foregroundcolor green
Write-Host ""

Write-Host "Getting chart data - this should match the chart for Total Files" -foregroundcolor green
$ReportCSV = Get-MgReport -ReportName 'getOneDriveUsageFileCounts' -Period $Period
Write-Host "OneDrive files chart CSV saved to: $ReportCSV" -foregroundcolor green
$OneDriveChartFiles = @(Import-Csv -Path $ReportCSV)
Write-Host "Total # of OneDrive files - chart data: $($OneDriveChartFiles[0].total)" -foregroundcolor green
Write-Host ""


Write-Host "Getting the per-account usage report - this should match the details in the Admin Center reports" -foregroundcolor green
Write-Host "However, this count may not match the Total count in the chart" -foregroundcolor green
$OneDriveDetailCSV = Get-MgReport -ReportName 'getOneDriveUsageAccountDetail' -Period $Period
Write-Host "OneDrive per-account usage CSV saved to: $OneDriveDetailCSV" -foregroundcolor green

$OneDriveUsageReport = @(Import-Csv -Path $OneDriveDetailCSV)
$OneDriveTotalUsersCount = $OneDriveUsageReport.Count
$OneDriveNonDeletedUsersCount = @($OneDriveUsageReport | Where-Object { $_.'Is Deleted' -eq 'FALSE' }).Count
$OneDriveDeletedUsersCount = @($OneDriveUsageReport | Where-Object { $_.'Is Deleted' -eq 'TRUE' }).Count

Write-Host "Total # of accounts - from usage report: $OneDriveTotalUsersCount"
Write-Host "Total # of deleted accounts - from usage report: $OneDriveDeletedUsersCount"
Write-Host "Total # of active (non-deleted) accounts - from usage report: $OneDriveNonDeletedUsersCount"
Write-Host "Now performing additional filtering..."
Write-Host ""

$OneDriveUsageReportAccounts = @($OneDriveUsageReport | Where-Object { $_.'Is Deleted' -eq 'FALSE' })

if ($AzureAdRequired) {
  Write-Host "Filtering OneDrive accounts by Azure AD Group $GroupScopeLabel"
  $sampleOwners = @($OneDriveUsageReportAccounts | Select-Object -First 200)
  if ($sampleOwners.Count -gt 0 -and
      (@($sampleOwners | Where-Object { [string]$_.'Owner Principal Name' -notmatch '@' }).Count / $sampleOwners.Count) -gt 0.5) {
    Write-ConcealedNamesHelp -Field 'Owner Principal Name' -CsvPath $OneDriveDetailCSV
    throw "Error running script with Azure AD group option - owner names in the OneDrive report are concealed. Exiting script."
  }
  $OneDriveUsageReportAccounts = Select-InGroupScope -Rows $OneDriveUsageReportAccounts -Field 'Owner Principal Name'
  if ($OneDriveUsageReportAccounts.Count -eq 0) {
    Write-Host "[ERROR] No OneDrive accounts are left after applying the Azure AD Group filter" -foregroundcolor red
    Write-Host "[ERROR] Check the Azure AD group csv ($ADGroupCSVFilename) to see what users are part of the Azure AD Group" -foregroundcolor red
    throw "Error running script with Azure AD group option - could not find any matching users. Exiting script."
  }
  Write-Host "Matched $($OneDriveUsageReportAccounts.Count) OneDrive accounts in scope" -foregroundcolor green
}

# Calculate metrics for OneDrive accounts
$oneDriveStorageSum = [double](($OneDriveUsageReportAccounts | Measure-Object -Property 'Storage Used (Byte)' -Sum).Sum)
$oneDriveFiles = [double](($OneDriveUsageReportAccounts | Measure-Object -Property 'File Count' -Sum).Sum)

Write-Host "Total # of Accounts - from usage report: $($OneDriveUsageReportAccounts.Count)" -foregroundcolor green
Write-Host "Accounts storage used: $(Format-Size $oneDriveStorageSum) $capacityDisplay" -foregroundcolor green
Write-Host "Accounts file count: $oneDriveFiles" -foregroundcolor green
Write-Host ""

Write-Host "Getting historical OneDrive storage growth" -foregroundcolor green
$ReportCSV = Get-MgReport -ReportName 'getOneDriveUsageStorage' -Period $Period
$CalculatedGrowth = Measure-AverageGrowth -ReportCSV $ReportCSV -ReportName 'OneDrive'

$OneDriveDetails = [PSCustomObject] @{
  "Chart Accounts" = $OneDriveChartAccount[0].total
  "Chart Storage Used" = $OneDriveChartStorage[0].'Storage Used (Byte)'
  "Chart Files" = $OneDriveChartFiles[0].total
  "Usage Accounts" = $OneDriveUsageReportAccounts.Count
  "Usage Account Storage Used" = $oneDriveStorageSum
  "Usage Account Files" = $oneDriveFiles
  "Calculated Growth %" = $CalculatedGrowth
}

# If an AD Group filter is used, assume each user is licensed so use that count
if ($AzureAdRequired) {
  $OneDriveDetails | Add-Member -MemberType NoteProperty -Name 'Accounts' -Value $OneDriveDetails.'Usage Accounts'
  $OneDriveDetails | Add-Member -MemberType NoteProperty -Name 'Storage Used' -Value $OneDriveDetails.'Usage Account Storage Used'
  $OneDriveDetails | Add-Member -MemberType NoteProperty -Name 'Total Files' -Value $OneDriveDetails.'Usage Account Files'
} else {
  # Otherwise, use the counts from the Chart
  $OneDriveDetails | Add-Member -MemberType NoteProperty -Name 'Accounts' -Value $OneDriveDetails.'Chart Accounts'
  $OneDriveDetails | Add-Member -MemberType NoteProperty -Name 'Storage Used' -Value $OneDriveDetails.'Chart Storage Used'
  $OneDriveDetails | Add-Member -MemberType NoteProperty -Name 'Total Files' -Value $OneDriveDetails.'Chart Files'
}

### SharePoint - Get reports for SharePoint and process them
Write-Host "*** Retrieving usage info for: SharePoint ***" -foregroundcolor green
Write-Host "Data will be gathered from the site usage report" -foregroundcolor green

Write-Host "Getting site usage report" -foregroundcolor green
$ReportCSV = Get-MgReport -ReportName 'getSharePointSiteUsageDetail' -Period $Period
Write-Host "SharePoint site usage CSV saved to: $ReportCSV" -foregroundcolor green
$SharePointUsageReport = @(Import-Csv -Path $ReportCSV)

$SharePointSitesCount = $SharePointUsageReport.Count
$SharePointNonDeletedSitesCount = @($SharePointUsageReport | Where-Object { $_.'Is Deleted' -eq 'FALSE' }).Count
$SharePointDeletedSitesCount = @($SharePointUsageReport | Where-Object { $_.'Is Deleted' -eq 'TRUE' }).Count

Write-Host "Total # of sites - from usage report: $SharePointSitesCount"
Write-Host "Total # of deleted sites - from usage report: $SharePointDeletedSitesCount"
Write-Host "Total # of active (non-deleted) sites - from usage report: $SharePointNonDeletedSitesCount"
Write-Host "Now performing additional filtering..."
Write-Host ""

$SharePointUsageReportSites = @($SharePointUsageReport | Where-Object { $_.'Is Deleted' -eq 'FALSE' })

# Calculate metrics for SharePoint sites
$sharePointStorageSum = [double](($SharePointUsageReportSites | Measure-Object -Property 'Storage Used (Byte)' -Sum).Sum)
$sharePointFiles = [double](($SharePointUsageReportSites | Measure-Object -Property 'File Count' -Sum).Sum)

Write-Host "Total # of SharePoint Sites - from usage report: $($SharePointUsageReportSites.Count)" -foregroundcolor green
Write-Host "SharePoint Sites storage used: $(Format-Size $sharePointStorageSum) $capacityDisplay" -foregroundcolor green
Write-Host "SharePoint Sites file count: $sharePointFiles" -foregroundcolor green
Write-Host ""

Write-Host "Getting historical SharePoint storage growth" -foregroundcolor green
$ReportCSV = Get-MgReport -ReportName 'getSharePointSiteUsageStorage' -Period $Period
$CalculatedGrowth = Measure-AverageGrowth -ReportCSV $ReportCSV -ReportName 'SharePoint'

$SharePointDetails = [PSCustomObject] @{
  "Sites" = $SharePointUsageReportSites.Count
  "Sites Storage Used" = $sharePointStorageSum
  "Account Files" = $sharePointFiles
  "Calculated Growth %" = $CalculatedGrowth
}

Write-Host "[INFO] Disconnecting from the Microsoft Graph API."
Disconnect-MgGraph | Out-Null

# Mailboxes that could not be measured by the per-mailbox Exchange lookups
$ExoFailures = [System.Collections.Generic.List[object]]::new()

# The Microsoft Exchange Reports do not contain In-Place Archive sizing information.
# We need to connect to the Exchange Online module to get this information.

$ArchiveMailboxes = @($ExchangeActiveUsers | Where-Object { $_.'Has Archive' -eq 'TRUE' })
$ArchiveMailboxesCount = $ArchiveMailboxes.Count
$ArchiveStopReason = $null
$ArchiveResumedCount = 0
$ArchiveAttemptFailed = 0
$ArchiveNotAttempted = 0
$RIFStopReason = $null
$RIFResumedCount = 0
$RIFAttemptFailed = 0
$RIFNotAttempted = 0

if ($SkipArchiveMailbox -eq $true) {
  Write-Host "Skipping gathering In Place Archive usage" -foregroundcolor green
  $ExchangeDetails | Add-Member -MemberType NoteProperty -Name 'Archive Mailboxes' -Value "Skipped ($ArchiveMailboxesCount)"
  $ExchangeDetails | Add-Member -MemberType NoteProperty -Name 'Archive Storage Used' -Value '-'
  $ExchangeDetails | Add-Member -MemberType NoteProperty -Name 'Archive Items' -Value '-'
} else {
  Write-Host "Now gathering In Place Archive usage" -foregroundcolor green
  Write-Host "This may take awhile since stats need to be gathered per mailbox" -foregroundcolor green
  Write-Host "Progress will be written as they are gathered; results are saved to $ArchiveStatsCsv" -foregroundcolor green
  Write-Host "If this keeps timing out, run the script with the -SkipArchiveMailbox `$true option" -foregroundcolor green
  # Use a generic List to avoid O(N^2) array re-allocation on +=. With tens of
  # thousands of mailboxes the array-append cost alone was hours.
  $ArchiveMailboxList = [System.Collections.Generic.List[object]]::new()
  Write-Host "Found $ArchiveMailboxesCount mailboxes with In Place Archives" -foregroundcolor green
  $CurrentMailboxNum = 0
  $consecutiveFailures = 0
  foreach ($mailbox in $ArchiveMailboxes) {
    if ($script:ExoStopReason) { $ArchiveStopReason = $script:ExoStopReason; break }
    if (($CurrentMailboxNum % 10) -eq 0) {
      Write-Host "[$CurrentMailboxNum / $ArchiveMailboxesCount] Processing mailboxes ..."
    }
    $CurrentMailboxNum += 1
    $CurrentUser = [string]$mailbox.'User Principal Name'

    # Already measured in an earlier run
    if ($ArchiveResume.ContainsKey($CurrentUser)) {
      $previous = $ArchiveResume[$CurrentUser]
      $ArchiveStats = [PSCustomObject] @{
        "UserPrincipalName" = $CurrentUser
        "ArchiveSize" = [long]$previous.ArchiveSize
        "ArchiveItems" = [long]$previous.ArchiveItems
      }
      [void]$ArchiveMailboxList.Add($ArchiveStats)
      $ArchiveStats | Export-Csv -Path $ArchiveStatsCsv -Append -NoTypeInformation
      $ArchiveResumedCount += 1
      continue
    }

    Update-ExoConnectionIfDue
    if ($script:ExoStopReason) { $ArchiveStopReason = $script:ExoStopReason; break }
    try {
      $ArchiveMailboxStats = Invoke-ExoWithRetry { Get-EXOMailboxStatistics -Archive -Identity $CurrentUser -ErrorAction Stop }
      $ArchiveSize = ConvertTo-ByteCount $ArchiveMailboxStats.TotalItemSize
      if ($null -eq $ArchiveSize) {
        throw "Could not read archive size (TotalItemSize='$($ArchiveMailboxStats.TotalItemSize)')"
      }
      $ArchiveStats = [PSCustomObject] @{
        "UserPrincipalName" = $CurrentUser
        "ArchiveSize" = $ArchiveSize
        "ArchiveItems" = [long]$ArchiveMailboxStats.ItemCount
      }
      [void]$ArchiveMailboxList.Add($ArchiveStats)
      $ArchiveStats | Export-Csv -Path $ArchiveStatsCsv -Append -NoTypeInformation
      $consecutiveFailures = 0
    } catch {
      $errorText = $_.Exception.Message
      $ArchiveAttemptFailed += 1
      if (Test-ArchiveMissingError -Message $errorText) {
        # Flagged as having an archive in the report, but no archive is provisioned. Not a failure.
        [void]$ExoFailures.Add([PSCustomObject]@{ Stage = 'ArchiveNotProvisioned'; UserPrincipalName = $CurrentUser; Error = $errorText })
        $consecutiveFailures = 0
      } else {
        [void]$ExoFailures.Add([PSCustomObject]@{ Stage = 'Archive'; UserPrincipalName = $CurrentUser; Error = $errorText })
        Write-Host "[WARN] Error getting archive info for mailbox: $CurrentUser - $errorText" -foregroundcolor yellow
        $consecutiveFailures += 1
        if ($script:ExoStopReason) { $ArchiveStopReason = $script:ExoStopReason; break }
        if ($consecutiveFailures -ge $MaxConsecutiveFailures) {
          $ArchiveStopReason = "$MaxConsecutiveFailures archive lookups in a row failed (last error: $errorText)"
          break
        }
      }
    }
  }
  $ArchiveNotAttempted = $ArchiveMailboxesCount - $ArchiveMailboxList.Count - $ArchiveAttemptFailed
  if ($ArchiveStopReason) {
    Write-Host "[ERROR] In Place Archive collection stopped early: $ArchiveStopReason" -foregroundcolor red
    Write-Host "[ERROR] $ArchiveNotAttempted mailboxes were not attempted. Fix the cause, then re-run with: -ResumeArchiveCsv `"$ArchiveStatsCsv`"" -foregroundcolor red
  }
  if ($ArchiveResumedCount -gt 0) {
    Write-Host "Reused $ArchiveResumedCount archive results from $ResumeArchiveCsv" -foregroundcolor green
  }
  $ArchiveBytes = [double](($ArchiveMailboxList | Measure-Object -Property 'ArchiveSize' -Sum).Sum)
  $ArchiveItems = [double](($ArchiveMailboxList | Measure-Object -Property 'ArchiveItems' -Sum).Sum)
  Write-Host "Finished gathering stats on mailboxes with In Place Archive" -foregroundcolor green
  Write-Host "Total # of mailboxes with In Place Archive: $ArchiveMailboxesCount (measured: $($ArchiveMailboxList.Count))" -foregroundcolor green
  Write-Host "Total size of measured In Place Archives: $(Format-Size $ArchiveBytes) $capacityDisplay" -foregroundcolor green
  Write-Host "Total # of items in measured In Place Archives: $ArchiveItems" -foregroundcolor green

  $ExchangeDetails | Add-Member -MemberType NoteProperty -Name 'Archive Mailboxes' -Value $ArchiveMailboxList.Count
  $ExchangeDetails | Add-Member -MemberType NoteProperty -Name 'Archive Storage Used' -Value $ArchiveBytes
  $ExchangeDetails | Add-Member -MemberType NoteProperty -Name 'Archive Items' -Value $ArchiveItems
  $ExchangeDetails.'Total Storage Used' = $ExchangeDetails.'Total Storage Used' + $ArchiveBytes
  $ExchangeDetails.'Total Items' = $ExchangeDetails.'Total Items' + $ArchiveItems
}

# The Microsoft Exchange Reports do not contain Recoverable Items sizing information.
# We need to connect to the Exchange Online module to get this information.

if ($SkipRecoverableItems -eq $true) {
    Write-Host "Skipping gathering Recoverable Items usage" -foregroundcolor green
    $ExchangeDetails | Add-Member -MemberType NoteProperty -Name 'Recoverable Items' -Value "Skipped"
    $ExchangeDetails | Add-Member -MemberType NoteProperty -Name 'Recoverable Items Used' -Value '-'
    $ExchangeDetails | Add-Member -MemberType NoteProperty -Name 'Recoverable Items Count' -Value '-'
} else {
    Write-Host "Now gathering Recoverable Items usage" -foregroundcolor green
    Write-Host "This may take awhile since stats need to be gathered per mailbox" -foregroundcolor green
    Write-Host "Progress will be written as they are gathered; results are saved to $RIFStatsCsv" -foregroundcolor green
    Write-Host "If this keeps timing out, run the script with the -SkipRecoverableItems `$true option" -foregroundcolor green
    Write-Host "[INFO] Retrieving all Exchange Mailbox Recoverable Items sizing"

    $RIFMailboxList = [System.Collections.Generic.List[object]]::new()
    $ActiveMailboxesCount = $ExchangeActiveUsers.Count
    Write-Host "Found $ActiveMailboxesCount mailboxes to check for Recoverable Items" -ForegroundColor Green
    $CurrentMailboxNum = 0
    $consecutiveFailures = 0
    foreach ($mailbox in $ExchangeActiveUsers) {
        if ($script:ExoStopReason) { $RIFStopReason = $script:ExoStopReason; break }
        if (($CurrentMailboxNum % 10) -eq 0) {
            Write-Host "[$CurrentMailboxNum / $ActiveMailboxesCount] Processing mailboxes ..."
        }
        $CurrentMailboxNum += 1
        $CurrentUser = [string]$mailbox.'User Principal Name'
        $IncludeArchive = ($mailbox.'Has Archive' -eq 'TRUE')

        # Already measured in an earlier run
        if ($RIFResume.ContainsKey($CurrentUser)) {
            $previous = $RIFResume[$CurrentUser]
            $RIFStats = [PSCustomObject] @{
                "UserPrincipalName" = $CurrentUser
                "RIFSize" = [long]$previous.RIFSize
                "RIFItems" = [long]$previous.RIFItems
            }
            [void]$RIFMailboxList.Add($RIFStats)
            $RIFStats | Export-Csv -Path $RIFStatsCsv -Append -NoTypeInformation
            $RIFResumedCount += 1
            continue
        }

        Update-ExoConnectionIfDue
        if ($script:ExoStopReason) { $RIFStopReason = $script:ExoStopReason; break }
        try {
            $RIFStats = Invoke-ExoWithRetry { Get-RecoverableItemsInfo -Mailbox $CurrentUser -IncludeArchiveMailbox $IncludeArchive -EnableDebug $EnableDebug }
            [void]$RIFMailboxList.Add($RIFStats)
            $RIFStats | Export-Csv -Path $RIFStatsCsv -Append -NoTypeInformation
            $consecutiveFailures = 0
        } catch {
            $errorText = $_.Exception.Message
            $RIFAttemptFailed += 1
            [void]$ExoFailures.Add([PSCustomObject]@{ Stage = 'RecoverableItems'; UserPrincipalName = $CurrentUser; Error = $errorText })
            Write-Host "[WARN] Error getting Recoverable Items info for mailbox: $CurrentUser - $errorText" -foregroundcolor yellow
            $consecutiveFailures += 1
            if ($script:ExoStopReason) { $RIFStopReason = $script:ExoStopReason; break }
            if ($consecutiveFailures -ge $MaxConsecutiveFailures) {
                $RIFStopReason = "$MaxConsecutiveFailures Recoverable Items lookups in a row failed (last error: $errorText)"
                break
            }
        }
    }
    $RIFNotAttempted = $ActiveMailboxesCount - $RIFMailboxList.Count - $RIFAttemptFailed
    if ($RIFStopReason) {
        Write-Host "[ERROR] Recoverable Items collection stopped early: $RIFStopReason" -foregroundcolor red
        Write-Host "[ERROR] $RIFNotAttempted mailboxes were not attempted. Fix the cause, then re-run with: -ResumeRecoverableItemsCsv `"$RIFStatsCsv`"" -foregroundcolor red
    }
    if ($RIFResumedCount -gt 0) {
        Write-Host "Reused $RIFResumedCount Recoverable Items results from $ResumeRecoverableItemsCsv" -foregroundcolor green
    }

    $RIFBytes = [double](($RIFMailboxList | Measure-Object -Property 'RIFSize' -Sum).Sum)
    $RIFItems = [double](($RIFMailboxList | Measure-Object -Property 'RIFItems' -Sum).Sum)
    Write-Host "Finished gathering stats on mailboxes with Recoverable Items" -foregroundcolor green
    Write-Host "Total # of mailboxes measured for Recoverable Items: $($RIFMailboxList.Count) of $ActiveMailboxesCount" -foregroundcolor green
    Write-Host "Total size of Recoverable Items: $(Format-Size $RIFBytes) $capacityDisplay" -foregroundcolor green
    Write-Host "Total # of items in Recoverable Items: $RIFItems" -foregroundcolor green

    $ExchangeDetails | Add-Member -MemberType NoteProperty -Name 'Recoverable Items' -Value $RIFMailboxList.Count
    $ExchangeDetails | Add-Member -MemberType NoteProperty -Name 'Recoverable Items Used' -Value $RIFBytes
    $ExchangeDetails | Add-Member -MemberType NoteProperty -Name 'Recoverable Items Count' -Value $RIFItems
    $ExchangeDetails.'Total Storage Used' = $ExchangeDetails.'Total Storage Used' + $RIFBytes
    $ExchangeDetails.'Total Items' = $ExchangeDetails.'Total Items' + $RIFItems
}

if ($script:ExoConnected) {
  try { Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue | Out-Null } catch { }
}

$ReportNotes = ''
if ($ExoFailures.Count -gt 0) {
  $ExoFailures | Export-Csv -Path $ExoFailuresCsv -NoTypeInformation
}
$realFailures = @($ExoFailures | Where-Object { $_.Stage -ne 'ArchiveNotProvisioned' })
$notProvisioned = @($ExoFailures | Where-Object { $_.Stage -eq 'ArchiveNotProvisioned' }).Count
if ($realFailures.Count -gt 0) {
  $failedMailboxes = @($realFailures | Select-Object -ExpandProperty UserPrincipalName -Unique).Count
  Write-Host "[WARN] $($realFailures.Count) per-mailbox lookups failed ($failedMailboxes mailboxes). They are NOT included in the totals." -foregroundcolor yellow
  Write-Host "[WARN] See $ExoFailuresCsv for the list and errors." -foregroundcolor yellow
  $ReportNotes += " | Warning: $failedMailboxes mailbox(es) could not be measured and are not included in archive/Recoverable Items totals"
}
if ($notProvisioned -gt 0) {
  Write-Host "[INFO] $notProvisioned mailboxes are flagged as having an archive but none is provisioned (listed in $ExoFailuresCsv)."
}
if ($ArchiveStopReason) {
  $ReportNotes += " | INCOMPLETE: In Place Archive collection stopped early; $ArchiveNotAttempted mailbox(es) not attempted"
}
if ($RIFStopReason) {
  $ReportNotes += " | INCOMPLETE: Recoverable Items collection stopped early; $RIFNotAttempted mailbox(es) not attempted"
}
if ($ConcealedSkippedExo) {
  $ReportNotes += " | Per-mailbox archive/Recoverable Items lookups skipped: report user names are concealed"
}
$ReportNotes = [System.Net.WebUtility]::HtmlEncode($ReportNotes)

Write-Host "Calculating # of license needed:"
Write-Host "Exchange user mailboxes: $($ExchangeDetails.'User Mailboxes')"
Write-Host "Exchange shared mailboxes: $($ExchangeDetails.'Shared Mailboxes')"
Write-Host "OneDrive accounts: $($OneDriveDetails.'Accounts')"
[int]$UserLicensesRequired = $($ExchangeDetails.'User Mailboxes')
if ($SkipSharedMailbox -eq $false -and [int]$ExchangeDetails.'Shared Mailboxes' -gt $UserLicensesRequired) {
  $UserLicensesRequired = $ExchangeDetails.'Shared Mailboxes'
}
if ([int]$OneDriveDetails.'Accounts' -gt $UserLicensesRequired) {
  $UserLicensesRequired = $OneDriveDetails.'Accounts'
}
Write-Host "# of licenses required: $UserLicensesRequired" -foregroundcolor green

$totalStorage = [double]$ExchangeDetails.'Total Storage Used' + [double]$OneDriveDetails.'Storage Used' +
  [double]$SharePointDetails.'Sites Storage Used'
$totalItems = [double]$ExchangeDetails.'Total Items' + [double]$OneDriveDetails.'Total Files' +
  [double]$SharePointDetails.'Account Files'

Write-Host "Total storage: $(Format-Size $totalStorage) $capacityDisplay; total items and files: $totalItems" -foregroundcolor green

#region HTML Code for Output
$HTML_CODE = @"
<!DOCTYPE html>

<html>
<!---->
<!---->
<link rel="stylesheet" href="https://www.w3schools.com/w3css/4/w3.css">

<head>
    <meta charset="utf-8">
    <style>
        body {
            background-color: #f4f4f4
        }

        .card-container {
            display: flex;
            width: 100%;
            align-items: center;
            justify-content: center;
            padding-bottom: 20px;
        }

        .card-header {
            display: flex;
        }

        .card-header-logo {
            flex-grow: 1;
        }

        .rubrik-snowflake {
            padding-top: 15px;
        }

        .card-header-text {
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 1.9rem;
            line-height: 2.4rem;
        }

        .navigation-bar {
            display: flex;
            background-color: #060745;
            width: 100%;
            top: 0;
            left: 0;
            position: fixed;
            max-height: 82px;
        }

        .logo {
            padding-top: 20px;
            padding-left: 10px;
            display: block;
            max-width: 150px;

        }

        .nav-bar-text {
            padding-top: 12px;
            flex-grow: 1;
            display: flex;
            color: white;
            align-items: center;
            justify-content: center;
            font-size: 1.9rem;
            line-height: 2.4rem;
            margin-bottom: 20px;
            margin-top: 0;

        }

        .rubrik-logo path {
            fill: white;
        }

        .margin {
            padding-bottom: 130px;
        }

        .card {
            box-shadow: 0 4px 10px 0 rgb(0 0 0 / 20%), 0 4px 20px 0 rgb(0 0 0 / 19%);
            width: 98%;
            padding: 0.01em 16px;

        }

        .styled-table {
            margin: 25px 0;
            width: 100%;

        }

        .styled-table thead tr {
            text-align: left;
        }

        .styled-table th,
        .styled-table td {
            padding: 12px 15px;
        }
    </style>
</head>

<body>
    <div class="navigation-bar">
        <div class="logo">
            <svg class="rubrik-logo" width=auto height="82">
                <defs>
                    <style>
                        .cls-1 {
                            fill: #fff
                        }

                        .cls-1,
                        .cls-2 {
                            fill-rule: evenodd
                        }
                    </style>
                    <mask id="mask" x="13.3" y="0" width="12.35" height="12.27" maskUnits="userSpaceOnUse">
                        <g transform="translate(-.31 -.22)">
                            <g id="mask-2">
                                <path id="path-1" class="cls-1"
                                    d="M19.51.22a.83.83 0 0 0-.32.2l-5.34 5.32a.84.84 0 0 0 0 1.19l5.34 5.32a.84.84 0 0 0 1.19 0l5.33-5.32a.84.84 0 0 0 0-1.19L20.38.42a.83.83 0 0 0-.32-.2h-.55z">
                                </path>
                            </g>
                        </g>
                    </mask>
                    <mask id="mask-2-2" x="13.3" y="26.53" width="12.35" height="12.25" maskUnits="userSpaceOnUse">
                        <g transform="translate(-.31 -.22)">
                            <g id="mask-4">
                                <path id="path-3" class="cls-1"
                                    d="M19.19 27l-5.34 5.32a.83.83 0 0 0 0 1.18l5.34 5.33a.85.85 0 0 0 .25.17h.69a.85.85 0 0 0 .25-.17l5.33-5.33a.83.83 0 0 0 0-1.18L20.38 27a.82.82 0 0 0-.6-.25.81.81 0 0 0-.59.25">
                                </path>
                            </g>
                        </g>
                    </mask>
                    <mask id="mask-3" x="26.6" y="13.22" width="12.35" height="12.32" maskUnits="userSpaceOnUse">
                        <g transform="translate(-.31 -.22)">
                            <g id="mask-6">
                                <path id="path-5" class="cls-1"
                                    d="M32.49 13.69L27.15 19a.86.86 0 0 0 0 1.19l5.34 5.32a.84.84 0 0 0 1.19 0L39 20.2a.84.84 0 0 0 0-1.2l-5.33-5.32a.84.84 0 0 0-.59-.24.85.85 0 0 0-.6.24">
                                </path>
                            </g>
                        </g>
                    </mask>
                    <mask id="mask-4-2" x="9.63" y="33.2" width="3.17" height="4.57" maskUnits="userSpaceOnUse">
                        <g transform="translate(-.31 -.22)">
                            <g id="mask-8">
                                <path id="path-7" class="cls-1"
                                    d="M12.51 33.61L10.14 36a.59.59 0 0 0 .15 1l2 1a.52.52 0 0 0 .78-.52v-3.63c0-.28-.1-.43-.25-.43a.53.53 0 0 0-.35.19">
                                </path>
                            </g>
                        </g>
                    </mask>
                    <mask id="mask-5" x="26.15" y="33.2" width="3.17" height="4.57" maskUnits="userSpaceOnUse">
                        <g transform="translate(-.31 -.22)">
                            <g id="mask-10">
                                <path id="path-9" class="cls-1"
                                    d="M26.46 33.85v3.56a.52.52 0 0 0 .77.52l2.05-1a.59.59 0 0 0 .14-1l-2.37-2.36a.52.52 0 0 0-.34-.19c-.15 0-.25.15-.25.43">
                                </path>
                            </g>
                        </g>
                    </mask>
                    <mask id="mask-6-2" x="26.15" y="26.04" width="6.49" height="6.48" maskUnits="userSpaceOnUse">
                        <g transform="translate(-.31 -.22)">
                            <g id="mask-12">
                                <path id="path-11" class="cls-1"
                                    d="M27.3 26.27a.84.84 0 0 0-.84.83v4.8a.85.85 0 0 0 .84.84h4.81a.85.85 0 0 0 .89-.84v-4.8a.84.84 0 0 0-.84-.83H27.3z">
                                </path>
                            </g>
                        </g>
                    </mask>
                    <mask id="mask-7" x="33.32" y="9.56" width="4.58" height="3.17" maskUnits="userSpaceOnUse">
                        <g transform="translate(-.31 -.22)">
                            <g id="mask-14">
                                <path id="path-13" class="cls-1"
                                    d="M36.19 10l-2.38 2.37c-.32.32-.21.59.25.59h3.57a.53.53 0 0 0 .52-.78l-1-2a.62.62 0 0 0-.54-.36.65.65 0 0 0-.45.21">
                                </path>
                            </g>
                        </g>
                    </mask>
                    <mask id="mask-8-2" x="26.15" y="1" width="3.17" height="4.57" maskUnits="userSpaceOnUse">
                        <g transform="translate(-.31 -.22)">
                            <g id="mask-16">
                                <path id="path-15" class="cls-1"
                                    d="M26.46 1.8v3.56c0 .46.26.57.59.25l2.37-2.37a.59.59 0 0 0-.14-1l-2.05-1a.55.55 0 0 0-.23-.01.5.5 0 0 0-.5.57">
                                </path>
                            </g>
                        </g>
                    </mask>
                    <mask id="mask-9" x="1.05" y="9.56" width="4.58" height="3.17" maskUnits="userSpaceOnUse">
                        <g transform="translate(-.31 -.22)">
                            <g id="mask-18">
                                <path id="path-17" class="cls-1"
                                    d="M2.39 10.14l-1 2a.52.52 0 0 0 .52.78H5.5c.47 0 .58-.27.25-.59L3.38 10a.65.65 0 0 0-.46-.21.59.59 0 0 0-.53.36">
                                </path>
                            </g>
                        </g>
                    </mask>
                    <mask id="mask-10-2" x="6.31" y="6.25" width="6.49" height="6.48" maskUnits="userSpaceOnUse">
                        <g transform="translate(-.31 -.22)">
                            <g id="mask-20">
                                <path id="path-19" class="cls-1"
                                    d="M7.46 6.47a.85.85 0 0 0-.84.84v4.8a.85.85 0 0 0 .84.84h4.81a.85.85 0 0 0 .84-.84v-4.8a.85.85 0 0 0-.84-.84H7.46z">
                                </path>
                            </g>
                        </g>
                    </mask>
                    <mask id="mask-11" x="9.63" y="1" width="3.17" height="4.57" maskUnits="userSpaceOnUse">
                        <g transform="translate(-.31 -.22)">
                            <g id="mask-22">
                                <path id="path-21" class="cls-1"
                                    d="M12.33 1.29l-2 1a.59.59 0 0 0-.15 1l2.37 2.37c.33.32.6.21.6-.25V1.8a.51.51 0 0 0-.5-.57.74.74 0 0 0-.28.06">
                                </path>
                            </g>
                        </g>
                    </mask>
                    <mask id="mask-12-2" x="33.32" y="26.04" width="4.58" height="3.17" maskUnits="userSpaceOnUse">
                        <g transform="translate(-.31 -.22)">
                            <g id="mask-24">
                                <path id="path-23" class="cls-1"
                                    d="M34.06 26.27c-.46 0-.57.26-.25.59l2.38 2.37a.6.6 0 0 0 1-.15l1-2a.52.52 0 0 0-.52-.77h-3.61z">
                                </path>
                            </g>
                        </g>
                    </mask>
                    <mask id="mask-13" x="6.31" y="26.04" width="6.49" height="6.48" maskUnits="userSpaceOnUse">
                        <g transform="translate(-.31 -.22)">
                            <g id="mask-26">
                                <path id="path-25" class="cls-1"
                                    d="M7.46 26.27a.84.84 0 0 0-.84.83v4.8a.85.85 0 0 0 .84.84h4.81a.85.85 0 0 0 .84-.84v-4.8a.84.84 0 0 0-.84-.83H7.46z">
                                </path>
                            </g>
                        </g>
                    </mask>
                    <mask id="mask-14-2" x="1.05" y="26.04" width="4.58" height="3.17" maskUnits="userSpaceOnUse">
                        <g transform="translate(-.31 -.22)">
                            <g id="mask-28">
                                <path id="path-27" class="cls-1"
                                    d="M1.94 26.27a.52.52 0 0 0-.52.77l1 2a.59.59 0 0 0 1 .15l2.37-2.37c.33-.33.22-.59-.25-.59h-3.6z">
                                </path>
                            </g>
                        </g>
                    </mask>
                    <mask id="mask-15" x="26.15" y="6.25" width="6.49" height="6.48" maskUnits="userSpaceOnUse">
                        <g transform="translate(-.31 -.22)">
                            <g id="mask-30">
                                <path id="path-29" class="cls-1"
                                    d="M27.3 6.47a.85.85 0 0 0-.84.84v4.8a.85.85 0 0 0 .84.84h4.81a.85.85 0 0 0 .84-.84v-4.8a.85.85 0 0 0-.84-.84H27.3z">
                                </path>
                            </g>
                        </g>
                    </mask>
                    <mask id="mask-16-2" x="0" y="13.22" width="12.35" height="12.32" maskUnits="userSpaceOnUse">
                        <g transform="translate(-.31 -.22)">
                            <g id="mask-32">
                                <path id="path-31" class="cls-1"
                                    d="M5.89 13.69L.55 19a.84.84 0 0 0 0 1.19l5.34 5.32a.84.84 0 0 0 1.19 0l5.33-5.32a.84.84 0 0 0 0-1.19l-5.33-5.31a.85.85 0 0 0-.6-.24.84.84 0 0 0-.59.24">
                                </path>
                            </g>
                        </g>
                    </mask>
                </defs>
                <g id="Symbols">
                    <g class="svgName">
                        <path class="name r" id="Fill-57"
                            d="M58 12.6c-1.58 0-2.29.43-3.74 2.16V14c0-.91-.12-1-1-1h-.74c-.91 0-1 .12-1 1v14.28c0 .9.12 1 1 1h.74c.91 0 1-.12 1-1V20.7a8.24 8.24 0 0 1 .63-3.93A3.06 3.06 0 0 1 58 15.31a3.8 3.8 0 0 1 .8.22.42.42 0 0 0 .31 0 .54.54 0 0 0 .24-.21 4.5 4.5 0 0 0 .39-.67l.23-.45a2.24 2.24 0 0 0 .28-.67c0-.51-1-.94-2.24-.94"
                            transform="translate(-.31 -.22)"></path>
                        <path class="name u" id="Fill-59"
                            d="M66.09 22.5a6.61 6.61 0 0 0 .51 3.07 3.87 3.87 0 0 0 6.34 0 6.61 6.61 0 0 0 .51-3.07V14c0-.91.12-1 1-1h.75c.9 0 1 .12 1 1v8.8c0 2.39-.39 3.69-1.49 4.91a7.1 7.1 0 0 1-10 0c-1.1-1.22-1.49-2.52-1.49-4.91V14c0-.91.11-1 1-1h.75c.9 0 1 .12 1 1z"
                            transform="translate(-.31 -.22)"></path>
                        <path class="name b" id="Fill-61"
                            d="M83.42 21.13c0 3.61 2.24 6.09 5.47 6.09s5.35-2.6 5.35-6.17a5.54 5.54 0 0 0-5.39-5.86c-3.19 0-5.43 2.44-5.43 5.94zm.2-5.82a7 7 0 0 1 5.7-2.67c4.49 0 7.79 3.58 7.79 8.49s-3.34 8.64-7.87 8.64a6.89 6.89 0 0 1-5.62-2.71v1.22c0 .9-.12 1-1 1h-.74c-.91 0-1-.12-1-1V1.68c0-.9.12-1 1-1h.74c.91 0 1 .12 1 1z"
                            transform="translate(-.31 -.22)"></path>
                        <path class="name r" id="Fill-55"
                            d="M107.72 12.6c-1.57 0-2.28.43-3.74 2.16V14c0-.91-.12-1-1-1h-.75c-.9 0-1 .12-1 1v14.28c0 .9.12 1 1 1h.77c.9 0 1-.12 1-1V20.7a8.37 8.37 0 0 1 .63-3.93 3.07 3.07 0 0 1 3.1-1.46 3.8 3.8 0 0 1 .8.22.42.42 0 0 0 .31 0 .63.63 0 0 0 .25-.21 4.44 4.44 0 0 0 .38-.67l.24-.45a2.42 2.42 0 0 0 .27-.67c0-.51-1-.94-2.24-.94"
                            transform="translate(-.31 -.22)"></path>
                        <path class="name i" id="Fill-63"
                            d="M116.4 28.28c0 .9-.12 1-1 1h-.75c-.9 0-1-.12-1-1V14c0-.91.12-1 1-1h.75c.9 0 1 .12 1 1zm.6-21.45a2 2 0 1 1-2-2 2 2 0 0 1 2 2z"
                            transform="translate(-.31 -.22)"></path>
                        <path class="name k" id="Fill-65"
                            d="M129.84 13.47c.47-.48.47-.48 1.14-.48h1.22c.71 0 1 .2 1 .63 0 .16-.15.4-.47.71L127.08 20l7.13 8c.27.36.43.59.43.75 0 .39-.32.59-1 .59h-1.24c-.71 0-.71 0-1.14-.51l-6.14-6.92-.71.71v5.7c0 .9-.12 1-1 1h-.75c-.91 0-1-.12-1-1V1.68c0-.9.12-1 1-1h.75c.9 0 1 .12 1 1V19z"
                            transform="translate(-.31 -.22)"></path>
                    </g>
                    <g class="svgLogo">
                        <g mask="url(#mask)">
                            <path id="Fill-68" class="cls-2"
                                d="M19.51.22a.83.83 0 0 0-.32.2l-5.34 5.32a.84.84 0 0 0 0 1.19l5.34 5.32a.84.84 0 0 0 1.19 0l5.33-5.32a.84.84 0 0 0 0-1.19L20.38.42a.83.83 0 0 0-.32-.2h-.55z"
                                transform="translate(-.31 -.22)"></path>
                        </g>
                        <g mask="url(#mask-2-2)">
                            <path id="Fill-71" class="cls-2"
                                d="M19.19 27l-5.34 5.32a.83.83 0 0 0 0 1.18l5.34 5.33a.85.85 0 0 0 .25.17h.69a.85.85 0 0 0 .25-.17l5.33-5.33a.83.83 0 0 0 0-1.18L20.38 27a.82.82 0 0 0-.6-.25.81.81 0 0 0-.59.25"
                                transform="translate(-.31 -.22)"></path>
                        </g>
                        <g mask="url(#mask-3)">
                            <path id="Fill-74" class="cls-2"
                                d="M32.49 13.69L27.15 19a.86.86 0 0 0 0 1.19l5.34 5.32a.84.84 0 0 0 1.19 0L39 20.2a.84.84 0 0 0 0-1.2l-5.33-5.32a.84.84 0 0 0-.59-.24.85.85 0 0 0-.6.24"
                                transform="translate(-.31 -.22)"></path>
                        </g>
                        <g mask="url(#mask-4-2)">
                            <path id="Fill-77" class="cls-2"
                                d="M12.51 33.61L10.14 36a.59.59 0 0 0 .15 1l2 1a.52.52 0 0 0 .78-.52v-3.63c0-.28-.1-.43-.25-.43a.53.53 0 0 0-.35.19"
                                transform="translate(-.31 -.22)"></path>
                        </g>
                        <g mask="url(#mask-5)">
                            <path id="Fill-80" class="cls-2"
                                d="M26.46 33.85v3.56a.52.52 0 0 0 .77.52l2.05-1a.59.59 0 0 0 .14-1l-2.37-2.36a.52.52 0 0 0-.34-.19c-.15 0-.25.15-.25.43"
                                transform="translate(-.31 -.22)"></path>
                        </g>
                        <g mask="url(#mask-6-2)">
                            <path id="Fill-83" class="cls-2"
                                d="M27.3 26.27a.84.84 0 0 0-.84.83v4.8a.85.85 0 0 0 .84.84h4.81a.85.85 0 0 0 .89-.84v-4.8a.84.84 0 0 0-.84-.83H27.3z"
                                transform="translate(-.31 -.22)"></path>
                        </g>
                        <g mask="url(#mask-7)">
                            <path id="Fill-86" class="cls-2"
                                d="M36.19 10l-2.38 2.37c-.32.32-.21.59.25.59h3.57a.53.53 0 0 0 .52-.78l-1-2a.62.62 0 0 0-.54-.36.65.65 0 0 0-.45.21"
                                transform="translate(-.31 -.22)"></path>
                        </g>
                        <g mask="url(#mask-8-2)">
                            <path id="Fill-89" class="cls-2"
                                d="M26.46 1.8v3.56c0 .46.26.57.59.25l2.37-2.37a.59.59 0 0 0-.14-1l-2.05-1a.55.55 0 0 0-.23-.01.5.5 0 0 0-.5.57"
                                transform="translate(-.31 -.22)"></path>
                        </g>
                        <g mask="url(#mask-9)">
                            <path id="Fill-92" class="cls-2"
                                d="M2.39 10.14l-1 2a.52.52 0 0 0 .52.78H5.5c.47 0 .58-.27.25-.59L3.38 10a.65.65 0 0 0-.46-.21.59.59 0 0 0-.53.36"
                                transform="translate(-.31 -.22)"></path>
                        </g>
                        <g mask="url(#mask-10-2)">
                            <path id="Fill-95" class="cls-2"
                                d="M7.46 6.47a.85.85 0 0 0-.84.84v4.8a.85.85 0 0 0 .84.84h4.81a.85.85 0 0 0 .84-.84v-4.8a.85.85 0 0 0-.84-.84H7.46z"
                                transform="translate(-.31 -.22)"></path>
                        </g>
                        <g mask="url(#mask-11)">
                            <path id="Fill-98" class="cls-2"
                                d="M12.33 1.29l-2 1a.59.59 0 0 0-.15 1l2.37 2.37c.33.32.6.21.6-.25V1.8a.51.51 0 0 0-.5-.57.74.74 0 0 0-.28.06"
                                transform="translate(-.31 -.22)"></path>
                        </g>
                        <g mask="url(#mask-12-2)">
                            <path id="Fill-101" class="cls-2"
                                d="M34.06 26.27c-.46 0-.57.26-.25.59l2.38 2.37a.6.6 0 0 0 1-.15l1-2a.52.52 0 0 0-.52-.77h-3.61z"
                                transform="translate(-.31 -.22)"></path>
                        </g>
                        <g mask="url(#mask-13)">
                            <path id="Fill-104" class="cls-2"
                                d="M7.46 26.27a.84.84 0 0 0-.84.83v4.8a.85.85 0 0 0 .84.84h4.81a.85.85 0 0 0 .84-.84v-4.8a.84.84 0 0 0-.84-.83H7.46z"
                                transform="translate(-.31 -.22)"></path>
                        </g>
                        <g mask="url(#mask-14-2)">
                            <path id="Fill-107" class="cls-2"
                                d="M1.94 26.27a.52.52 0 0 0-.52.77l1 2a.59.59 0 0 0 1 .15l2.37-2.37c.33-.33.22-.59-.25-.59h-3.6z"
                                transform="translate(-.31 -.22)"></path>
                        </g>
                        <g mask="url(#mask-15)">
                            <path id="Fill-110" class="cls-2"
                                d="M27.3 6.47a.85.85 0 0 0-.84.84v4.8a.85.85 0 0 0 .84.84h4.81a.85.85 0 0 0 .84-.84v-4.8a.85.85 0 0 0-.84-.84H27.3z"
                                transform="translate(-.31 -.22)"></path>
                        </g>
                        <g mask="url(#mask-16-2)">
                            <path id="Fill-113" class="cls-2"
                                d="M5.89 13.69L.55 19a.84.84 0 0 0 0 1.19l5.34 5.32a.84.84 0 0 0 1.19 0l5.33-5.32a.84.84 0 0 0 0-1.19l-5.33-5.31a.85.85 0 0 0-.6-.24.84.84 0 0 0-.59.24"
                                transform="translate(-.31 -.22)"></path>
                        </g>
                    </g>
                    <path id="Fill-116" class="cls-2"
                        d="M134.82 13.78h.09c.1 0 .18 0 .18-.12s-.05-.12-.17-.12h-.1zm0 .45h-.18v-.8h.3a.46.46 0 0 1 .28.06.21.21 0 0 1 .08.17.21.21 0 0 1-.17.19c.08 0 .12.08.15.19a.51.51 0 0 0 .06.2h-.2a.47.47 0 0 1-.06-.2.15.15 0 0 0-.17-.12h-.09zm-.49-.42a.62.62 0 0 0 .62.64.64.64 0 0 0 0-1.27.62.62 0 0 0-.62.63zm1.43 0a.8.8 0 0 1-.81.81.81.81 0 0 1-.82-.81.8.8 0 0 1 .82-.79.79.79 0 0 1 .81.79z"
                        transform="translate(-.31 -.22)"></path>
                </g>
            </svg>
        </div>
        <div class="nav-bar-text">Microsoft 365 Sizing ($dateString)</div>
    </div>
    <div class="margin"></div>

    <!-- Exchange Mailbox -->
    <div class="card-container">
        <div class="card">
            <div class="card-header">
                <div>
                    <svg xmlns="http://www.w3.org/2000/svg" height="62" width="auto" viewBox="-8.24997 -12 71.49974 72">
                        <path fill="#28a8ea"
                            d="M51.5095 0h-12.207a3.4884 3.4884 0 00-2.4677 1.0225L8.0222 29.835a3.4884 3.4884 0 00-1.0224 2.4677v12.207A3.49 3.49 0 0010.49 48h12.207a3.4884 3.4884 0 002.4678-1.0225l28.813-28.8125a3.49 3.49 0 001.022-2.4677V3.4903A3.49 3.49 0 0051.5095 0z" />
                        <path fill="#0078d4"
                            d="M51.5098 48H39.3025a3.49 3.49 0 01-2.4678-1.0222l-5.835-5.835V30.24a6.24 6.24 0 016.24-6.24h10.903l5.8349 5.835a3.49 3.49 0 011.0222 2.4678V44.51a3.49 3.49 0 01-3.49 3.49z" />
                        <path fill="#50d9ff"
                            d="M10.4898 0H22.697a3.49 3.49 0 012.4678 1.0222l5.835 5.835V17.76a6.24 6.24 0 01-6.24 6.24H13.8569l-5.835-5.835a3.49 3.49 0 01-1.0221-2.4677V3.49a3.49 3.49 0 013.49-3.49z" />
                        <path opacity=".2"
                            d="M28.9998 12.33v26.34a1.7344 1.7344 0 01-.04.3998A2.3138 2.3138 0 0126.6697 41h-19.67V10h19.67a2.326 2.326 0 012.33 2.33z" />
                        <path opacity=".1"
                            d="M29.9998 12.33v24.34A3.3617 3.3617 0 0126.6697 40h-19.67V9h19.67a3.3418 3.3418 0 013.33 3.33z" />
                        <path opacity=".2"
                            d="M28.9998 12.33v24.34A2.326 2.326 0 0126.6697 39h-19.67V10h19.67a2.326 2.326 0 012.33 2.33z" />
                        <path opacity=".1"
                            d="M27.9998 12.33v24.34A2.326 2.326 0 0125.6697 39h-18.67V10h18.67a2.326 2.326 0 012.33 2.33z" />
                        <rect fill="#0078d4" rx="2.3333" height="28" width="28" y="10" />
                        <path fill="#fff"
                            d="M18.5851 18.8812H12.038v3.8286h6.1454v2.4537H12.038v3.9766h6.8961v2.4434H9.066v-15.167h9.5191z" />
                    </svg>
                </div>
                <div class="card-header-text">
                    Exchange Online $GroupScopeLabelHtml
                </div>
            </div>

            <table class="styled-table">
                <thead>
                    <tr>
                        <th>Mailbox Type</th>
                        <th>Count</th>
                        <th>Size ($capacityDisplay)</th>
                        <th>Items</th>
                        <th>Per Mailbox Size ($capacityDisplay)</th>
                    </tr>
                </thead>
                <tbody>
                    <tr>
                        <td>User Mailboxes</td>
                        <td>$($ExchangeDetails.'User Mailboxes')</td>
                        <td>$(Format-Size $ExchangeDetails.'User Storage Used No Archive')</td>
                        <td>$($ExchangeDetails.'User Items No Archive')</td>
                        <td>$(Format-PerUnit $ExchangeDetails.'User Storage Used No Archive' $ExchangeDetails.'User Mailboxes')</td>
                    </tr>
                    <tr>
                        <td>Shared Mailboxes</td>
                        <td>$($ExchangeDetails.'Shared Mailboxes')</td>
                        <td>$(if ($ExchangeDetails.'Shared Mailboxes' -eq 'Skipped') { 'Skipped' } else { Format-Size $ExchangeDetails.'Shared Storage Used No Archive' })</td>
                        <td>$(if ($ExchangeDetails.'Shared Mailboxes' -eq 'Skipped') { 'Skipped' } else { $ExchangeDetails.'Shared Items No Archive' })</td>
                        <td>$(if ($ExchangeDetails.'Shared Mailboxes' -eq 'Skipped') { 'Skipped' } else { Format-PerUnit $ExchangeDetails.'Shared Storage Used No Archive' $ExchangeDetails.'Shared Mailboxes' })</td>
                    </tr>
                    <tr>
                        <td>Archive Mailboxes</td>
                        <td>$(if ($ExchangeDetails.'Archive Mailboxes' -like 'Skipped*') { 'Skipped' } else { $ExchangeDetails.'Archive Mailboxes' })</td>
                        <td>$(if ($ExchangeDetails.'Archive Mailboxes' -like 'Skipped*') { 'Skipped' } else { Format-Size $ExchangeDetails.'Archive Storage Used' })</td>
                        <td>$(if ($ExchangeDetails.'Archive Mailboxes' -like 'Skipped*') { 'Skipped' } else { $ExchangeDetails.'Archive Items' })</td>
                        <td>$(if ($ExchangeDetails.'Archive Mailboxes' -like 'Skipped*') { 'Skipped' } else { Format-PerUnit $ExchangeDetails.'Archive Storage Used' $ExchangeDetails.'Archive Mailboxes' })</td>
                    </tr>
                    <tr>
                        <td>Recoverable Items</td>
                        <td>$(if ($ExchangeDetails.'Recoverable Items' -eq 'Skipped') { 'Skipped' } else { $ExchangeDetails.'Recoverable Items' })</td>
                        <td>$(if ($ExchangeDetails.'Recoverable Items' -eq 'Skipped') { 'Skipped' } else { Format-Size $ExchangeDetails.'Recoverable Items Used' })</td>
                        <td>$(if ($ExchangeDetails.'Recoverable Items' -eq 'Skipped') { 'Skipped' } else { $ExchangeDetails.'Recoverable Items Count' })</td>
                        <td>$(if ($ExchangeDetails.'Recoverable Items' -eq 'Skipped') { 'Skipped' } else { Format-PerUnit $ExchangeDetails.'Recoverable Items Used' $ExchangeDetails.'Recoverable Items' })</td>
                    </tr>
                    <tr style="font-weight: bold; background-color: #f2f2f2;">
                        <td>Total</td>
                        <td>$($ExchangeDetails.'Total Mailboxes')</td>
                        <td>$(Format-Size $ExchangeDetails.'Total Storage Used')</td>
                        <td>$($ExchangeDetails.'Total Items')</td>
                        <td>$(Format-PerUnit $ExchangeDetails.'Total Storage Used' $ExchangeDetails.'Total Mailboxes')</td>
                    </tr>
                </tbody>
            </table>
        </div>
    </div>

    <!-- OneDrive -->
    <div class="card-container">
        <div class="card">
            <div class="card-header">
                <div>
                    <svg xmlns="http://www.w3.org/2000/svg" height="62" width="auto"
                        viewBox="-154.5063 -164.9805 1339.0546 989.883">
                        <path
                            d="M622.292 445.338l212.613-203.327C790.741 69.804 615.338-33.996 443.13 10.168a321.9 321.9 0 00-188.92 134.837c3.29-.083 368.082 300.333 368.082 300.333z"
                            fill="#0364B8" />
                        <path
                            d="M392.776 183.283l-.01.035A256.233 256.233 0 00257.5 144.921c-1.104 0-2.189.07-3.29.083C112.063 146.765-1.74 263.424.02 405.567a257.389 257.389 0 0046.244 144.04l318.528-39.894 244.21-196.915z"
                            fill="#0078D4" />
                        <path
                            d="M834.905 242.012c-4.674-.312-9.37-.528-14.123-.528a208.464 208.464 0 00-82.93 17.117l-.006-.022-128.844 54.22 142.041 175.456 253.934 61.728c54.8-101.732 16.752-228.625-84.98-283.424a209.23 209.23 0 00-85.09-24.546z"
                            fill="#1490DF" />
                        <path
                            d="M46.264 549.607C94.36 618.757 173.27 659.967 257.5 659.922h563.281c76.946.022 147.691-42.202 184.195-109.937L609.001 312.798z"
                            fill="#28A8EA" />
                    </svg>
                </div>
                <div class="card-header-text">
                    OneDrive $GroupScopeLabelHtml
                </div>
            </div>

            <table class="styled-table">
                <thead>
                    <tr>
                        <th>Number of User OneDrives</th>
                        <th>Total Size ($capacityDisplay)</th>
                        <th>Total # of Files</th>
                        <th>Per Account Size ($capacityDisplay)</th>
                    </tr>
                </thead>
                <tbody>
                    <tr>
                        <td>$($OneDriveDetails.'Accounts')</td>
                        <td>$(Format-Size $OneDriveDetails.'Storage Used')</td>
                        <td>$($OneDriveDetails.'Total Files')</td>
                        <td>$(Format-PerUnit $OneDriveDetails.'Storage Used' $OneDriveDetails.'Accounts')</td>
                    </tr>
                </tbody>
            </table>
        </div>
    </div>

    <!-- SharePoint -->
    <div class="card-container">
        <div class="card">
            <div class="card-header">
                <div>
                    <svg xmlns="http://www.w3.org/2000/svg" height="82" width="auto"
                        viewBox="-298.8501 -486.5 2590.0342 2919">
                        <circle r="556" cy="556" cx="1019.333" fill="#036C70" />
                        <circle r="509.667" cy="1065.667" cx="1482.667" fill="#1A9BA1" />
                        <circle r="393.833" cy="1552.167" cx="1088.833" fill="#37C6D0" />
                        <path
                            d="M1112 501.79v988.753c-.23 34.357-21.05 65.222-52.82 78.303a82.12 82.12 0 01-31.97 6.487H695.463c-.463-7.877-.463-15.29-.463-23.167-.154-7.734.155-15.47.927-23.167 8.48-148.106 99.721-278.782 235.837-337.77v-86.18c-302.932-48.005-509.592-332.495-461.587-635.427.333-2.098.677-4.195 1.034-6.289a391.8 391.8 0 019.73-46.333h546.27c46.753.178 84.611 38.036 84.789 84.79z"
                            opacity=".1" />
                        <path
                            d="M980.877 463.333H471.21c-51.486 302.386 151.908 589.256 454.293 640.742a555.466 555.466 0 0027.573 3.986c-143.633 68.11-248.3 261.552-257.196 420.938a193.737 193.737 0 00-.927 23.167c0 7.877 0 15.29.463 23.167a309.212 309.212 0 006.023 46.333h279.39c34.357-.23 65.222-21.05 78.303-52.82a82.098 82.098 0 006.487-31.97V548.123c-.176-46.736-38.006-84.586-84.742-84.79z"
                            opacity=".2" />
                        <path
                            d="M980.877 463.333H471.21c-51.475 302.414 151.95 589.297 454.364 640.773a556.017 556.017 0 0018.607 2.844c-139 73.021-239.543 266-248.254 422.05h284.95c46.681-.353 84.437-38.109 84.79-84.79V548.123c-.178-46.754-38.036-84.612-84.79-84.79z"
                            opacity=".2" />
                        <path
                            d="M934.543 463.333H471.21c-48.606 285.482 130.279 560.404 410.977 631.616A765.521 765.521 0 00695.927 1529h238.617c46.754-.178 84.612-38.036 84.79-84.79V548.123c-.026-46.817-37.973-84.764-84.791-84.79z"
                            opacity=".2" />
                        <linearGradient gradientTransform="matrix(1 0 0 -1 0 1948)" y2="398.972" x2="842.255"
                            y1="1551.028" x1="177.079" gradientUnits="userSpaceOnUse" id="a">
                            <stop offset="0" stop-color="#058f92" />
                            <stop offset=".5" stop-color="#038489" />
                            <stop offset="1" stop-color="#026d71" />
                        </linearGradient>
                        <path
                            d="M84.929 463.333h849.475c46.905 0 84.929 38.024 84.929 84.929v849.475c0 46.905-38.024 84.929-84.929 84.929H84.929c-46.905 0-84.929-38.024-84.929-84.929V548.262c0-46.905 38.024-84.929 84.929-84.929z"
                            fill="url(#a)" />
                        <path
                            d="M379.331 962.621a156.785 156.785 0 01-48.604-51.384 139.837 139.837 0 01-16.912-70.288 135.25 135.25 0 0131.46-91.045 185.847 185.847 0 0183.678-54.581 353.459 353.459 0 01114.304-17.699 435.148 435.148 0 01150.583 21.082v106.567a235.031 235.031 0 00-68.11-27.8 331.709 331.709 0 00-79.647-9.545 172.314 172.314 0 00-81.871 17.329 53.7 53.7 0 00-32.433 49.206 49.853 49.853 0 0013.9 34.843 124.638 124.638 0 0037.067 26.503c15.444 7.691 38.611 17.916 69.5 30.673a70.322 70.322 0 019.915 3.985 571.842 571.842 0 0187.663 43.229 156.935 156.935 0 0151.801 52.171 151.223 151.223 0 0118.533 78.767 146.506 146.506 0 01-29.468 94.798 164.803 164.803 0 01-78.767 53.005 357.22 357.22 0 01-112.312 16.309 594.113 594.113 0 01-101.933-8.34 349.057 349.057 0 01-82.612-24.279v-112.358a266.237 266.237 0 0083.4 39.847 326.268 326.268 0 0092.018 14.734 158.463 158.463 0 0083.4-17.699 55.971 55.971 0 0028.449-49.994 53.284 53.284 0 00-15.753-38.271 158.715 158.715 0 00-43.414-30.256c-18.533-9.267-45.824-21.483-81.871-36.65a465.328 465.328 0 01-81.964-42.859z"
                            fill="#FFF" />
                    </svg>
                </div>
                <div class="card-header-text">
                    SharePoint
                </div>
            </div>

            <table class="styled-table">
                <thead>
                    <tr>
                        <th>Total Sites</th>
                        <th>Total Size ($capacityDisplay)</th>
                        <th>Total # of Files</th>
                        <th>Per Site Size ($capacityDisplay)</th>
                    </tr>
                </thead>
                <tbody>
                    <tr>
                        <td>$($SharePointDetails.'Sites')</td>
                        <td>$(Format-Size $SharePointDetails.'Sites Storage Used')</td>
                        <td>$($SharePointDetails.'Account Files')</td>
                        <td>$(Format-PerUnit $SharePointDetails.'Sites Storage Used' $SharePointDetails.'Sites')</td>
                    </tr>
                </tbody>
            </table>
        </div>
    </div>

    <!-- Total Data Needed -->
    <div class="card-container">
        <div class="card">
            <div class="card-header ">
                <div class="M365">
                    <svg xmlns="http://www.w3.org/2000/svg" height="72" width="72" viewBox="-8 -35000 278050 403334" shape-rendering="geometricPrecision" text-rendering="geometricPrecision" image-rendering="optimizeQuality" fill-rule="evenodd" clip-rule="evenodd">
                    <path fill="#ea3e23" d="M278050 305556l-29-16V28627L178807 0 448 66971l-448 87 22 200227 60865-23821V80555l117920-28193-17 239519L122 267285l178668 65976v73l99231-27462v-316z"/></svg>
                </div>
                <div class="card-header-text">
                    Discovery Summary
                </div>
            </div>

            <table class="styled-table">
                <thead>
                    <tr>
                        <th>Total users or accounts</th>
                        <th>Total Size ($capacityDisplay)</th>
                        <th>Total # of Items & Files</th>
                        <th>Per User/Account Size ($capacityDisplay)</th>
                    </tr>
                </thead>
                <tbody>
                    <tr>
                        <td>$UserLicensesRequired</td>
                        <td>$(Format-Size $totalStorage)</td>
                        <td>$totalItems</td>
                        <td>$(Format-PerUnit $totalStorage $UserLicensesRequired)</td>
                    </tr>
                </tbody>
            </table>
        </div>
    </div>

    <footer>
        <p style="color:#D3D3D3;text-align:right;padding-right: 10px;">$dateString $Version$ReportNotes</p>
    </footer>
</body>
</html>
"@
#endregion

# Write the report as UTF-8 (overwrites any file of the same name)
Set-Content -Path $outFilename -Value $HTML_CODE -Encoding UTF8

Write-Host "`n`nM365 Sizing information has been written to $((Get-Item $outFilename).FullName)`n`n" -foregroundcolor green
Write-Host "Thank you for running this script. Please send the .html file to Informanix." -foregroundcolor green
