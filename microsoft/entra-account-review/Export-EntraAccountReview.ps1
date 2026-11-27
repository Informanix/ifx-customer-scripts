#Requires -Version 7.2
<#
.SYNOPSIS
Exports every current Entra user account and assesses successful sign-in inactivity.
.DESCRIPTION
Read-only Microsoft Graph GET requests. Includes members, guests, disabled users,
and user objects used for administration or services. Follows every users page.
Does not export deleted users, service principals, or managed identities.
AdminNameHint is a naming hint, NOT evidence of directory roles or privileges.
Missing successful sign-in data is unknown, never automatically stale.
.EXAMPLE
./Export-EntraAccountReview.ps1 -TenantId '00000000-0000-0000-0000-000000000000'
.EXAMPLE
./Export-EntraAccountReview.ps1 -TenantId '<customer tenant GUID>' -StaleDays 90 -OutputRoot ./CustomerExports
.EXAMPLE
./Export-EntraAccountReview.ps1 -TenantId '<customer tenant GUID>' -InventoryOnly
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][guid]$TenantId,
    [ValidateRange(1,3650)][int]$StaleDays = 180,
    [string]$OutputRoot = (Join-Path (Get-Location) 'EntraExports'),
    [ValidateSet('Global','USGov','USGovDoD','China')][string]$Environment = 'Global',
    [string]$ClientId,
    [switch]$DeviceCode,
    [switch]$InventoryOnly,
    [string]$AdminNamePattern = '(?i)(?:^|[._\s-])(adm|admin)(?:$|[._\s@-])'
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-Field($Object, [string]$Name) {
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) { return $Object[$Name] }
    $property = $Object.PSObject.Properties[$Name]
    if ($null -ne $property) { return $property.Value }
    return $null
}

function Convert-ToUtc($Value) {
    if ([string]::IsNullOrWhiteSpace([string]$Value)) { return $null }
    return [datetimeoffset]::Parse([string]$Value, [cultureinfo]::InvariantCulture).ToUniversalTime()
}

function Get-ActivityAssessment {
    param($Created, $LastSuccess, [datetimeoffset]$AsOf, [int]$Days, [bool]$WithoutActivity)
    if ($WithoutActivity) { return 'Unknown - inventory only' }
    try { $createdUtc = Convert-ToUtc $Created; $successUtc = Convert-ToUtc $LastSuccess }
    catch { return 'Unknown - invalid date' }
    $cutoff = $AsOf.AddDays(-$Days)
    if (($null -ne $successUtc -and $successUtc -gt $AsOf) -or
        ($null -ne $createdUtc -and $createdUtc -gt $AsOf) -or
        ($null -ne $successUtc -and $null -ne $createdUtc -and $successUtc -lt $createdUtc)) {
        return 'Unknown - inconsistent dates'
    }
    if ($null -ne $successUtc -and $successUtc -gt $cutoff) { return 'Recent successful sign-in' }
    if ($null -ne $createdUtc -and $createdUtc -gt $cutoff) { return 'New account - below age threshold' }
    if ($null -eq $successUtc) { return 'Unknown - no successful sign-in timestamp' }
    if ($null -eq $createdUtc) { return 'Unknown - account creation date missing' }
    return 'Inactivity threshold met - review required'
}

function Assert-UsersUrl([string]$Url, [string]$ExpectedHost) {
    $parsed = [uri]$Url
    if (-not $parsed.IsAbsoluteUri -or $parsed.Scheme -ne 'https' -or
        $parsed.Host -ne $ExpectedHost -or $parsed.Port -ne 443 -or
        $parsed.UserInfo -or $parsed.Fragment -or $parsed.AbsolutePath -ne '/v1.0/users') {
        throw 'Rejected a continuation URL outside the selected Microsoft Graph users endpoint.'
    }
}

function Invoke-UsersGet([string]$Url, [string]$ExpectedHost) {
    Assert-UsersUrl $Url $ExpectedHost
    for ($attempt = 0; $attempt -lt 5; $attempt++) {
        try { return Invoke-MgGraphRequest -Method GET -Uri $Url -OutputType PSObject -ErrorAction Stop }
        catch {
            $response = Get-Field $_.Exception 'Response'
            $code = Get-Field $response 'StatusCode'
            if ($null -eq $code) { $code = Get-Field $_.Exception 'ResponseStatusCode' }
            $status = if ($null -ne $code) { [int]$code } else { 0 }
            if ($attempt -eq 4 -or $status -notin @(429,500,502,503,504)) {
                throw "Graph users GET failed (HTTP $status). Verify tenant, consent, reader role and P1/P2 licensing. No complete export will be reported."
            }
            $delay = [math]::Pow(2,$attempt + 1)
            $headers = Get-Field $response 'Headers'
            $retryAfter = Get-Field $headers 'RetryAfter'
            $delta = Get-Field $retryAfter 'Delta'
            $retryDate = Get-Field $retryAfter 'Date'
            if ($null -ne $delta) { $delay = [math]::Max($delay,$delta.TotalSeconds) }
            elseif ($null -ne $retryDate) { $delay = [math]::Max($delay,($retryDate - [datetimeoffset]::UtcNow).TotalSeconds) }
            Write-Warning "Graph is temporarily unavailable (HTTP $status). Retrying in $([math]::Ceiling($delay)) seconds."
            Start-Sleep -Seconds ([math]::Ceiling($delay))
        }
    }
}

function Protect-CsvText($Row) {
    $copy = [ordered]@{}
    foreach ($property in $Row.PSObject.Properties) {
        $value = $property.Value
        # Preserve exact text in JSON; prevent directory-supplied spreadsheet formulas in CSV.
        if ($value -is [string] -and $value -match '^\s*[=+@-]|^[\t\r\n]') { $value = "'" + $value }
        $copy[$property.Name] = $value
    }
    return [pscustomobject]$copy
}

if ($TenantId -eq [guid]::Empty) { throw 'Supply the actual customer tenant GUID, not the example zero GUID.' }
try { $null = [regex]::new($AdminNamePattern) } catch { throw 'AdminNamePattern must be a valid regular expression.' }
if (-not (Get-Module -ListAvailable Microsoft.Graph.Authentication)) {
    throw 'Install the prerequisite: Install-Module Microsoft.Graph.Authentication -Scope CurrentUser'
}
Import-Module Microsoft.Graph.Authentication -ErrorAction Stop
$graphHosts = @{ Global='graph.microsoft.com'; USGov='graph.microsoft.us'; USGovDoD='dod-graph.microsoft.us'; China='microsoftgraph.chinacloudapi.cn' }
$graphHost = $graphHosts[$Environment]
$scopes = @('User.Read.All')
if (-not $InventoryOnly) { $scopes += 'AuditLog.Read.All' }
$connect = @{ TenantId=$TenantId.ToString(); Environment=$Environment; Scopes=$scopes; ContextScope='Process'; NoWelcome=$true; ErrorAction='Stop' }
if ($ClientId) { $connect.ClientId = $ClientId }
if ($DeviceCode) { $connect.UseDeviceCode = $true }
$connected = $false
$runPath = $null
$failure = $null
$users = [System.Collections.Generic.List[object]]::new()
$seenIds = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$visitedPages = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
$pageCount = 0
$duplicateCount = 0
$asOf = [datetimeoffset]::UtcNow
try {
    Connect-MgGraph @connect | Out-Null
    $connected = $true
    $context = Get-MgContext
    if ((Get-Field $context 'TenantId') -ne $TenantId.ToString() -or (Get-Field $context 'Environment') -ne $Environment) {
        throw 'Authenticated tenant or cloud does not match the requested target. No users requested.'
    }
    foreach ($scope in $scopes) {
        if ($scope -notin @(Get-Field $context 'Scopes')) { throw "The connection lacks required scope $scope. No users requested." }
    }
    $asOf = [datetimeoffset]::UtcNow
    $runName = '{0}_{1}_{2}' -f $TenantId,$asOf.ToString('yyyyMMddTHHmmssZ'),[guid]::NewGuid().ToString('N').Substring(0,8)
    $null = New-Item -ItemType Directory -Path $OutputRoot -Force
    $runPath = Join-Path (Resolve-Path $OutputRoot).Path $runName
    $null = New-Item -ItemType Directory -Path $runPath
    $select = 'id,displayName,userPrincipalName,mail,userType,accountEnabled,createdDateTime,onPremisesSyncEnabled,onPremisesLastSyncDateTime,externalUserState,externalUserStateChangeDateTime'
    if (-not $InventoryOnly) { $select += ',signInActivity' }
    $next = 'https://{0}/v1.0/users?$top=500&$select={1}' -f $graphHost,$select
    Write-Host "Reading all current user accounts in tenant $TenantId ($Environment)."
    while ($next) {
        if (-not $visitedPages.Add($next)) { throw 'Graph repeated a continuation URL. Export is incomplete.' }
        $page = Invoke-UsersGet $next $graphHost
        $hasCollection = if ($page -is [System.Collections.IDictionary]) { $page.Contains('value') } else { $null -ne $page.PSObject.Properties['value'] }
        if (-not $hasCollection) { throw 'Graph returned no users collection. Export is incomplete.' }
        $items = @(Get-Field $page 'value')
        foreach ($user in $items) {
            $id = [string](Get-Field $user 'id')
            if (-not $id) { throw 'Graph returned a user without an object ID. Export is incomplete.' }
            if ($seenIds.Add($id)) { $users.Add($user) } else { $duplicateCount++ }
        }
        $pageCount++
        Write-Host "Page $pageCount received; $($users.Count) unique user accounts."
        $next = [string](Get-Field $page '@odata.nextLink')
    }
}
catch { $failure = $_ }
finally {
    if ($connected) { Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null }
}

if ($null -eq $runPath) { throw $failure }
$rows = [System.Collections.Generic.List[object]]::new()
foreach ($user in $users) {
    $activity = Get-Field $user 'signInActivity'
    $created = Get-Field $user 'createdDateTime'
    $lastSuccess = Get-Field $activity 'lastSuccessfulSignInDateTime'
    $displayName = [string](Get-Field $user 'displayName')
    $upn = [string](Get-Field $user 'userPrincipalName')
    $assessment = Get-ActivityAssessment $created $lastSuccess $asOf $StaleDays ([bool]$InventoryOnly)
    $daysSinceSuccess = $null
    try { $date = Convert-ToUtc $lastSuccess; if ($null -ne $date) { $daysSinceSuccess = [math]::Floor(($asOf - $date).TotalDays) } } catch { }
    $rows.Add([pscustomobject][ordered]@{
        TenantId=$TenantId.ToString(); ObjectId=Get-Field $user 'id'; DisplayName=$displayName
        UserPrincipalName=$upn; Mail=Get-Field $user 'mail'; UserType=Get-Field $user 'userType'
        AccountEnabled=Get-Field $user 'accountEnabled'; CreatedDateTimeUTC=$created
        LastSuccessfulSignInDateTimeUTC=$lastSuccess; DaysSinceLastSuccessfulSignIn=$daysSinceSuccess
        ActivityAssessment=$assessment; StaleThresholdDays=$StaleDays
        AssessmentTimeUTC=$asOf.ToString('o'); CutoffUTC=$asOf.AddDays(-$StaleDays).ToString('o')
        LastInteractiveAttemptUTC=Get-Field $activity 'lastSignInDateTime'
        LastNonInteractiveAttemptUTC=Get-Field $activity 'lastNonInteractiveSignInDateTime'
        LastSuccessfulSignInRequestId=Get-Field $activity 'lastSuccessfulSignInRequestId'
        OnPremisesSyncEnabled=Get-Field $user 'onPremisesSyncEnabled'
        OnPremisesLastSyncDateTimeUTC=Get-Field $user 'onPremisesLastSyncDateTime'
        ExternalUserState=Get-Field $user 'externalUserState'
        ExternalUserStateChangeDateTimeUTC=Get-Field $user 'externalUserStateChangeDateTime'
        SignInActivityReturned=($null -ne $activity)
        AdminNameHint=($displayName -match $AdminNamePattern -or $upn -match $AdminNamePattern)
        AdminRoleVerification='Not queried - name hint only'
    })
}
$prefix = if ($null -ne $failure) { 'accounts.partial' } else { 'accounts' }
$csvPath = Join-Path $runPath "$prefix.csv"
if ($rows.Count -gt 0) { $rows | ForEach-Object { Protect-CsvText $_ } | Export-Csv -LiteralPath $csvPath -NoTypeInformation -Encoding utf8BOM -NoClobber }
ConvertTo-Json -InputObject @($users.ToArray()) -Depth 30 | Set-Content -LiteralPath (Join-Path $runPath "$prefix.raw.json") -Encoding utf8
$counts = [ordered]@{}
foreach ($group in ($rows | Group-Object ActivityAssessment)) { $counts[$group.Name] = $group.Count }
$summary = [ordered]@{
    Status= $(if ($failure) { 'FailedIncomplete' } else { 'Complete' })
    TenantId=$TenantId.ToString(); Environment=$Environment; StartedUTC=$asOf.ToString('o')
    FinishedUTC=[datetimeoffset]::UtcNow.ToString('o'); StaleDays=$StaleDays
    Scope='All current Entra user objects; members, guests and disabled accounts included'
    InventoryOnly=[bool]$InventoryOnly; RequiredScopes=$scopes; UserCount=$users.Count
    PagesReceived=$pageCount; DuplicateObjectIdsSkipped=$duplicateCount; ActivityCounts=$counts
    SignInActivityReturnedCount=@($rows | Where-Object SignInActivityReturned).Count
    Failure=$(if ($failure) { $failure.Exception.Message } else { $null })
    Limitations=@(
        'No deleted users, service principals or managed identities. Service accounts represented as users are included.'
        'No directory role assignments or PIM eligibility queried. AdminNameHint does not establish privileges.'
        'Last interactive/non-interactive attempt can include failures. Assessment uses lastSuccessfulSignInDateTime only.'
        'Missing successful sign-in timestamps remain unknown; the property is not historically backfilled.'
        'Entra inactivity does not establish inactivity in on-premises AD or confirm that an account is no longer needed.'
        'Directory changes during paging and reporting delays can affect the snapshot. No accounts are changed.'
        'CSV formula-like strings are prefixed with an apostrophe; raw JSON preserves original field values.'
    )
}
$summary | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath (Join-Path $runPath 'summary.json') -Encoding utf8
if ($failure) { throw "Export incomplete. Partial evidence and summary retained in $runPath. $($failure.Exception.Message)" }
if (-not $InventoryOnly -and $users.Count -gt 0 -and $summary.SignInActivityReturnedCount -eq 0) {
    Write-Warning 'No signInActivity objects were returned. User pagination completed, but inactivity cannot be established; verify licensing and permissions.'
}
Write-Host "Complete: $($users.Count) users. Files saved in $runPath"
if ($rows.Count -eq 0) { Write-Host 'No users returned; JSON and summary written, no CSV rows to export.' }
$counts.GetEnumerator() | Format-Table Name,Value -AutoSize
