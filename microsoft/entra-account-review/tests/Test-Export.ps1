# Offline only. Graph SDK is replaced by a local mock module in child processes.
$ErrorActionPreference='Stop'
$scriptPath=(Resolve-Path (Join-Path $PSScriptRoot '../Export-EntraAccountReview.ps1')).Path
$tokens=$null;$errors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile($scriptPath,[ref]$tokens,[ref]$errors)
if($errors.Count){throw ($errors | Out-String)}
foreach($fn in $ast.FindAll({param($n)$n -is [System.Management.Automation.Language.FunctionDefinitionAst]},$false)){
 Invoke-Expression $fn.Extent.Text
}
$script:checks=0
function Assert($Condition,$Message){if(-not $Condition){throw $Message};$script:checks++}
$asof=[datetimeoffset]'2026-11-27T12:00:00Z'
Assert ((Get-ActivityAssessment '2020-01-01Z' '2026-11-26T12:00:00Z' $asof 180 $false) -eq 'Recent successful sign-in') 'Recent successful sign-in'
Assert ((Get-ActivityAssessment '2020-01-01Z' $asof.AddDays(-180).ToString('o') $asof 180 $false) -eq 'Inactivity threshold met - review required') 'Exact cutoff must qualify'
Assert ((Get-ActivityAssessment '2020-01-01Z' $asof.AddDays(-180).AddSeconds(1).ToString('o') $asof 180 $false) -eq 'Recent successful sign-in') 'One second inside cutoff'
Assert ((Get-ActivityAssessment '2020-01-01Z' $null $asof 180 $false) -like 'Unknown*') 'Missing success cannot be stale'
Assert ((Get-ActivityAssessment $null '2020-02-01Z' $asof 180 $false) -like 'Unknown*') 'Missing creation is unknown'
Assert ((Get-ActivityAssessment '2026-11-20Z' $null $asof 180 $false) -like 'New account*') 'New account excluded'
Assert ((Get-ActivityAssessment '2020-01-01Z' 'invalid' $asof 180 $false) -like 'Unknown*') 'Invalid timestamp'
Assert ((Get-ActivityAssessment '2020-01-01Z' '2027-01-01Z' $asof 180 $false) -like 'Unknown*') 'Future timestamp'
Assert ((Get-ActivityAssessment '2020-01-01Z' '2019-01-01Z' $asof 180 $false) -like 'Unknown*') 'Success before creation'
Assert ((Get-ActivityAssessment '2020-01-01Z' '2020-02-01Z' $asof 180 $true) -eq 'Unknown - inventory only') 'Inventory-only does not classify stale'
Assert ((Protect-CsvText ([pscustomobject]@{Name='=1+1';Id='abc'})).Name -eq "'=1+1") 'CSV formula protection'
$rejected=$false;try{Assert-UsersUrl 'https://example.com/v1.0/users' 'graph.microsoft.com'}catch{$rejected=$true}
Assert $rejected 'Reject cross-host paging'
$rejected=$false;try{Assert-UsersUrl 'https://graph.microsoft.com/v1.0/me' 'graph.microsoft.com'}catch{$rejected=$true}
Assert $rejected 'Reject changed API route'
$root=Join-Path ([IO.Path]::GetTempPath()) ('entra-export-tests-'+[guid]::NewGuid().ToString('N'))
$null=New-Item -ItemType Directory $root
$originalModulePath=$env:PSModulePath
$env:PSModulePath=(Join-Path $PSScriptRoot 'modules')+[IO.Path]::PathSeparator+$originalModulePath
$now=[datetimeoffset]::UtcNow
function User($Id,$Success,$Enabled=$true,$Type='Member'){
 [pscustomobject]@{id=$Id;displayName='=Example';userPrincipalName="user$Id@example.invalid";userType=$Type;accountEnabled=$Enabled;createdDateTime=$now.AddYears(-3).ToString('o');signInActivity=@{lastSuccessfulSignInDateTime=$Success;lastSignInDateTime=$now.AddMinutes(-5).ToString('o')}}
}
$one=User '1' $now.AddDays(-2).ToString('o')
$two=User '2' $now.AddDays(-200).ToString('o') $false 'Guest'
$three=User '3' $null
function Run-Case($Name,$Fixture,[switch]$Inventory){
 $casePath=Join-Path $root $Name;$null=New-Item -ItemType Directory $casePath
 $env:ENTRA_TEST_FIXTURE=Join-Path $casePath 'fixture.json';$env:ENTRA_TEST_LOG=Join-Path $casePath 'calls.jsonl'
 $Fixture|ConvertTo-Json -Depth 20|Set-Content $env:ENTRA_TEST_FIXTURE
 $arguments=@('-NoLogo','-NoProfile','-File',$scriptPath,'-TenantId','aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa','-OutputRoot',(Join-Path $casePath 'exports'))
 if($Inventory){$arguments+='-InventoryOnly'}
 & (Get-Process -Id $PID).Path @arguments *> (Join-Path $casePath 'console.txt')
 $code=$LASTEXITCODE
 $summaries=@(Get-ChildItem -Path $casePath -Recurse -Filter summary.json)
 $summary=if($summaries.Count){Get-Content $summaries[0].FullName -Raw|ConvertFrom-Json}else{$null}
 $calls=@(Get-Content $env:ENTRA_TEST_LOG|ForEach-Object{$_|ConvertFrom-Json})
 return @{Exit=$code;Summary=$summary;Calls=$calls;Path=$casePath}
}
try{
 $r=Run-Case 'pages' @{mode='normal';pages=@(@{value=@($one,$two);'@odata.nextLink'='https://graph.microsoft.com/v1.0/users?$skiptoken=page2'},@{value=@($three,$one)})}
 Assert ($r.Exit -eq 0) 'Paginated export exit'
 Assert ($r.Summary.UserCount -eq 3 -and $r.Summary.PagesReceived -eq 2 -and $r.Summary.DuplicateObjectIdsSkipped -eq 1) 'All pages and deduplication'
 $csv=Import-Csv (Get-ChildItem $r.Path -Recurse -Filter accounts.csv).FullName
 Assert ($csv.Count -eq 3 -and ($csv|Where-Object ObjectId -eq '2').AccountEnabled -eq 'False') 'Disabled guest retained'
 Assert (($csv|Where-Object ObjectId -eq '3').ActivityAssessment -like 'Unknown*') 'Failed/recent attempts do not replace successful use'
 Assert (@($r.Calls|Where-Object action -eq 'Request').Count -eq 2) 'Expected GET request count'
 Assert (@($r.Calls|Where-Object {$_.action -eq 'Request' -and $_.method -ne 'GET'}).Count -eq 0) 'GET only'
 $raw=Get-Content (Get-ChildItem $r.Path -Recurse -Filter accounts.raw.json).FullName -Raw|ConvertFrom-Json
 Assert ($raw[0].displayName -eq '=Example' -and $csv[0].DisplayName -eq "'=Example") 'JSON exact text and CSV protection'
 $r=Run-Case 'empty' @{mode='normal';pages=@(@{value=@()})}
 Assert ($r.Exit -eq 0 -and $r.Summary.UserCount -eq 0 -and $r.Summary.Status -eq 'Complete') 'Empty tenant completes'
 $r=Run-Case 'single' @{mode='normal';pages=@(@{value=@($one)})}
 Assert ($r.Exit -eq 0 -and $r.Summary.UserCount -eq 1) 'Single user completes'
 $r=Run-Case 'failure' @{mode='failure';pages=@(@{value=@($one);'@odata.nextLink'='https://graph.microsoft.com/v1.0/users?$skiptoken=page2'})}
 Assert ($r.Exit -ne 0 -and $r.Summary.Status -eq 'FailedIncomplete') 'Mid-pagination failure not success'
 Assert (@(Get-ChildItem $r.Path -Recurse -Filter accounts.partial.csv).Count -eq 1) 'Partial evidence preserved'
 $r=Run-Case 'wrongtenant' @{mode='wrongTenant';pages=@()}
 Assert ($r.Exit -ne 0 -and @($r.Calls|Where-Object action -eq 'Request').Count -eq 0) 'Wrong tenant refuses requests'
 $r=Run-Case 'scope' @{mode='missingScope';pages=@()}
 Assert ($r.Exit -ne 0 -and @($r.Calls|Where-Object action -eq 'Request').Count -eq 0) 'Missing scope refuses requests'
 $r=Run-Case 'badlink' @{mode='normal';pages=@(@{value=@($one);'@odata.nextLink'='https://example.com/v1.0/users'})}
 Assert ($r.Exit -ne 0 -and @($r.Calls|Where-Object action -eq 'Request').Count -eq 1) 'Cross-host continuation never requested'
 $r=Run-Case 'inventory' @{mode='normal';pages=@(@{value=@($two)})} -Inventory
 Assert ($r.Exit -eq 0 -and $r.Summary.InventoryOnly) 'Inventory-only completes'
 Assert ($r.Calls[0].scopes.Count -eq 1 -and $r.Calls[0].scopes[0] -eq 'User.Read.All') 'Inventory-only narrow scopes'
 Assert (($r.Calls|Where-Object action -eq 'Request').uri -notmatch 'signInActivity') 'Inventory-only does not request sign-in field'
}finally{$env:PSModulePath=$originalModulePath;Remove-Item Env:ENTRA_TEST_FIXTURE,Env:ENTRA_TEST_LOG -ErrorAction SilentlyContinue}
Write-Host "$script:checks offline checks passed. No tenant API calls made."
