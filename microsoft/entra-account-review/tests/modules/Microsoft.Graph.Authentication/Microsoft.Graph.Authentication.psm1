function Connect-MgGraph {
 [CmdletBinding()]param($TenantId,$Environment,$Scopes,$ContextScope,[switch]$NoWelcome,$ClientId,[switch]$UseDeviceCode)
 $script:fixture=Get-Content -LiteralPath $env:ENTRA_TEST_FIXTURE -Raw | ConvertFrom-Json
 $script:context=[pscustomobject]@{TenantId=$TenantId;Environment=$Environment;Scopes=$Scopes}
 if($script:fixture.mode -eq 'wrongTenant'){$script:context.TenantId='bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb'}
 if($script:fixture.mode -eq 'missingScope'){$script:context.Scopes=@('User.Read.All')}
 $script:index=0
 @{action='Connect';scopes=$Scopes;tenant=$TenantId;contextScope=$ContextScope} | ConvertTo-Json -Compress | Add-Content $env:ENTRA_TEST_LOG
}
function Get-MgContext { $script:context }
function Disconnect-MgGraph {
 [CmdletBinding()]param()
 @{action='Disconnect'} | ConvertTo-Json -Compress | Add-Content $env:ENTRA_TEST_LOG
}
function Invoke-MgGraphRequest {
 [CmdletBinding()]param($Method,$Uri,$OutputType)
 @{action='Request';method=$Method;uri=$Uri} | ConvertTo-Json -Compress | Add-Content $env:ENTRA_TEST_LOG
 if($Method -ne 'GET'){throw 'Mutation attempted'}
 if($script:fixture.mode -eq 'failure' -and $script:index -eq 1){
  $err=[Exception]::new('Simulated forbidden response')
  $err | Add-Member -NotePropertyName ResponseStatusCode -NotePropertyValue 403
  throw $err
 }
 $response=$script:fixture.pages[$script:index]
 $script:index++
 return $response
}
Export-ModuleMember -Function Connect-MgGraph,Get-MgContext,Invoke-MgGraphRequest,Disconnect-MgGraph
