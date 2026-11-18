$ErrorActionPreference = 'Stop'
# No network calls: emit REST JSON arrays as a single pipeline object, matching Windows PowerShell 5.1.
$setupDirectory = Split-Path $PSScriptRoot -Parent
$variableNames = @('KEYCLOAK_ADMIN_TOKEN', 'TRUST_KEYCLOAK_CLIENT_SECRET', 'TRUST_ONBOARDING_CLIENT_SECRET',
  'TRUST_AUTHENTICATION_CLIENT_SECRET', 'TRUST_TELEMETRY_CLIENT_SECRET', 'TRUST_AUDIT_CLIENT_SECRET')
$originalEnvironment = @{}
foreach ($name in $variableNames) {
  $originalEnvironment[$name] = [Environment]::GetEnvironmentVariable($name)
  [Environment]::SetEnvironmentVariable($name, "mock-$name-secret-at-least-32-characters")
}
$validMappers = @(
  @{ id='org'; name='organization id'; protocolMapper='oidc-usermodel-attribute-mapper'; config=@{
    'claim.name'='organization_id'; 'user.attribute'='organization_id'; 'access.token.claim'='true'; 'jsonType.label'='String' } },
  @{ id='app'; name='application id'; protocolMapper='oidc-usermodel-attribute-mapper'; config=@{
    'claim.name'='application_id'; 'user.attribute'='application_id'; 'access.token.claim'='true'; 'jsonType.label'='String' } },
  @{ id='roles'; name='realm roles'; protocolMapper='oidc-usermodel-realm-role-mapper'; config=@{ 'claim.name'='realm_access.roles' } }
) | ConvertTo-Json -Depth 10
$state = @{ Mappers=$validMappers; ReaderExists=$true; HostedCount=1; Writes=@(); Mode='evidence'; Producers=@{} }
function Invoke-RestMethod {
  param($Uri, $Method='Get', $Headers, $ContentType, $Body)
  if ($Method -ne 'Get') {
    $parsed = ConvertFrom-Json -InputObject $Body
    $state.Writes += [pscustomobject]@{ Method=$Method; Uri=$Uri; Body=$parsed }
    if ($Method -ne 'Post') { throw 'Setup must not overwrite existing settings' }
    if ($Uri.EndsWith('/clients')) {
      if ($parsed.publicClient -or $parsed.fullScopeAllowed -or -not $parsed.serviceAccountsEnabled) { throw 'Unsafe service client settings' }
      if ($state.Mode -eq 'producers') { $state.Producers[$parsed.clientId]=$true } else { $state.ReaderExists=$true }
    } elseif ($Uri -match '/(role-mappings|scope-mappings)/clients/management$') {
      if (@($parsed).Count -ne 3 -or @($parsed | Where-Object { $_.name -notin @('view-users','view-clients','view-realm') }).Count) {
        throw 'Unexpected permission grant'
      }
    } else { throw "Unexpected write: $Uri" }
    return
  }
  if ($state.Mode -eq 'producers') {
    $id = [Uri]::UnescapeDataString(($Uri -split 'clientId=')[1])
    $json = if ($state.Producers.ContainsKey($id)) { '[{"id":"existing"}]' } else { '[]' }
  } elseif ($Uri.EndsWith('?clientId=identity-os-app-users')) {
    $json = switch ($state.HostedCount) { 0 { '[]' } 1 { '[{"id":"hosted"}]' } default { '[{"id":"one"},{"id":"two"}]' } }
  } elseif ($Uri.EndsWith('/protocol-mappers/models')) { $json=$state.Mappers }
  elseif ($Uri.EndsWith('?clientId=identityos-trust-evidence')) {
    $json = if ($state.ReaderExists) { '[{"id":"reader"}]' } else { '[]' }
  } elseif ($Uri.EndsWith('?clientId=realm-management')) { $json='[{"id":"management"}]' }
  elseif ($Uri.EndsWith('/service-account-user')) { return [pscustomobject]@{ id='reader-user' } }
  elseif ($Uri -match '/roles/(view-users|view-clients|view-realm)$') { return [pscustomobject]@{ id=$Matches[1]; name=$Matches[1] } }
  else { throw "Unexpected read: $Uri" }
  Write-Output -NoEnumerate -InputObject (ConvertFrom-Json -InputObject $json)
}
try {
  $evidenceScript = Join-Path $setupDirectory 'configure-trust-evidence.ps1'
  & $evidenceScript | Out-Null
  if ($state.Writes.Count) { throw 'Valid existing tenant mappers were changed' }

  $state.ReaderExists=$false
  & $evidenceScript -WhatIf | Out-Null
  if ($state.Writes.Count -or $state.ReaderExists) { throw 'WhatIf changed configuration' }
  & $evidenceScript | Out-Null
  if (-not $state.ReaderExists -or $state.Writes.Count -ne 3) { throw 'An empty client array was incorrectly treated as an existing reader' }
  & $evidenceScript | Out-Null
  if ($state.Writes.Count -ne 3) { throw 'Repeated setup changed existing settings' }

  $state.Writes=@()
  $bad = ConvertFrom-Json -InputObject $validMappers
  $bad[0].config.'user.attribute'='wrong_attribute'
  $state.Mappers=$bad | ForEach-Object { $_ } | ConvertTo-Json -Depth 10
  $blocked=$false
  try { & $evidenceScript | Out-Null } catch {
    if ($_.Exception.Message -notlike '*Existing hosted tenant mapper needs review*') { throw }
    $blocked=$true
  }
  if (-not $blocked -or $state.Writes.Count) { throw 'A real mapper conflict was not blocked before writes' }

  $state.Mappers=$validMappers
  foreach ($count in @(0,2)) {
    $state.HostedCount=$count; $blocked=$false
    try { & $evidenceScript | Out-Null } catch { $blocked=$_.Exception.Message -like '*Hosted client*' }
    if (-not $blocked -or $state.Writes.Count) { throw 'Invalid hosted client counts were accepted' }
  }

  $state.Mode='producers'; $state.Writes=@()
  $producerScript=Join-Path $setupDirectory 'configure-trust-clients.ps1'
  & $producerScript -WhatIf | Out-Null
  if ($state.Writes.Count) { throw 'Producer WhatIf changed configuration' }
  & $producerScript | Out-Null
  if ($state.Writes.Count -ne 4) { throw 'Missing producer clients were not created' }
  & $producerScript | Out-Null
  if ($state.Writes.Count -ne 4) { throw 'Existing producer clients were changed' }
  'PASS: nested REST arrays, valid mixed mapper lists, empty client arrays, read-only reruns, WhatIf, real conflicts, invalid client counts and producer creation.'
} finally {
  foreach ($name in $variableNames) { [Environment]::SetEnvironmentVariable($name, $originalEnvironment[$name]) }
}
