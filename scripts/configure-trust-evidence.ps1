[CmdletBinding(SupportsShouldProcess)]
param(
  [string]$KeycloakUrl = 'http://localhost:8085',
  [ValidatePattern('^[A-Za-z0-9_-]+$')][string]$Realm = 'identity-os',
  [string]$HostedClientId = 'identity-os-app-users'
)
$ErrorActionPreference = 'Stop'
if (-not $env:KEYCLOAK_ADMIN_TOKEN) { throw 'Set KEYCLOAK_ADMIN_TOKEN to a Keycloak administration access token.' }
if (-not $env:TRUST_KEYCLOAK_CLIENT_SECRET -or $env:TRUST_KEYCLOAK_CLIENT_SECRET.Length -lt 32) {
  throw 'Set TRUST_KEYCLOAK_CLIENT_SECRET to a unique secret of at least 32 characters. Use the same value when starting trust-service.'
}
$headers = @{ Authorization = "Bearer $env:KEYCLOAK_ADMIN_TOKEN" }
$base = "$($KeycloakUrl.TrimEnd('/'))/admin/realms/$Realm"
# Hosted login uses a shared client: signed tenant claims must come from server-managed user attributes.
# Windows PowerShell emits JSON arrays as one pipeline object. Enumerate explicitly before filtering/counting.
$hosted = @(Invoke-RestMethod -Uri "$base/clients?clientId=$([Uri]::EscapeDataString($HostedClientId))" -Headers $headers | ForEach-Object { $_ })
if ($hosted.Count -ne 1) { throw "Hosted client '$HostedClientId' was not found. Pass -HostedClientId with your login client ID." }
$hostedId = $hosted[0].id
$mappers = @(Invoke-RestMethod -Uri "$base/clients/$hostedId/protocol-mappers/models" -Headers $headers | ForEach-Object { $_ })
$claims = @('organization_id', 'application_id')
function Test-TrustTenantMapper($Mapper, [string]$Claim) {
  return ($Mapper.protocolMapper -eq 'oidc-usermodel-attribute-mapper' -and
    $Mapper.config.'user.attribute' -eq $Claim -and
    $Mapper.config.'access.token.claim' -eq 'true' -and
    $Mapper.config.'jsonType.label' -eq 'String' -and
    $Mapper.config.'multivalued' -ne 'true')
}
$conflicts = @($mappers | Where-Object {
  $_.config.'claim.name' -in $claims -and -not (Test-TrustTenantMapper $_ $_.config.'claim.name')
})
if ($conflicts.Count) {
  $conflicts | ForEach-Object {
    Write-Output ("Existing mapper '{0}': claim={1}; type={2}; user attribute={3}; access token={4}; JSON type={5}; multivalued={6}" -f
      $_.name, $_.config.'claim.name', $_.protocolMapper, $_.config.'user.attribute',
      $_.config.'access.token.claim', $_.config.'jsonType.label', $_.config.'multivalued')
  }
  throw 'Existing hosted tenant mapper needs review. Check the settings printed above; no settings were changed.'
}
foreach ($claim in $claims) {
  $existing = @($mappers | Where-Object { $_.config.'claim.name' -eq $claim })
  if ($existing.Count) { continue }
  $mapperBody = @{
    name = "trust-$claim"; protocol = 'openid-connect'; protocolMapper = 'oidc-usermodel-attribute-mapper'
    config = @{
      'user.attribute' = $claim; 'claim.name' = $claim; 'jsonType.label' = 'String'; 'multivalued' = 'false'
      'access.token.claim' = 'true'; 'id.token.claim' = 'false'; 'userinfo.token.claim' = 'false'
    }
  } | ConvertTo-Json -Depth 8
  if ($PSCmdlet.ShouldProcess($HostedClientId, "Add missing signed $claim attribute mapper")) {
    Invoke-RestMethod -Uri "$base/clients/$hostedId/protocol-mappers/models" -Method Post -Headers $headers -ContentType 'application/json' -Body $mapperBody | Out-Null
    Write-Output "Added $claim mapper to hosted login. Users must log in again to receive the new claims."
  }
}
$clientId = 'identityos-trust-evidence'
$found = @(Invoke-RestMethod -Uri "$base/clients?clientId=$clientId" -Headers $headers | ForEach-Object { $_ })
if ($found.Count) {
  Write-Output 'Evidence reader already exists. No existing permissions or secrets were changed. Check its service-account roles and client scopes: realm-management view-users, view-clients, view-realm.'
  return
}
$management = @(Invoke-RestMethod -Uri "$base/clients?clientId=realm-management" -Headers $headers | ForEach-Object { $_ })
if ($management.Count -ne 1) { throw 'realm-management client not found.' }
$managementId = $management[0].id
$roles = @(@('view-users', 'view-clients', 'view-realm') | ForEach-Object {
  Invoke-RestMethod -Uri "$base/clients/$managementId/roles/$_" -Headers $headers
})
$body = @{
  clientId = $clientId; name = 'Trust evidence reader'; protocol = 'openid-connect'; enabled = $true
  publicClient = $false; secret = $env:TRUST_KEYCLOAK_CLIENT_SECRET; serviceAccountsEnabled = $true
  standardFlowEnabled = $false; directAccessGrantsEnabled = $false; fullScopeAllowed = $false
  defaultClientScopes = @(); optionalClientScopes = @()
  protocolMappers = @(
    @{ name = 'realm-management roles'; protocol = 'openid-connect'; protocolMapper = 'oidc-usermodel-client-role-mapper'; config = @{
      'usermodel.clientRoleMapping.clientId' = 'realm-management'; 'claim.name' = 'resource_access.realm-management.roles'
      'jsonType.label' = 'String'; 'multivalued' = 'true'; 'access.token.claim' = 'true'; 'id.token.claim' = 'false'
    } },
    @{ name = 'realm-management audience'; protocol = 'openid-connect'; protocolMapper = 'oidc-audience-mapper'; config = @{
      'included.client.audience' = 'realm-management'; 'access.token.claim' = 'true'; 'id.token.claim' = 'false'
    } }
  )
} | ConvertTo-Json -Depth 12
if ($PSCmdlet.ShouldProcess($clientId, 'Create evidence reader with read-only realm-management roles')) {
  Invoke-RestMethod -Uri "$base/clients" -Method Post -Headers $headers -ContentType 'application/json' -Body $body | Out-Null
  $created = @(Invoke-RestMethod -Uri "$base/clients?clientId=$clientId" -Headers $headers | ForEach-Object { $_ })
  $uuid = $created[0].id
  $serviceUser = Invoke-RestMethod -Uri "$base/clients/$uuid/service-account-user" -Headers $headers
  $roleBody = ConvertTo-Json -InputObject $roles -Depth 8
  Invoke-RestMethod -Uri "$base/users/$($serviceUser.id)/role-mappings/clients/$managementId" -Method Post -Headers $headers -ContentType 'application/json' -Body $roleBody | Out-Null
  Invoke-RestMethod -Uri "$base/clients/$uuid/scope-mappings/clients/$managementId" -Method Post -Headers $headers -ContentType 'application/json' -Body $roleBody | Out-Null
  Write-Output 'Created evidence reader. Set TRUST_KEYCLOAK_CLIENT_SECRET on trust-service and restart it. Secret was not printed or saved.'
}
