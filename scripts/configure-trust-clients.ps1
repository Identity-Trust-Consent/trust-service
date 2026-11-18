[CmdletBinding(SupportsShouldProcess)]
param(
  [string]$KeycloakUrl = 'http://localhost:8085',
  [ValidatePattern('^[A-Za-z0-9_-]+$')][string]$Realm = 'identity-os'
)
$ErrorActionPreference = 'Stop'
if (-not $env:KEYCLOAK_ADMIN_TOKEN) { throw 'Set KEYCLOAK_ADMIN_TOKEN to a realm administration access token.' }
$clients = @(
  @{ Id = 'identityos-onboarding-trust'; Secret = $env:TRUST_ONBOARDING_CLIENT_SECRET },
  @{ Id = 'identityos-authentication-trust'; Secret = $env:TRUST_AUTHENTICATION_CLIENT_SECRET },
  @{ Id = 'identityos-telemetry-trust'; Secret = $env:TRUST_TELEMETRY_CLIENT_SECRET },
  @{ Id = 'identityos-trust-audit'; Secret = $env:TRUST_AUDIT_CLIENT_SECRET }
)
foreach ($client in $clients) {
  if (-not $client.Secret -or $client.Secret.Length -lt 32) { throw "Supply a distinct secret of at least 32 characters for $($client.Id) using its TRUST_*_CLIENT_SECRET environment variable." }
}
$headers = @{ Authorization = "Bearer $env:KEYCLOAK_ADMIN_TOKEN" }
$base = "$($KeycloakUrl.TrimEnd('/'))/admin/realms/$Realm/clients"
foreach ($client in $clients) {
  $found = @(Invoke-RestMethod -Uri "$base`?clientId=$($client.Id)" -Headers $headers | ForEach-Object { $_ })
  if ($found.Count) {
    Write-Output "$($client.Id) already exists; review its scope/audience mappers and secret in Keycloak. No existing client was changed."
    continue
  }
  $body = @{
    clientId = $client.Id; name = $client.Id; protocol = 'openid-connect'; enabled = $true
    publicClient = $false; secret = $client.Secret; serviceAccountsEnabled = $true
    standardFlowEnabled = $false; directAccessGrantsEnabled = $false; fullScopeAllowed = $false
    defaultClientScopes = @(); optionalClientScopes = @()
    protocolMappers = @(
      @{ name = 'trust-internal-scope'; protocol = 'openid-connect'; protocolMapper = 'oidc-hardcoded-claim-mapper'; config = @{
          'claim.name' = 'scope'; 'claim.value' = 'identityos:internal'; 'jsonType.label' = 'String';
          'access.token.claim' = 'true'; 'id.token.claim' = 'false'; 'userinfo.token.claim' = 'false'
      } },
      @{ name = 'identity-os-services'; protocol = 'openid-connect'; protocolMapper = 'oidc-audience-mapper'; config = @{
          'included.custom.audience' = 'identity-os-services'; 'access.token.claim' = 'true'; 'id.token.claim' = 'false'
      } }
    )
  } | ConvertTo-Json -Depth 12
  if ($PSCmdlet.ShouldProcess($client.Id, 'Create dedicated trust service account')) {
    Invoke-RestMethod -Uri $base -Method Post -Headers $headers -ContentType 'application/json' -Body $body | Out-Null
    Write-Output "Created $($client.Id). Secret was not printed or written to disk."
  }
}
