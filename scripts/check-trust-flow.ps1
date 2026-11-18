[CmdletBinding()]
param(
  [string]$TrustUrl = 'http://localhost:8087',
  [Parameter(Mandatory)][string]$OrganizationId,
  [Parameter(Mandatory)][string]$ApplicationId,
  [Parameter(Mandatory)][string]$SubjectId,
  [string]$SessionId,
  [switch]$PublishTestConfiguration,
  [switch]$SeedSyntheticSignals
)
$ErrorActionPreference = 'Stop'
if (-not $env:TRUST_ADMIN_TOKEN) { throw 'Set TRUST_ADMIN_TOKEN to a platform/organisation administrator access token.' }
if ($SeedSyntheticSignals -and -not $PublishTestConfiguration) { throw 'Synthetic signals are only allowed with the explicit test-configuration switch. Use a dedicated test organisation.' }
if ($SeedSyntheticSignals -and -not $SessionId) { throw 'Synthetic tests require an explicit test SessionId. Run them only with live collection disabled in an isolated test deployment.' }
if ([string]::IsNullOrWhiteSpace($SessionId)) { $SessionId = $null }
$adminHeaders = @{ Authorization = "Bearer $env:TRUST_ADMIN_TOKEN" }
function Request-Trust([string]$Path, [string]$Method = 'Get', $Body = $null, $Headers = $adminHeaders) {
  $parameters = @{ Uri = "$($TrustUrl.TrimEnd('/'))$Path"; Method = $Method; Headers = $Headers }
  if ($null -ne $Body) { $parameters.ContentType = 'application/json'; $parameters.Body = ConvertTo-Json -InputObject $Body -Depth 30 }
  Invoke-RestMethod @parameters
}
$org = [Uri]::EscapeDataString($OrganizationId)
$base = "/api/v1/organisations/$org/trust-configurations"
$master = Request-Trust '/api/v1/trust/master/categories'
if ($PublishTestConfiguration) {
  $draft = Request-Trust $base 'Post'
  $validation = Request-Trust "$base/$($draft.id)/validate" 'Post'
  if (-not $validation.valid) { throw ($validation.errors -join '; ') }
  $active = Request-Trust "$base/$($draft.id)/publish" 'Post'
  Write-Output "Published test configuration v$($active.version)."
}
if ($SeedSyntheticSignals) {
  foreach ($category in $master) {
    foreach ($parameter in $category.parameters) {
      $producerToken = switch ($category.code) {
        'AUTHENTICATION' { $env:TRUST_AUTHENTICATION_TOKEN }
        'SESSION' { $env:TRUST_AUTHENTICATION_TOKEN }
        'IDENTITY' { if ($parameter.code -eq 'PROFILE') { $env:TRUST_ONBOARDING_TOKEN } else { $env:TRUST_AUTHENTICATION_TOKEN } }
        default { $env:TRUST_TELEMETRY_TOKEN }
      }
      if (-not $producerToken) { throw 'Set TRUST_AUTHENTICATION_TOKEN, TRUST_ONBOARDING_TOKEN and TRUST_TELEMETRY_TOKEN to dedicated internal service tokens.' }
      $body = @{ eventId = [guid]::NewGuid().ToString(); subjectType = 'USER'; subjectId = $SubjectId; organizationId = $OrganizationId;
        applicationId = $ApplicationId; sessionId = $SessionId; signalType = $parameter.signalType; outcome = 'SUCCESS' }
      Request-Trust '/api/v1/trust/signals' 'Post' $body @{ Authorization = "Bearer $producerToken" } | Out-Null
    }
  }
}
$evaluation = Request-Trust '/api/v1/trust/evaluations' 'Post' @{
  subjectType = 'USER'; subjectId = $SubjectId; organizationId = $OrganizationId; applicationId = $ApplicationId; sessionId = $SessionId
}
if ($SeedSyntheticSignals -and ($evaluation.finalScore -ne 100 -or $evaluation.decision -ne 'ALLOW')) { throw 'Expected a complete 100/ALLOW test evaluation.' }
Write-Output "Evaluation $($evaluation.evaluationId): $($evaluation.finalScore), $($evaluation.decision), complete=$($evaluation.complete), configuration v$($evaluation.configurationVersion)."
Write-Output "Resolved session: $($evaluation.sessionId)"
if (-not $evaluation.complete) { Write-Output 'Partial score: review missing/unavailable evidence and mandatory failures below.' }
$evaluation.categories | ForEach-Object { $_.signals } | Select-Object code, status, rawOutcome, score, reasonCode | Format-Table -AutoSize | Out-Host
$saved = Request-Trust "/api/v1/trust/evaluations/$($evaluation.evaluationId)"
if ($saved.evaluationId -ne $evaluation.evaluationId) { throw 'Historical retrieval returned the wrong evaluation.' }
if ($SeedSyntheticSignals) {
  Request-Trust '/api/v1/trust/signals' 'Post' @{
    eventId = [guid]::NewGuid().ToString(); subjectType = 'USER'; subjectId = $SubjectId; organizationId = $OrganizationId;
    applicationId = $ApplicationId; sessionId = $SessionId; signalType = 'SESSION_VALID'; outcome = 'FAILED'
  } @{ Authorization = "Bearer $env:TRUST_AUTHENTICATION_TOKEN" } | Out-Null
  $denied = Request-Trust '/api/v1/trust/evaluations' 'Post' @{
    subjectType = 'USER'; subjectId = $SubjectId; organizationId = $OrganizationId; applicationId = $ApplicationId; sessionId = $SessionId
  }
  if ($denied.decision -ne 'DENY' -or $denied.mandatoryFailures -notcontains 'SESSION_VALID_MANDATORY_FAILURE') { throw 'Mandatory session failure did not override the score.' }
  Write-Output "Mandatory failure verified: score=$($denied.finalScore), decision=DENY. Synthetic session remains failed in this TEST organisation."
}
