# Activate real trust evidence

The SQL already applied is sufficient. This integration does not add any tables.

## 1. Configure the Keycloak reader once

Trust-service reads accounts and online sessions directly from Keycloak. It uses a dedicated confidential
service account, not a browser token or the realm administrator's password.

## Keycloak-only trust factors

With the reader configured, a local Keycloak deployment supplies these evidence signals without a separate
telemetry provider:

| Factor | Signal | Keycloak source | Default |
| --- | --- | --- | --- |
| Successful current login | `LOGIN_SUCCESS` | Matching active session start time | Available while the session is valid |
| Session validity | `SESSION_VALID` | Account/session state and realm timeout policy | Mandatory |
| Concurrent-session limit | `CONCURRENT_SESSIONS_CLEAR` | Count of valid sessions matching the application | At most 3 sessions |
| Session age | `SESSION_AGE_ACCEPTABLE` | Active session start time | At most 8 hours |
| Session inactivity | `SESSION_ACTIVITY_FRESH` | Active session last-access time | At most 15 minutes |
| Account status and membership | `ACCOUNT_ACTIVE` | Enabled state, brute-force lock state, signed organisation/application attributes | Mandatory |
| Established account age | `ACCOUNT_AGE_ESTABLISHED` | Keycloak `createdTimestamp` | At least 24 hours old |

Set `TRUST_KEYCLOAK_MAX_CONCURRENT_SESSIONS` and
`TRUST_KEYCLOAK_MINIMUM_ACCOUNT_AGE_SECONDS` before starting trust-service to change the account defaults.
Set `TRUST_KEYCLOAK_MAX_SESSION_AGE_SECONDS` and
`TRUST_KEYCLOAK_MAX_SESSION_INACTIVITY_SECONDS` to change the session-age and inactivity limits.
Keycloak alone cannot establish MFA verification, device posture, IP/VPN/location/proxy risk, behavioural
signals, profile assurance, or incident clearance. Keep those checks disabled or configured with an explicit
missing-evidence policy until their authoritative provider is connected.

The two new factors appear only in a **new trust configuration draft**. Existing published versions are
immutable by design; create a draft, review all category/parameter weights, validate, and publish it.

Set these in a PowerShell terminal:

```powershell
# A current Keycloak administration token, used only by the setup script.
$adminToken = Read-Host 'Keycloak administration access token' -AsSecureString
$env:KEYCLOAK_ADMIN_TOKEN = [System.Net.NetworkCredential]::new('', $adminToken).Password

# Choose a unique random secret of at least 32 characters. Input is hidden.
$readerSecret = Read-Host 'New trust evidence reader secret (32+ characters)' -AsSecureString
$env:TRUST_KEYCLOAK_CLIENT_SECRET = [System.Net.NetworkCredential]::new('', $readerSecret).Password

.\trust-service\scripts\configure-trust-evidence.ps1
Remove-Item Env:KEYCLOAK_ADMIN_TOKEN
```

The script creates `identityos-trust-evidence` and grants only realm-management `view-users`, `view-clients`
and `view-realm`, with matching client role scope mappings and token mappers. It also adds missing
`organization_id` / `application_id` user-attribute access-token mappers to the hosted login client, so signed
hosted user tokens can access their own trust results. Existing conflicting mappers cause an error for review;
existing reader permissions and secrets are not changed. If the reader already exists, check its secret, service account roles, role scope mappings and
resource_access token mapper in Keycloak. These are read permissions; no account or session write permission
is needed. The API and lock-status permissions follow the [Keycloak admin API](https://www.keycloak.org/docs-api/latest/rest-api/index.html)
and [attack-detection implementation](https://github.com/keycloak/keycloak/blob/main/services/src/main/java/org/keycloak/services/resources/admin/AttackDetectionResource.java).

### If setup reports an existing tenant mapper conflict

The setup script explicitly enumerates REST JSON arrays for Windows PowerShell. Earlier versions could
mistake the complete mapper list for a single mapper and reject valid `organization_id` settings. Re-run
the updated script with your existing reader secret and a fresh administrator token. No mapper repair or
deletion is needed for that script bug.

If a genuine conflict remains, the script prints the mapper name, type, user attribute and token settings,
then stops before changing settings. Each tenant claim must use `oidc-usermodel-attribute-mapper`, read the
matching user attribute, include the access-token claim and emit a single String. The script never overwrites
existing mappers. HTTP 401 at the admin API means the administrator token needs refreshing; changing the
reader secret does not repair an expired administrator token.

## 2. Restart the changed services

On the **trust-service Java process**, set:

```text
TRUST_KEYCLOAK_CLIENT_SECRET=<the same secret used above>
TRUST_KEYCLOAK_CLIENT_ID=identityos-trust-evidence
TRUST_KEYCLOAK_EVIDENCE_ENABLED=true
KEYCLOAK_URL=http://localhost:8085
KEYCLOAK_REALM=identity-os
KEYCLOAK_USER_CLIENT_ID=identity-os-app-users
```

Use your actual Keycloak URL, realm and hosted login client if different. Set environment variables in the
IDE Run Configuration or the terminal that starts Java. Frontend `.env.local` does not configure Java.
The PowerShell variable above is inherited if trust-service is started from that same terminal.

Restart **trust-service (8087)** and **onboarding-and-identity-service (8081)**. Restart the **Catalogue
frontend (3000)** for the UI changes, or refresh if its development server has already reloaded them.
This change does not require restarting authentication-service, gateway, audit-service, OPA or Keycloak.

Hosted login also queues a durable `LOGIN_SUCCESS` event. To deliver that outbox, keep the previously
configured onboarding producer credentials and enable delivery on the **onboarding process**:

```text
TRUST_PRODUCER_DELIVERY_ENABLED=true
TRUST_PRODUCER_CLIENT_ID=identityos-onboarding-trust
TRUST_PRODUCER_CLIENT_SECRET=<existing onboarding producer secret>
```

The reader independently recovers login evidence from the actual Keycloak session, so a delayed outbox does
not prevent a manual evaluation. The outbox never stores access tokens or passwords. A database outage while
queueing evidence does not turn a successful authentication into a failed login.

## 3. Test with Rahul

1. Confirm SBI has a **published** trust configuration.
2. Log in again as Rahul using the application's hosted login, so the token receives the tenant/application
   claims added by setup. Use Rahul's application account rather than the organisation administrator account.
3. In a separate admin browser session, open **All Users Details**, select Rahul and click **Re-evaluate trust**.
4. Expand Authentication, Session, and Identity and Account categories. Expect `AUTH_RESULT`, `SESSION_VALID`
   and `ACCOUNT_ACTIVE` to show `AVAILABLE` and raw successful evidence, and an actual session ID above the
   breakdown. The event sources in SQL will be `identityos-keycloak-evidence` and/or the onboarding producer.
5. With unchanged default weights and no other evidence, a recent login contributes **12.5**, session validity
   **10.5**, and account status **7**, totaling **30/100**. Optional missing checks remain incomplete and the
   missing mandatory `COMPROMISE_CLEAR` control keeps access **DENY**. This is expected until a real incident
   source is connected. Do not disable the mandatory control or manufacture a successful signal to raise the score.
6. In Keycloak, end Rahul's user session. Re-evaluate. `SESSION_VALID` must fail and the decision must be DENY.
   If Rahul has multiple sessions, the admin page may select another active application session. To test the
   terminated session specifically, submit the evaluation with that exact session ID using the API below.
7. Disable Rahul in Keycloak and re-evaluate. `ACCOUNT_ACTIVE` must fail. Re-enable the account after this test.
8. Stop Keycloak or temporarily use an invalid reader secret, then re-evaluate. Account/session checks must
   show `UNAVAILABLE`, not successful cached checks. Restore the service/secret after testing.

The admin page requests `sessionId: null`; only an authorised administrator can resolve the latest active
session this way. Application integration evaluations and end-user evaluations always verify the exact
session requested; a revoked session is never replaced with another active one. The collector checks the
canonical user ID, organisation/application attributes, application client membership, session start/last
access, realm idle/max lifetimes and user/realm not-before settings. Remember-me sessions are conservatively
bounded by the regular realm timeouts. It does not infer MFA, device safety or network reputation from an IP.

To check one exact session with a current organisation/platform admin token:

```powershell
$body = @{
  subjectType = 'USER'
  subjectId = '<Rahul Keycloak user UUID, not username or local identity row ID>'
  organizationId = 'org_39d3bad6b631'
  applicationId = 'app_b713e8eeab81'
  sessionId = '<actual Keycloak session UUID>'
} | ConvertTo-Json
$result = Invoke-RestMethod -Method Post -Uri 'http://localhost:8087/api/v1/trust/evaluations' `
  -Headers @{ Authorization = "Bearer $env:TRUST_ADMIN_TOKEN" } -ContentType 'application/json' -Body $body
$result | Select-Object finalScore, decision, complete, sessionId, mandatoryFailures
```

The users screen and historical GET endpoints read saved evaluations. They do not continuously poll Keycloak.
Click **Re-evaluate trust** after changing account/session state. The application's authorization path creates
a new evaluation and performs the same live checks on each request.

You can also run the existing flow checker without `-SessionId`; an admin evaluation resolves it server-side:

```powershell
.\trust-service\scripts\check-trust-flow.ps1 -OrganizationId org_39d3bad6b631 `
  -ApplicationId app_b713e8eeab81 -SubjectId '<Rahul Keycloak user UUID>'
```

## 4. Connect additional real providers

No authoritative device, reputation, incident or completed-MFA source exists in this repository. Existing
development OTPs and registration/profile verification flags are not security evidence. Keycloak's existing
`emailVerified` flag is also not treated as full profile verification because legacy setup code can set it.

Existing dedicated producers can still push signals to `/api/v1/trust/signals`. Alternatively configure
these server-side pull providers on trust-service; each URL accepts an authenticated JSON POST:

| Provider | Environment variables | Signals it may supply |
| --- | --- | --- |
| Verification | `TRUST_VERIFICATION_EVIDENCE_URL`, `TRUST_VERIFICATION_EVIDENCE_TOKEN` | `PROFILE_VERIFIED` |
| Authentication | `TRUST_AUTHENTICATION_EVIDENCE_URL`, `TRUST_AUTHENTICATION_EVIDENCE_TOKEN` | `MFA_VERIFIED`, `REAUTHENTICATED` |
| Telemetry | `TRUST_TELEMETRY_EVIDENCE_URL`, `TRUST_TELEMETRY_EVIDENCE_TOKEN` | `DEVICE_RECOGNIZED`, `DEVICE_POSTURE`, `DEVICE_SESSION_CONTINUITY`, `NETWORK_REPUTATION`, `APPROVED_NETWORK`, `LOCATION_CHECK`, `IMPOSSIBLE_TRAVEL_CLEAR`, `ANONYMOUS_NETWORK_CLEAR`, `ACTIVITY_CHECK`, `BASELINE_CHECK` |
| Incidents | `TRUST_INCIDENTS_EVIDENCE_URL`, `TRUST_INCIDENTS_EVIDENCE_TOKEN` | `COMPROMISE_CLEAR`, `INCIDENTS_CLEAR`, `ACCOUNT_TAKEOVER_CLEAR`, `POLICY_VIOLATIONS_CLEAR` |

Use HTTPS outside local development. Tokens are deployment secrets. No provider URL/token is accepted from
the browser. Each provider gets the evaluation's subjectType, subjectId, organizationId, applicationId,
resolved sessionId and context, with `Authorization: Bearer <configured provider token>`.
The source must check its own authenticated upstream data; echoing context does not create evidence.
It must return this shape with the exact requested identity and session (JSON null if the request has none):

```json
{
  "organizationId": "org_39d3bad6b631",
  "applicationId": "app_b713e8eeab81",
  "subjectId": "canonical-keycloak-user-uuid",
  "sessionId": "actual-keycloak-session-uuid",
  "signals": [
    {"signalType": "COMPROMISE_CLEAR", "outcome": "SUCCESS", "occurredAt": "2026-11-17T10:00:00Z"},
    {"signalType": "INCIDENTS_CLEAR", "outcome": "FAILED", "occurredAt": "2026-11-17T10:00:00Z"}
  ]
}
```

This is a contract example, not a statement about Rahul. SUCCESS means the source actually checked and
passed the control; FAILED means it checked and failed; UNAVAILABLE means it could not establish a result.
Keep the original observation time. Evidence is checked against the published freshness window. Future,
duplicate, unauthorised signal types and wrong subject/tenant/application/session invalidate the batch.
Timeouts, bad credentials, invalid responses and omitted signals from a configured provider record
UNAVAILABLE and override earlier results for that evaluation context. An unconfigured provider leaves
existing push evidence available until its normal freshness expiry. Credentials and response details are
not logged. Each HTTP call has a 2-second connect and 3-second read timeout; provider calls are sequential.

SQL inspection examples are in [verification-queries.sql](verification-queries.sql). Inspect `source`,
`observed_at`, `outcome` and `session_id` in `trust_framework_signal`, then the saved result and parameter
breakdown in `trust_evaluation` / `trust_evaluation_signal`. No new SQL migration is required.

For the synthetic-only scoring script, use an isolated test deployment with
`TRUST_KEYCLOAK_EVIDENCE_ENABLED=false` and no pull provider URLs. Live collection intentionally overrides
synthetic account/session evidence and will reject non-existent Keycloak identities.
