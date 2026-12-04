# Trust framework: setup and verification

The framework implements organisation configuration, immutable publishing, weighted evaluation,
explicit missing/stale evidence, mandatory security gates, historical explanations and audit.
It replaces the legacy additive points calculator. The baseline weights are illustrative and require calibration.

**For the new Keycloak account/session integration, start with [REAL_EVIDENCE_SETUP.md](REAL_EVIDENCE_SETUP.md).**
It covers the reader credentials, service restarts, Rahul's real login test and optional provider connections.
No additional SQL is needed for that integration.

## Tables and SQL

Apply `src/main/resources/db/trust-framework.sql` to **trustdb**. It is additive and repeatable:

| Table | Purpose |
| --- | --- |
| `trust_category_master` | Seven initial category definitions and platform default weights |
| `trust_subcategory_master` | Fourteen initial parameters, sources, rule versions, freshness and mandatory flags |
| `org_trust_configuration` | Organisation/version/status, thresholds, creator and publisher |
| `org_trust_category_config` | Category enablement and weights for a configuration |
| `org_trust_subcategory_config` | Parameter enablement, weights, fallback and freshness |
| `trust_framework_signal` | Authenticated, tenant/application/subject/session-bound evidence |
| `trust_evaluation` | Score, outcome, exact configuration/master snapshot and response |
| `trust_evaluation_signal` | Signal-level scores, effective weights, status and reason codes |
| `trust_audit_event` | Transactional local audit and central audit delivery outbox |
| `trust_configuration_lock` | Serialises draft version allocation, publishing and evaluation per organisation |

Apply `../onboarding-and-identity-service/src/main/resources/db/trust-producer.sql` to the
**onboarding/identity database**. It creates `trust_signal_outbox` for authenticated login evidence delivery.
The outbox contains no passwords or bearer tokens. Do this before using the updated hosted login flow.

The existing `trust_signal_event`, `trust_score_snapshot` and `trust_decision_history` tables are retained.
Their historical data is not imported as authoritative evidence because the legacy ingestion API was not
consistently authenticated or tenant-scoped. Historical scores use the old formula and are not comparable.
Audit-service uses its existing records table; no new central audit table is needed.

From the workspace root, with PostgreSQL's `bin` directory on PATH:

```powershell
# Only if trustdb does not already exist; run as your database administrator.
createdb -h YOUR_DB_HOST -U YOUR_DB_ADMIN trustdb

# Exact table creation/seed queries are in these files. -W prompts for the password.
psql -h YOUR_DB_HOST -U YOUR_DB_ADMIN -W -d trustdb -v ON_ERROR_STOP=1 -f trust-service/src/main/resources/schema.sql
psql -h YOUR_DB_HOST -U YOUR_DB_ADMIN -W -d trustdb -v ON_ERROR_STOP=1 -f trust-service/src/main/resources/db/trust-framework.sql
psql -h YOUR_DB_HOST -U YOUR_DB_ADMIN -W -d YOUR_IDENTITY_DATABASE -v ON_ERROR_STOP=1 -f onboarding-and-identity-service/src/main/resources/db/trust-producer.sql
```

Trust-service also runs its two schema files at startup when `TRUST_SQL_INIT_MODE=always` (the existing default).
For a deployment with separate migration/runtime roles, run the SQL first and set `TRUST_SQL_INIT_MODE=never`.
Give runtime accounts the required SELECT/INSERT/UPDATE access on configuration/outbox tables, SELECT/INSERT
on evaluation and evidence tables, and no DELETE access on audit/evaluation history. Configuration immutability
is enforced by the service; administrative SQL access can change data and must be restricted independently.

`docs/verification-queries.sql` contains ready-to-run inspection queries. Change its three identifier values first.

## Authentication and service credentials

All trust APIs now require an issuer-validated **access token**. Public legacy scoring is no longer supported.
Platform defaults require `PLATFORM_ADMIN`. Organisation configuration requires `ORGANISATION_ADMIN`
and a matching `organization_id` claim, or a platform administrator. End users can evaluate/read their own
subject/application/organisation context, with their token's `sid` for new evaluations. Signal explanations
and history endpoints require organisation administrator access.

Create these dedicated confidential Keycloak service accounts. Every producer token needs audience
`identity-os-services` and scope `identityos:internal`. Application service accounts cannot submit evidence.

| Client ID | Allowed signals |
| --- | --- |
| `identityos-onboarding-trust` | `LOGIN_SUCCESS`, `MFA_VERIFIED`, `PROFILE_VERIFIED` |
| `identityos-authentication-trust` | `LOGIN_SUCCESS`, `MFA_VERIFIED`, `SESSION_VALID`, `REAUTHENTICATED`, `ACCOUNT_ACTIVE` |
| `identityos-telemetry-trust` | `DEVICE_RECOGNIZED`, `DEVICE_POSTURE`, `DEVICE_SESSION_CONTINUITY`, `NETWORK_REPUTATION`, `APPROVED_NETWORK`, `LOCATION_CHECK`, `IMPOSSIBLE_TRAVEL_CLEAR`, `ANONYMOUS_NETWORK_CLEAR`, `ACTIVITY_CHECK`, `BASELINE_CHECK`, `COMPROMISE_CLEAR`, `INCIDENTS_CLEAR`, `ACCOUNT_TAKEOVER_CLEAR`, `POLICY_VIOLATIONS_CLEAR` |
| `identityos-trust-audit` | Central audit delivery, not trust signal submission |

### Keycloak-collected signals

The evidence reader collects `LOGIN_SUCCESS`, `SESSION_VALID`, `CONCURRENT_SESSIONS_CLEAR`,
`SESSION_AGE_ACCEPTABLE`, `SESSION_ACTIVITY_FRESH`, `ACCOUNT_ACTIVE`, and `ACCOUNT_AGE_ESTABLISHED`
directly from Keycloak. Concurrent-session, account-age, session-age, and inactivity rules are deployment
settings (`TRUST_KEYCLOAK_MAX_CONCURRENT_SESSIONS`, default `3`;
`TRUST_KEYCLOAK_MINIMUM_ACCOUNT_AGE_SECONDS`, default `86400`;
`TRUST_KEYCLOAK_MAX_SESSION_AGE_SECONDS`, default `28800`; and
`TRUST_KEYCLOAK_MAX_SESSION_INACTIVITY_SECONDS`, default `900`). A missing Keycloak value is
`UNAVAILABLE`, not a successful signal.

`scripts/configure-trust-clients.ps1` creates missing clients using a Keycloak administration token. It does
not change existing clients, print secrets, or write secrets to disk. Set `KEYCLOAK_ADMIN_TOKEN` and distinct
32+ character secrets in `TRUST_ONBOARDING_CLIENT_SECRET`, `TRUST_AUTHENTICATION_CLIENT_SECRET`,
`TRUST_TELEMETRY_CLIENT_SECRET` and `TRUST_AUDIT_CLIENT_SECRET`. Preview with `-WhatIf`, then run without it.
The script adds the internal-scope and audience mappers. For an existing client, check these mappers manually.

Configure the **onboarding Java process** using environment variables:

```text
TRUST_SERVICE_URL=http://localhost:8087
TRUST_PRODUCER_DELIVERY_ENABLED=true
TRUST_PRODUCER_CLIENT_ID=identityos-onboarding-trust
TRUST_PRODUCER_CLIENT_SECRET=<onboarding service account secret>
TRUST_PRODUCER_TOKEN_URL=http://localhost:8085/realms/identity-os/protocol/openid-connect/token
```

Optional central audit delivery, on the **trust Java process**:

```text
TRUST_AUDIT_DELIVERY_ENABLED=true
TRUST_AUDIT_CLIENT_ID=identityos-trust-audit
TRUST_AUDIT_CLIENT_SECRET=<audit service account secret>
TRUST_AUDIT_TOKEN_URL=http://localhost:8085/realms/identity-os/protocol/openid-connect/token
TRUST_AUDIT_URL=http://localhost:8086
```

Export environment variables in the process launcher; Next.js `.env.local` does not configure Spring services.
Local trust audit always persists transactionally even when central delivery is disabled. Delivery retries use
the same audit/event IDs. An exact repeated signal ID is idempotent; reusing an ID for different evidence fails.

## Configure an organisation in the UI

1. Apply migrations, configure service accounts and restart trust, onboarding, gateway and audit services.
2. Reload/restart OPA so it loads the updated `identityos/integration.rego` policy. Start/rebuild the catalogue.
3. Sign in as an organisation administrator. Open `/organization/trust-configuration` or select **Trust Configuration**.
4. Select **New draft**. All seven categories and fourteen parameters load from the platform defaults.
5. Enable appropriate categories/optional parameters and adjust weights. Enabled category weights must total
   100%; enabled parameters inside every enabled category must total 100%. Mandatory controls remain enabled.
6. Choose thresholds and explicit missing-data behaviour. Freshness cannot exceed platform limits. Save the draft.
7. Select **Validate**. Correct errors, save and validate again. Review the version and select **Publish**.
8. A published version cannot be edited. Create another draft for changes. Publishing retires the previous active
   version; previous evaluations retain their scores, explanations and configuration snapshots.
9. Platform administrators can open `/platform/trust-management` to maintain master labels/default weights and
   manage a selected organisation. Changing defaults affects new drafts; it does not rewrite published weights.

The UI has an arithmetic simulation. It uses sample values only and never creates evidence or grants access.

## Signal and evaluation flow

```text
Authoritative provider -> authenticated POST /api/v1/trust/signals -> trusted evidence
Organisation admin -> draft -> save -> validate -> publish immutable version
POST /api/v1/trust/evaluations -> load active version -> select scoped latest evidence
  -> check freshness/fallbacks -> normalise -> weighted categories -> weighted overall score
  -> mandatory overrides/threshold recommendation -> persist evaluation, signals and local audit
Application authorisation -> validate token/account/tenant/permissions/consent/resource policy
  -> evaluate trust for the token's subject and session -> enforce mandatory/completeness/step-up outcomes
```

Initial normalisation is `BINARY`: `SUCCESS=100`, `FAILED=0`, `UNAVAILABLE` invokes the configured fallback.
`NEUTRAL` uses 50, `EXCLUDE` re-normalises eligible parameters within that category, and `INCOMPLETE`/`FAIL_SAFE`
restrict access when required evidence is unavailable. An enabled category with no eligible signals is incomplete.
No time-decay is applied in this baseline; evidence expires at its parameter-specific freshness window.

The mandatory gates are `SESSION_VALID`, `ACCOUNT_ACTIVE` and `COMPROMISE_CLEAR`. They are checked even when
their category has zero weight or is disabled. They cannot be disabled or changed to optimistic fallbacks.
Missing/stale mandatory evidence produces a restrictive decision, as does a failed check at any overall score.
Authentication/session signals require a session ID. Account/device/incident checks can be subject-wide
(`sessionId` omitted) or session-specific, according to the provider's meaning.

Example trusted signal body (use an authorised producer bearer token):

```json
{
  "eventId": "00000000-0000-4000-8000-000000000001",
  "subjectType": "USER",
  "subjectId": "canonical-keycloak-subject",
  "organizationId": "org_trust_test",
  "applicationId": "app_trust_test",
  "sessionId": "actual-token-sid",
  "signalType": "SESSION_VALID",
  "outcome": "SUCCESS"
}
```

Do not send weights, a fabricated source identity, raw personal data or client-supplied verification flags.
Use a new event UUID for new evidence and retain it across delivery retries. `occurredAt` is optional; omitted
values use server time. If supplied, it must not be in the future. A session signal must use the actual token `sid`.
Evaluations require canonical token `sub`, not username/email. The organisation users API now includes `subjectId`.

Hosted login validates the returned access token and queues a canonical `LOGIN_SUCCESS` event. Configure the
producer credentials and apply the onboarding outbox migration so it can deliver. Registration flags and dummy
OTP results are deliberately excluded from scored evidence. Existing dummy verification remains a development
flow; a real verification provider must submit `PROFILE_VERIFIED` from server-validated proof.
Organisation pre-login OTP events are likewise excluded because they do not identify an authenticated user/session.

Evaluations now collect enabled/unlocked account status and online session evidence directly from Keycloak,
after verifying canonical identity and organisation/application membership. Configure the evidence reader as
described in [REAL_EVIDENCE_SETUP.md](REAL_EVIDENCE_SETUP.md). Hosted login records the signed canonical subject
and session, bound to the identity registry. Session start time supplies login freshness; evaluation does not
pretend to be a new login. Missing reader credentials or failed lookups produce UNAVAILABLE evidence.

**Additional providers still required in your deployment:** current MFA/re-authentication evidence, verified
profile proof, device posture, network reputation, behavioural baseline and incident status. Authenticated
push ingestion and context-validated pull provider adapters are implemented; configure actual sources before
expecting those checks to pass. Until mandatory providers supply evidence, expect `DENY`; missing optional default signals may produce
`INCOMPLETE`. A score recommending step-up does not itself perform MFA: the application must invoke its identity
provider's MFA/re-authentication flow, submit verified evidence and request a fresh evaluation before retrying.

Integration authorisation always evaluates trust, including when `minimumTrustScore=0`. It checks the evaluation
subject, tenant, application and session, completeness, mandatory failures and `ALLOW` recommendation in addition
to the application minimum. OPA checks the corresponding booleans independently of resource permissions/consent.
The authorization response/audit now includes trust evaluation ID and configuration version.

## Check the flow after setup

Set `TRUST_ADMIN_TOKEN` to an organisation/platform administrator token. For a read/evaluate check with real evidence:

```powershell
.\trust-service\scripts\check-trust-flow.ps1 -OrganizationId org_test -ApplicationId app_test -SubjectId TOKEN_SUB -SessionId TOKEN_SID
```

For a **dedicated test organisation only**, set `TRUST_ONBOARDING_TOKEN`, `TRUST_AUTHENTICATION_TOKEN` and
`TRUST_TELEMETRY_TOKEN` to their dedicated service tokens. Then run:

```powershell
.\trust-service\scripts\check-trust-flow.ps1 -OrganizationId org_trust_test -ApplicationId app_trust_test -SubjectId TEST_SUB -SessionId TEST_SID -PublishTestConfiguration -SeedSyntheticSignals
```

This explicitly publishes a test configuration, submits all fourteen successful checks and verifies `100/ALLOW`.
Use an isolated synthetic-test deployment with `TRUST_KEYCLOAK_EVIDENCE_ENABLED=false` and no pull-provider URLs;
live evidence collection intentionally overrides synthetic account/session evidence.
It then submits `SESSION_VALID=FAILED`, expects `89.5/DENY` with the baseline weights, and verifies historical
retrieval. The synthetic failed session remains in the test organisation; never use this mode against real users.

Also verify these scenarios:

| Check | Expected result |
| --- | --- |
| Change category total to 99, save, validate | Validation fails; publish unavailable |
| Edit a published version through PUT | HTTP 409 |
| No active configuration | HTTP 409 with a configuration-required explanation |
| Omit mandatory evidence or use a different session | DENY with mandatory reason codes |
| Use only stale optional evidence with INCOMPLETE fallback | Incomplete, restricted by integration authorization |
| Change organisation in an org-admin request | HTTP 403; other tenant evaluations remain inaccessible |
| Send evidence with an application client token | HTTP 403 |
| Re-send an identical event ID/body | DUPLICATE, no extra signal row |
| Publish v2, retrieve a v1 evaluation by ID | Original v1 score/explanation remains unchanged |
| Trust is ALLOW but role/scope/consent/resource policy denies | Access remains denied |
| App minimum is zero but a mandatory check fails | Access remains denied |

GET `/api/v1/trust/evaluations/{id}` retrieves a saved evaluation. GET `/api/v1/trust/users/{sub}` returns the latest
saved evaluation for required `organizationId` and `applicationId`; it does not calculate a new score or create
history. Use POST `/api/v1/trust/evaluations` for a new evaluation. UI refreshes no longer create evaluations
for every user on the organisation users list.

On **All Users Details**, select a user and click **Evaluate trust** to calculate and save an evaluation.
Registration by itself creates an account, not a trust evaluation. If no configuration is active, the screen
shows a link to create and publish one. Authentication and service failures are displayed instead of being
silently treated as missing scores. **Re-evaluate trust** resolves the user's latest active application session
from Keycloak and refreshes account/session and configured provider evidence. It does not reuse an old saved
session. End-user and integration authorization requests always check their exact session; a missing/revoked
session is not replaced with another one. Missing mandatory evidence still restricts access. Partial scores
are labelled as incomplete. **Refresh** reloads saved results without creating evaluations.

## Automated verification

```powershell
cd trust-service
mvn test
# Optional database-backed lifecycle test: use a disposable LOCAL PostgreSQL database, never production.
$env:TRUST_FRAMEWORK_TEST_DB_URL='jdbc:postgresql://127.0.0.1:55487/trust_framework_test'
$env:TRUST_FRAMEWORK_TEST_DB_USER='trust_test'
$env:TRUST_FRAMEWORK_TEST_DB_PASSWORD=''
mvn test
```

The persistence test creates/drops a uniquely named schema in that local test database. It checks repeatable SQL,
configuration publishing, 100-point scoring, duplicate handling, tenant/session isolation, mandatory denial and
immutable historical results. Pure tests verify the document's 83-point example and missing/stale/fallback rules.
HTTP-backed collector tests cover canonical/context binding, selecting active application sessions, revoked,
locked/disabled/expired sessions, unavailable sources, provider context and signal validation, timestamp
preservation and service-token reuse. Onboarding tests check canonical hosted login/outbox evidence.

Run `mvn test` in onboarding-and-identity-service, audit-service and api-gateway-service. In Catalogue_Service run
`node node_modules/typescript/bin/tsc --noEmit --incremental false` and `npm run build`. Run OPA tests using
`opa test identity-os-opa/policies/identityos` with the project's pinned OPA version, or the equivalent container.
