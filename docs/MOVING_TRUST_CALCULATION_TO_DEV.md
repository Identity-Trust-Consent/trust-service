# Moving Trust Calculation from Local Testing to Development

The `trust-service` should continue to calculate the final trust score. The telemetry service should only send the evidence needed for each trust parameter.

In local testing, telemetry demo mode returns `SUCCESS` for all telemetry and incident signals. This is useful for testing the integration, but it is not a real security check. In the development environment, turn demo mode off and connect real checks.

## Current Flow

1. A user or application asks `trust-service` to evaluate trust.
2. `trust-service` calls `network-telemetry-service` with a server-to-server URL and token.
3. Telemetry returns signals such as `DEVICE_RECOGNIZED`, `NETWORK_REPUTATION`, `LOCATION_CHECK`, and `COMPROMISE_CLEAR`.
4. `trust-service` combines telemetry signals with Keycloak and other evidence.
5. `trust-service` calculates and saves the final score, decision, category scores, and reasons.

Do not move the final score formula into telemetry unless that is a separate product decision. Keeping it in `trust-service` gives every parameter one versioned configuration, one set of weights, one freshness rule, and one audit record.

## What Changes in Development

| Area | Local testing now | Development environment |
| --- | --- | --- |
| Telemetry mode | `TELEMETRY_DEMO_MODE=true` returns fake `SUCCESS` | `TELEMETRY_DEMO_MODE=false` |
| Telemetry data | No real device, network, location, or incident check | Read data from approved security sources |
| Service URL | `http://localhost:8090` | Internal HTTPS development URL |
| Credentials | Local shared token | Secret stored in the development secret manager |
| Trust calculation | `trust-service` calculates the score | No change; `trust-service` still calculates the score |
| Missing data | Demo hides missing evidence | Return `UNAVAILABLE`; `trust-service` applies the configured policy |

## Required Configuration Changes

Set these variables on the `network-telemetry-service` development deployment:

```text
TELEMETRY_DEMO_MODE=false
TELEMETRY_EVIDENCE_TOKEN=<strong-development-secret>
NETWORK_TELEMETRY_PORT=8090
```

Set these variables on the `trust-service` development deployment:

```text
TRUST_TELEMETRY_EVIDENCE_URL=https://<dev-telemetry-host>/api/v1/telemetry/trust-evidence
TRUST_TELEMETRY_EVIDENCE_TOKEN=<same-development-secret>

TRUST_INCIDENTS_EVIDENCE_URL=https://<dev-telemetry-host>/api/v1/telemetry/incident-evidence
TRUST_INCIDENTS_EVIDENCE_TOKEN=<same-development-secret>
```

Use separate development secrets from local secrets. Do not store these secrets in frontend files, source code, Git, or browser requests.

## Required Telemetry Code Changes

Today, `TelemetryController` returns `SUCCESS` only when demo mode is on. With demo mode off, it returns `UNAVAILABLE`.

To get real development results, replace the demo response with real evidence adapters. Every adapter must return one of these values:

- `SUCCESS`: the source checked the control and it passed.
- `FAILED`: the source checked the control and it failed.
- `UNAVAILABLE`: the source could not provide a trustworthy answer.

| Trust area | Signals | Example real source |
| --- | --- | --- |
| Device | `DEVICE_RECOGNIZED`, `DEVICE_POSTURE`, `DEVICE_SESSION_CONTINUITY` | Device management, endpoint security, or device fingerprint service |
| Network | `NETWORK_REPUTATION`, `APPROVED_NETWORK`, `ANONYMOUS_NETWORK_CLEAR` | IP reputation, VPN/proxy/Tor detection, or network allow-list |
| Location | `LOCATION_CHECK`, `IMPOSSIBLE_TRAVEL_CLEAR` | Geolocation plus previous authenticated login locations |
| Behaviour | `ACTIVITY_CHECK`, `BASELINE_CHECK` | Behavioural-risk system with real user activity data |
| Incidents | `COMPROMISE_CLEAR`, `INCIDENTS_CLEAR`, `ACCOUNT_TAKEOVER_CLEAR`, `POLICY_VIOLATIONS_CLEAR` | SIEM, fraud, case-management, or incident-management system |

The telemetry adapter must use and validate the evaluation request's user, organisation, application, session, and context. Evidence must belong to the same request.

## What Does Not Need to Change in Trust Service

No trust-score code change is required just to move from local testing to development. `trust-service` already:

- validates telemetry responses and allowed signal types;
- checks the returned user, organisation, application, and session;
- rejects future timestamps;
- applies freshness rules, weights, and missing-data policy; and
- saves the result and reasons.

If telemetry is configured but unavailable, `trust-service` records `UNAVAILABLE`. A mandatory unavailable or failed signal can deny access. This is expected fail-safe behaviour; do not send fake `SUCCESS` data to avoid it.

## Recommended Development Rollout

1. Deploy `network-telemetry-service` with demo mode disabled.
2. Add real adapters one trust area at a time.
3. Configure internal HTTPS URLs and development secrets in `trust-service`.
4. Create a new trust-configuration draft if enabled parameters, weights, or missing-data policies need to change. Published configurations are immutable.
5. Test a pass, fail, and unavailable case for every signal.
6. Check that saved trust evaluations show source, observed time, raw outcome, category score, final score, and decision.
7. Publish the reviewed configuration after all development tests pass.

## Tests to Run

- A real successful signal must give the parameter score `100`.
- A real failed signal must give the parameter score `0`.
- A provider timeout, invalid token, or unknown result must become `UNAVAILABLE`, never `SUCCESS`.
- A telemetry response for the wrong organisation, application, user, or session must be rejected and treated as unavailable.
- Old evidence must become stale according to the configured freshness period.
- A mandatory failed or unavailable control must lead to `DENY`.
- An optional unavailable control must follow its configured missing-data policy, such as `EXCLUDE` or `NEUTRAL`.

## Short Answer

1. Keep the final calculation in `trust-service`.
2. Set `TELEMETRY_DEMO_MODE=false` in development.
3. Add real telemetry and incident adapters in `network-telemetry-service`.
4. Point `trust-service` to the development telemetry HTTPS endpoints.
5. Store matching authentication tokens as development secrets.
6. Review and publish the trust configuration for the evidence available in development.
7. Never use demo `SUCCESS` signals in development.
