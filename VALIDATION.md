# Validation — 20 November 2026

* Installed server and build dependencies: Keycloak **26.8.2**.
* Maven package/security tests: **11 passed**, zero failures/errors.
* Passenger `npm run test:auth`: **40 passed**.
* Passenger `npm run lint`: passed.
* Passenger TypeScript `tsc --noEmit`: passed.
* Isolated real Keycloak integration: passed token issuance (access/ID/refresh),
  audience `hopon-identity-api`, PASSENGER role, ticket replay, wrong proof followed
  by replay, disabled/deleted/non-passenger accounts, missing fields, cross-realm
  binding, eight concurrent consumers with exactly one winner, registration,
  refresh rotation/replay, refresh-token server logout and post-logout refresh
  rejection. Actual ticket expiry was checked after 62 seconds.
* Integration uses synthetic Identity/OTP responses, production provider code and
  real Keycloak storage/sessions/tokens; it does not send SMS or touch live users.
* Provider deployed to the running `hopon-keycloak` development container; client
  `hopon-passenger-app` opted in with `hopon.login-ticket.enabled=true`.
* Public tunnel smoke test passed: discovery lists the custom grant; missing fields
  return HTTP 400 `invalid_request`; a fabricated ticket returns HTTP 400 `invalid_grant`.
* Live client remains public, Standard flow enabled, Direct access grants disabled,
  consent disabled. Existing PKCE/browser redirect settings and audience mapper remain.

The active passenger sign-in screen/provider imports `ticket-sign-in.ts`, which
uses the original PKCE verifier with the custom grant. Its session adapter uses
`endServerSession` for logout. No browser module is imported by that active flow.

A real-device login using an actual SMS OTP and live protected Identity profile was
not exercised. Existing profile, secure-storage and refresh behavior is covered by
the app authentication tests. The dev deployment updates the current container's
writable layer; rebuild the supplied Dockerfile before recreating the container.
The Dockerfile now runs the backend security tests during image builds.

## Subsequent invalid-grant diagnostics

The diagnostic build adds closed server-side reason codes and keeps all
`invalid_grant` descriptions identical. The expanded unit suite has **13 passing
tests**, including reason-code/public-error separation and assigned/runtime
required-action classification. The atomic ticket store and consumption order
are unchanged.

The previously captured failed login events already contain
`auth_method=hopon_login_ticket`, which is set only after ticket lookup, binding,
PKCE and enabled PASSENGER account validation. The account has no explicitly
assigned required actions, but lacks first name, last name and email. The realm
requires all three fields and enables the Verify Profile action. This identifies
the required-action gate as the failing branch and predicts the runtime reason
`REQUIRED_ACTION_VERIFY_PROFILE`.

The expanded real-Keycloak integration test reproduced a fresh ticket rejection
for an enabled PASSENGER with those missing profile fields. It verified the exact
server code `REQUIRED_ACTION_VERIFY_PROFILE`, identical generic public error text,
and rejection of a second exchange of the consumed ticket. The diagnostic build's
public tunnel smoke test also passed. A fresh affected-app OTP attempt after this
diagnostic deployment has not yet been observed; its live reason remains to be
correlated when that attempt is made.

This is an account/profile-policy mismatch, not evidence of a different ticket
store. Do not clear/skip required actions or reinsert the consumed ticket. Resolve
the Keycloak profile synchronization/requirements and use a fresh OTP ticket.

## Admin tunnel repair — 21 November 2026

A controlled plain-Keycloak 26.8.2 comparison with the same hostname/proxy settings
returned identical origin-validation results with and without the provider. Both
accepted the public origin and rejected the tunnel-rewritten localhost origin.

The authenticated CLI identified the owned tunnel as `kind-chair-ztr2hs8.asse`;
its public port was confirmed to reach the same Keycloak issuer as the existing
`4c7cs42p-8080.asse.devtunnels.ms` URL. Port 8080 was configured with
`--origin-header unchanged` (reported by the CLI as `originRequestHeader: unchanged`).
No Keycloak client Web Origins were changed. An unrelated public Origin still
receives HTTP 403.

A clean browser with normal request headers then completed admin login through
the real public tunnel with the SPI installed:

* Token endpoint: HTTP 200.
* Session iframe initialization: HTTP 204.
* Admin serverinfo and whoami: HTTP 200.
* Admin navigation rendered; no Keycloak error page or remaining login form.
