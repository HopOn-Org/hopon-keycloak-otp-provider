# HopOn Keycloak OTP provider

Targets **Keycloak 26.8.2**, Java 21. The `oauth2-grant-type` SPI is internal:
recompile and rerun the integration suite before upgrading Keycloak.

## Driver support

The provider supports `hopon-passenger-app` and `hopon-driver-app`. Existing
passenger calls without `client_id` retain their passenger default. Driver calls
must pass `client_id: "hopon-driver-app"` to the shared OTP endpoints:

```http
POST /realms/hopon/hopon-auth/otp/request
Content-Type: application/json

{"phone_number":"+94771234567","client_id":"hopon-driver-app"}
```

```http
POST /realms/hopon/hopon-auth/otp/verify
Content-Type: application/json

{"otp_session_id":"<uuid>","otp_code":"123456","code_challenge":"<S256-challenge>","client_id":"hopon-driver-app"}
```

Existing drivers receive an EXISTING response with a 60-second `login_ticket`.
New drivers receive a NEW response with a registration proof. Register them with:

```http
POST /realms/hopon/hopon-auth/driver/register
Content-Type: application/json

{"registration_proof":"<proof>","first_name":"First","last_name":"Driver","email":"optional@example.com","code_challenge":"<same-S256-challenge>","client_id":"hopon-driver-app"}
```

Successful registration returns REGISTERED, `login_ticket`, and `expires_in: 60`.
The driver registration route pins the driver client; the passenger route pins
the passenger client and rejects a mismatched explicit client ID. Requests for
unknown, disabled or confidential application clients are rejected before calling
the Identity service. Driver registration is forwarded to
`/internal/auth/driver/register`; OTP request/verification use the existing shared
Go endpoints with the selected client ID. Go migration 12 must be applied first.

Exchange the ticket at the normal token endpoint using the existing custom grant
and original PKCE verifier, with `client_id=hopon-driver-app`. Refresh and logout
also use that same driver client ID. Tickets are bound to the realm, exact client
and PKCE challenge: driver/passenger tickets cannot be exchanged across apps.
Both browser authentication and browser-free grants require the role matching
the client (DRIVER or PASSENGER), preserve required-action checks, and consume
tickets once. Optional email in the Go API must match the realm's profile policy;
if Keycloak requires email, collect it before login rather than bypassing its
required actions.

Drivers receive DRIVER for onboarding access, including while PENDING, REJECTED,
SUSPENDED or EXPIRED at the driver-profile level. Disabled Keycloak users remain
blocked. Driver approval is checked by the Go service's current eligibility API,
not by this SPI or by the DRIVER role alone. After login, load
`GET /api/v1/drivers/me`; ride services must check the internal eligibility API.

Configure the enabled **public** `hopon-driver-app` client with the same audience,
PKCE, refresh, browser flow and `hopon.login-ticket.enabled=true` settings below.
Ensure the DRIVER realm role exists. Public application clients have no service
account/client secret; keep `HOPON_INTERNAL_TOKEN` only on Keycloak and the Go
service. No realm/client configuration is automatically changed by the provider.

The Identity HTTP timeout is now 20 seconds for OTP calls and 30 seconds for
registration, exceeding the Go service's 15/20-second deadlines. The previous
eight-second timeout could interrupt otherwise valid registration work.

## Browser-free passenger and driver login

OTP request/verification and registration remain unchanged. Generate a cryptographically
random RFC 7636 verifier (43–128 unreserved ASCII characters) and its base64url, unpadded
SHA-256 challenge. Send the challenge to OTP verification and registration. Keep the
same verifier in memory through registration and token exchange. Never put tickets,
proofs, verifiers or tokens in URLs, logs, analytics or navigation parameters.

Tickets use the existing Keycloak `singleUseObjects` store, expire after 60 seconds,
and are atomically removed before proof/binding/account validation. A failed proof
burns the ticket. Browser authentication and this grant share the same ticket:
only one can succeed. On an ambiguous network failure, restart OTP verification;
do not automatically retry an exchange. An expired ticket requires another OTP flow.

In PowerShell, set `$ticket` to the `login_ticket` returned by OTP verification or
registration and `$verifier` to the **original** PKCE verifier, then execute:

```powershell
curl.exe --request POST "https://4c7cs42p-8080.asse.devtunnels.ms/realms/hopon/protocol/openid-connect/token" `
  --header "Content-Type: application/x-www-form-urlencoded" `
  --header "Accept: application/json" `
  --data-urlencode "grant_type=urn:hopon:params:oauth:grant-type:login-ticket" `
  --data-urlencode "client_id=hopon-passenger-app" `
  --data-urlencode "login_ticket=$ticket" `
  --data-urlencode "code_verifier=$verifier" `
  --data-urlencode "scope=openid profile"
```

HTTP 200 returns Keycloak's standard JSON contract (numbers below are illustrative;
actual lifetimes come from realm/client configuration):

```json
{
  "access_token": "<JWT>",
  "id_token": "<JWT>",
  "refresh_token": "<refresh token>",
  "token_type": "Bearer",
  "expires_in": 300,
  "refresh_expires_in": 1800,
  "scope": "openid profile"
}
```

Additional standard fields such as `session_state` and `not-before-policy` may be
present. Treat tokens as opaque credentials. Save the entire rotated session in
secure storage. `refresh_expires_in: 0` means no explicit refresh expiry is provided;
it does not waive server session/revocation checks.

Errors are OAuth JSON, e.g. `{"error":"invalid_grant","error_description":"Invalid or expired login ticket"}`:

| HTTP | error | Meaning / app action |
| --- | --- | --- |
| 400 | `invalid_request` | Missing/blank/repeated required form parameter; restart verification. |
| 400 | `invalid_grant` | Invalid, expired, consumed, incorrectly bound ticket/proof, disabled/missing user, missing application role, or outstanding required actions; restart verification. |
| 400 | `invalid_scope` | Request `openid profile`; offline access is deliberately unavailable. |
| 400 | `unauthorized_client` | Grant not enabled for this public passenger client, or interactive consent configured; fix server config. |
| 400/401 | `invalid_client` | Token endpoint client validation failed. |
| 400 | `unsupported_grant_type` | Provider missing/not loaded. |

Token endpoint validation may reject malformed/duplicate parameters before the
provider runs. Failures never include ticket values or account details.

## Client and realm configuration

* `hopon-passenger-app` and `hopon-driver-app`: OIDC **public clients**, Client authentication OFF. No app secrets.
* Set client attribute `hopon.login-ticket.enabled` to string `true` to explicitly opt in.
* Keep Standard flow ON and existing browser flow binding/redirects to preserve browser login.
* Keep Direct access grants OFF; service accounts and implicit flow OFF.
* Consent required OFF. Required actions cannot be completed by this grant and cause rejection.
* Enable refresh tokens (client advanced setting); retain configured SSO/client session
  idle/max lifetimes, access-token lifespan and realm refresh revocation/max-reuse policy.
  Set Revoke Refresh Token ON and maximum reuse 0 when rotation with replay detection is desired.
* Preserve default scopes and mappers: `basic`, `roles`, `profile`, and
  `hopon-identity-api-access` (the existing audience mapper must include
  `hopon-identity-api` in the access token). Preserve phone/custom claims and role scope mappings.
  A mapper assigned only as an optional scope will not run unless requested; this
  grant deliberately accepts only `openid` and `profile`, so needed scopes must be default.
* Keep HTTPS issuer/public hostname equal to
  `https://4c7cs42p-8080.asse.devtunnels.ms/realms/hopon`.
  Identity profile API is `https://4c7cs42p-8081.asse.devtunnels.ms/api/v1/passengers/me`.

The provider uses `AuthenticationProcessor.attachSession`, configured client scopes,
`OAuth2GrantTypeBase` and `TokenManager`. It creates normal online user/client sessions;
Keycloak applies protocol mappers, role scopes, token lifetimes, signing, refresh,
revocation and session limits. No manual JWT signing or admin impersonation occurs.
The grant is not a direct/password grant and does not invoke that flow. Custom client
policies tied specifically to authorization-code/password events do not automatically
apply to a custom grant; configure/test policies accordingly.

## Refresh and browser-free logout

```powershell
curl.exe --request POST "https://4c7cs42p-8080.asse.devtunnels.ms/realms/hopon/protocol/openid-connect/token" `
  --header "Content-Type: application/x-www-form-urlencoded" `
  --data-urlencode "grant_type=refresh_token" `
  --data-urlencode "client_id=hopon-passenger-app" `
  --data-urlencode "refresh_token=$refreshToken"

curl.exe --request POST "https://4c7cs42p-8080.asse.devtunnels.ms/realms/hopon/protocol/openid-connect/logout" `
  --header "Content-Type: application/x-www-form-urlencoded" `
  --data-urlencode "client_id=hopon-passenger-app" `
  --data-urlencode "refresh_token=$refreshToken"
```

Logout uses Keycloak's supported refresh-token logout and returns **204 No Content**.
Clear local credentials even when offline; surface that server logout was unconfirmed.
Subsequent refresh fails after successful server logout. Already issued bearer access
tokens may remain accepted by APIs doing only local JWT verification until their expiry;
immediate API invalidation requires session-aware validation/introspection on that API.

## Build/deploy

```powershell
mvn clean verify
docker build --tag hopon-keycloak:otp-dev .
```

Deploy the rebuilt image with the existing persistent data/configuration and restart
Keycloak. For an existing installation, copy the built provider JAR into
`/opt/keycloak/providers/`, run `kc.sh build` for optimized deployments, then restart.
Keep a backup of the previous JAR/image for rollback. Do not install two copies of
the provider under different filenames. All cluster nodes need the same JAR and
shared Keycloak single-use storage; never substitute an in-process ticket map.
For this local development container, after authenticating its `kcadm.sh` session,
`python scripts/deploy-dev-grant.py` backs up the current JAR/client attributes,
merges the opt-in attribute, installs the built JAR, and restarts `hopon-keycloak`.
This updates that container's writable layer; rebuild/deploy the image before
recreating the container. Rollback artifacts are under `target/`; move them to
private deployment backup storage before running `mvn clean`.
The existing `HOPON_IDENTITY_URL` and `HOPON_INTERNAL_TOKEN` environment variables
remain required for OTP/registration. Never expose that internal token to the app.

After authenticating `kcadm.sh` as an operator, opt in the existing client without
replacing its other attributes:

```sh
kcadm.sh update clients/<passenger-client-internal-id> -r hopon \
  -s 'attributes."hopon.login-ticket.enabled"=true'
```

Check discovery `grant_types_supported` for
`urn:hopon:params:oauth:grant-type:login-ticket`. An invalid random ticket should
return `invalid_grant`, never tokens. Verify real OTP login, audience, phone claims,
protected profile loading, refresh and logout in the target environment.

## Tests

### Safe ticket-grant diagnostics

Rejections log `HOPON_LOGIN_TICKET_REJECTED reason=<CODE>` and add the same closed
enum value to the Keycloak event detail `hopon_ticket_reason`. No ticket/verifier,
OTP, token, request body, stored ticket data or arbitrary exception/action text is
included. Every `invalid_grant` branch returns the same public description:
`Invalid or expired login ticket`. Reason codes stay server-side.

| Server reason | Validation that failed |
| --- | --- |
| `CLIENT_NOT_ALLOWED`, `CLIENT_NOT_PUBLIC`, `CONSENT_REQUIRED`, `GRANT_DISABLED` | Client eligibility/configuration |
| `LOGIN_TICKET_PARAMETER_INVALID`, `CODE_VERIFIER_PARAMETER_INVALID`, `SCOPE_INVALID` | Form parameters/scope |
| `TICKET_UNAVAILABLE` | Atomic removal found no valid ticket; malformed, absent, expired and already consumed tickets are intentionally indistinguishable |
| `REALM_MISMATCH`, `CLIENT_MISMATCH`, `PKCE_MISMATCH` | Original ticket binding/proof |
| `USER_ID_MISSING`, `USER_NOT_FOUND`, `USER_DISABLED` | Ticket account resolution/state |
| `PASSENGER_ROLE_NOT_CONFIGURED`, `PASSENGER_ROLE_MISSING` | Realm role configuration/membership |
| `REQUIRED_ACTION_VERIFY_PROFILE` | Assigned or runtime-triggered Verify Profile action |
| `USER_REQUIRED_ACTIONS`, `SESSION_REQUIRED_ACTIONS` | Other account/authentication-session required actions |

Required actions are evaluated even when the account's stored `requiredActions`
list is empty. For example, Verify Profile can add an action at login because the
realm requires first name, last name or email and Keycloak does not have them.
Fix profile synchronization or deliberately align realm profile requirements with
the passenger registration contract; do not bypass actions in the ticket grant.
A required-action rejection has already consumed the ticket, so retry with a fresh
OTP/ticket after resolving the account/configuration issue.

Issuance, browser consumption and grant consumption all call `LoginTickets` using
`session.singleUseObjects()` and the same key prefix. Diagnostics do not pre-read,
extend TTLs, reinsert consumed tickets, or weaken failed-proof consumption.

```powershell
mvn verify
python scripts/test-grant-integration.py
# Reuse an already installed Keycloak 26.8.2 image if needed:
python scripts/test-grant-integration.py --image hopon-keycloak:otp-dev
```

The isolated integration test uses real Keycloak sessions/tokens and the production
OTP endpoints with a **synthetic Identity response server**. It verifies issuance,
audience, roles, registration, PKCE mismatch, replay/concurrency, realm binding,
disabled/deleted/non-passenger users, actual 60-second expiry, refresh rotation,
refresh replay and server logout. It needs Docker and free ports 18080/18081,
creates an ephemeral realm/container, and removes the container on completion.
It neither sends real SMS nor changes the live realm. Unit tests cover validation
and ticket storage. In the passenger repository run `npm run test:auth`,
`npm run lint`, and `npx tsc --noEmit`.

`python scripts/smoke-live-grant.py` checks the supplied public tunnel's discovery
and OAuth errors using fabricated credentials only; it never requests an OTP.

## Admin console behind VS Code Dev Tunnels

The plain development container and the SPI deployment must be compared with
identical hostname/proxy settings. The local plain container was started without
hostname/proxy overrides; the SPI container sets the public HTTPS hostname and
`KC_PROXY_HEADERS=xforwarded`.

A controlled test on Keycloak 26.8.2 with those matching settings produced the
same results with and without the SPI: a public browser origin reaches normal
OAuth code validation, while `Origin: http://localhost:8080` returns HTTP 403
`Invalid origin`. The provider JAR contains no bundled Keycloak classes or CORS
overrides. A clean browser also completed admin login with the SPI when using
direct transport while retaining the public HTTPS browser origin.

Dev Tunnels rewrites the Origin header by default. Preserve the real browser
origin on port 8080 instead of broadening the master admin client's Web Origins.
The installed portable CLI's supported command is:

```powershell
# Sign in using the account that owns the VS Code tunnel.
.\target\devtunnel.exe user login
# For a GitHub-owned tunnel, use: .\target\devtunnel.exe user login -g

.\target\devtunnel.exe list
# Use the owned tunnel ID from that list, not the public URL's prefix.
.\target\devtunnel.exe port update <owned-tunnel-id> -p 8080 --origin-header unchanged
```

`python scripts/preserve-dev-tunnel-origin.py` previews this operation.
With `--apply --tunnel-id <owned-tunnel-id>`, it backs up non-credential port options, applies only that origin
setting, and checks that public-origin requests reach normal OAuth validation
while an unrelated origin remains rejected. It requires tunnel-owner sign-in.
It does not change Keycloak clients, tunnel access controls, or the Identity port.
After applying, verify a fresh admin login through the public tunnel.
