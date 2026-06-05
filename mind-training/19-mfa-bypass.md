# 🔓 MFA Bypass — Breaking the Second Factor

Multi-factor authentication is the last defense before account takeover — and it's frequently implemented as a client-side check, a skippable step, or a race condition away from defeat. The most dangerous MFA bypasses require zero interaction with the victim's second factor.

## Triggers — What to Look For

- **Multi-step login flow** (enter password → redirect to 2FA page → verify code) — each step is a potential skip point
- **Backup codes / recovery codes** — often numeric-only, short, brute-forceable
- **"Remember this device" checkbox** — how is device trust stored? Cookie? Token? Can it be stolen or forged?
- **MFA enrollment/disable flow** — what happens between clicking "enable 2FA" and scanning the QR code?
- **API endpoints that don't re-check MFA** — password change, email change, API key generation after initial auth
- **Push notification MFA (Duo, MS Authenticator)** — susceptible to fatigue attacks
- **SMS-based 2FA** — SIM swap, SS7 interception, or the code being leaked in responses

## Mind Training — Patterns from Real Bugs

1. **"Direct navigation past the 2FA page"** → After entering password at `/login`, user is redirected to `/2fa-verify`. But navigating directly to `/dashboard` works — the session is already authenticated after password, 2FA is only a client-side gate. (Multiple researchers — $3,000-$10,000; one of the most common MFA bypasses on HackerOne)

2. **"Response manipulation: change `success: false` to `success: true`"** → 2FA verification API returns `{"success": false}` for wrong code. Intercept response, change to `{"success": true}` — frontend JS processes it and redirects to dashboard. Backend never rechecks. ($5,000 — private program via @rez0)

3. **"Backup codes have no rate limit"** → 8-digit numeric backup codes with 10 attempts before lockout? No — there's no lockout. Brute-force all 10^8 combinations. Or better: backup codes are 6 digits (10^6 = 1M possibilities) with no rate limit. (Arne Swinnen — $5,000 multiple programs)

4. **"Race condition on MFA disable"** → User clicks "disable 2FA" → API call to `/api/mfa/disable`. Send the same authenticated request from attacker's session in the time window before the server invalidates the MFA association. TOCTOU between check and disable. ($3,500 — SaaS programs)

5. **"Session persists after MFA disable → re-enable doesn't apply"** → User has active session. Admin disables and re-enables MFA on user's account. Existing session remains valid without ever completing new MFA challenge. Session tokens minted pre-MFA persist indefinitely. (Alex Birsan — $4,000+ enterprise programs)

6. **"OAuth login bypasses MFA entirely"** → User has MFA on direct login. But "Login with Google" creates a session without triggering MFA flow. If attacker compromises victim's Google account (no MFA there), they bypass the app's MFA completely. ($5,000-$15,000 — critical finding across enterprise apps)

7. **"MFA code leaked in API response"** → After requesting SMS code, check the API response body, response headers, or request to a verification endpoint. Some implementations return the OTP in the response for "convenience" during development — and forget to remove it. (Pravin Ponnusamy — $6,000 multiple programs; filed under "information disclosure")

8. **"Push notification fatigue: spam approve prompts"** → Send 50+ MFA push notifications to victim at 3 AM. Exhausted user taps "Approve" to make it stop. Used in Uber breach (Lapsus$ group, 2022) and Cisco breach (Yanluowang, 2022). Now a recognized attack pattern.

9. **"Password reset flow skips MFA"** → User resets password via email link → logs in with new password → no MFA challenge. The reset flow creates a new session that's "trusted" and bypasses 2FA. Attacker only needs access to victim's email. ($3,000-$7,000 — common across programs)

10. **"Device trust cookie is a static value"** → "Remember this device for 30 days" sets cookie `mfa_verified=true` or `device_token=STATIC_HASH`. If the hash is predictable (hash of user-agent + user-id) or the cookie is simply `true`/`1`, any attacker can craft it. ($4,000 — enterprise SaaS)


## If You See X -> Test for Y Patterns

| If you see... | Test for... | Real report reference |
|:---|:---|:---|
| Multi-step login (password -> 2FA page) | Direct navigation to /dashboard after password | Multiple, $3K-$10K |
| JSON response with `success: false` for wrong OTP | Change to `success: true` in response | rez0 (2022), $5,000 |
| Backup codes (numeric only, short) | Brute-force backup codes with no rate limit | Arne Swinnen, $5,000 |
| "Remember this device" checkbox | Check if cookie is static or predictable | Enterprise SaaS |
| MFA disable endpoint | Send disable request from attacker session | TOCTOU race, $3,500 |
| "Login with Google/Facebook" | OAuth flows often skip MFA | Multiple, $5K-$15K |
| SMS OTP code | Check API response for OTP value | Pravin Ponnusamy, $6,000 |
| Password reset flow | Reset password creates session with no MFA | Multiple, $3K-$7K |
| Push notification MFA | Send 50+ push notifications (fatigue attack) | Uber breach (Lapsus$, 2022) |

## Real-World Attack Flow: Response Manipulation MFA Bypass

```
Step 1: Login with credentials
Request:  POST /api/auth/login
{"username": "victim@target.com", "password": "leaked_password"}

Response: 200 OK
{"session": "abc123", "require_mfa": true}

Step 2: Navigate to MFA page - intercept response
Request:  GET /api/auth/mfa-status
Cookie: session=abc123

Response:
{"mfa_required": true, "mfa_completed": false, "redirect": "/mfa/verify"}

Intercept and MODIFY response:
{"mfa_required": false, "mfa_completed": true, "redirect": "/dashboard"}

Step 3: Navigate to dashboard (some apps check client-side flag)
Request:  GET /api/user/profile
Cookie: session=abc123

Response: 200 OK - Full account data returned
Session was already authenticated, MFA was a client-side gate only
```

## Decision Tree: Testing MFA Bypass

```
Found MFA-protected login?
|-- Enter correct password, intercept at MFA step
|   |-- Try navigating directly to /dashboard or /account (URL bypass)
|   |-- Try modifying JSON response (change false to true)
|   |-- Try removing MFA step from the flow (step skipping)
|
|-- Check backup codes
|   |-- Are they rate-limited? If no -> brute-force
|   |-- Are they short (6-8 digits)? If yes -> brute-force
|   |-- Can they be reused? If yes -> brute-force one, use multiple times
|
|-- Check OAuth/SSO
|   |-- Does "Login with Google" trigger MFA? If no -> use OAuth to bypass
|
|-- Check password reset
|   |-- After reset, does new session require MFA? If no -> bypass via reset
|
|-- Check device trust
|   |-- Is the "remember device" cookie static? If yes -> steal/forge it
|
|-- Check API endpoints
|   |-- Can you change email/password without MFA re-check?
|   |-- Can you generate API keys without MFA?
```

## Validation Checklist

- [ ] **Prove full authentication without valid second factor**: Show dashboard access, API access, or account actions without completing MFA
- [ ] **Not a self-bypass**: Demonstrate this works on a victim account, not just your own (or show the pattern is account-agnostic)
- [ ] **MFA was actually enabled and enforced**: Confirm 2FA is active on the test account before demonstrating bypass
- [ ] **Works from a fresh session/IP**: Not just a cached session — prove it works from attacker's machine
- [ ] **Document the exact flow**: Step-by-step with request/response showing where MFA is skipped

## Escalation Paths

- **MFA bypass → Full ATO**: Any MFA bypass with valid credentials = complete account takeover
- **MFA bypass + Credential stuffing → Mass ATO**: Bypass turns leaked password databases into guaranteed compromises
- **MFA bypass + OAuth → Persistent backdoor**: Link attacker's social login → MFA never checked again
- **MFA bypass → Privileged account takeover**: Target admin accounts with known/leaked passwords → org-wide compromise
- **MFA bypass → Compliance violation**: For regulated industries (healthcare, finance), broken MFA = audit failure + legal liability

## NEXT — Related Classes

- **→ 03-auth-bypass.md** — MFA bypass is a specialized form of authentication bypass
- **→ 16-oauth-oidc.md** — OAuth flows often skip MFA, creating a bypass path
- **→ 10-race-conditions.md** — Race conditions in MFA enable/disable create TOCTOU bypasses
