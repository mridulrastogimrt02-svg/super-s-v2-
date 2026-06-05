# 👤 ATO — Account Takeover

The highest-impact finding class. Every auth flow has a gap — find the one step where "authenticated" doesn't mean "authorized."
Pays $1,000–$35,000. Single-account ATO = high. Mass ATO via enumeration = critical.

## Triggers — What to Look For

- **Password reset flow**: Token in URL (leaks via Referer), no expiration, no invalidation after use, predictable tokens
- **Email/phone change**: No re-authentication required, no confirmation to OLD email, IDOR on user ID parameter
- **OTP/MFA implementation**: No rate limiting, OTP not bound to session, code reuse across attempts, backup codes enumerable
- **Magic link / passwordless**: Token in URL query parameter, long-lived tokens, no IP/device binding
- **OAuth/SSO flows**: State parameter missing or predictable, token exchange endpoint CSRF, redirect_uri manipulation
- **Session management**: No invalidation on password change, session tokens in localStorage, session fixation possible

## Mind Training — Patterns from Real Bugs

1. **"OTP has no rate limit — brute-force 4 digits in 10 minutes"**
   → r3verii (2023), Private Program, 3,500 EUR: The password reset OTP was 4 digits (10,000 possibilities) with no rate limiting, no lockout, and no session binding. Automated brute-force completed in under 10 minutes.

2. **"Email change accepts an array — type coercion adds attacker as co-owner"**
   → GitLab (2020), $35,000: The email change endpoint accepted `{"email": ["victim@target.com", "attacker@evil.com"]}`. Both addresses received the confirmation link. Attacker confirmed their address and gained full account access.

3. **"SVG upload stores XSS that fires in victim's session — silent ATO"**
   → Ahmad Mugh33ra (2022), Private Program: Uploaded an SVG avatar containing a script that exfiltrated the session cookie. Every user who viewed the attacker's profile had their session token sent to an attacker-controlled endpoint.

4. **"admin_id in the request body — change it, own the workspace"**
   → Mohamed Fares (2022), Private Program: The workspace settings endpoint included an `admin_id` field in the POST body. The server didn't verify that the requester was the current admin. Replacing with attacker's ID transferred full ownership.

5. **"Mass ATO via predictable user IDs + unprotected email change"**
   → Alareqi (2021), Private Program: Sequential user IDs combined with an IDOR on the email change endpoint (no re-auth). Script iterated through user IDs, changed each email to attacker-controlled, triggered password reset. Hundreds of accounts compromised in minutes.

6. **"Reset token leaks in Referer header when page loads external resources"**
   → Multiple Programs (2019–2023): Password reset page includes third-party analytics scripts. The reset token in the URL query string leaks via the HTTP Referer header to those third parties. Token remains valid, enabling ATO.

7. **"Host header manipulation sends reset link to attacker's domain"**
   → Multiple Programs (2020–2024): Application uses the Host header value to construct the password reset URL. Injecting `Host: evil.com` makes the app send `https://evil.com/reset?token=xxx` to the victim's email. If victim clicks, token goes to attacker.

8. **"Race condition on MFA verification — send 100 requests with the same code"**
   → Security Research (2023): MFA check-and-invalidate was not atomic. Sending 100 parallel requests with the same valid OTP code, several passed the check before the code was marked as used. Only one needs to succeed.

9. **"PII disclosure + predictable user ID structure = targeted ATO"**
   → Multiple Programs (2022): API endpoint leaks email addresses with sequential user IDs. Combined with weak password reset (only email required, no CAPTCHA), enables targeted account takeover at scale.

10. **"The reset flow has three steps — what if you skip step two?"**
    → Multiple Programs (2021–2024): Password reset flow: (1) enter email, (2) enter OTP, (3) set new password. Step 3 only checks the session token from step 1, not whether step 2 was completed. Skip straight from step 1 to step 3 with the session cookie.


## If You See X -> Test for Y Patterns

| If you see... | Test for... | Real report reference |
|:---|:---|:---|
| Password reset token in URL | Referer header leakage to 3rd parties | Multiple (2019-2023) |
| 4-digit OTP with no rate limit | Brute-force 10,000 combinations | r3verii (2023), 3,500 EUR |
| Email change without password | IDOR + email change = instant ATO | Multiple (2021-2024), $5K-$10K |
| Host header used in reset links | Host header injection -> attacker gets reset link | Multiple (2020-2024) |
| MFA after password entry | Direct navigation to /dashboard bypasses MFA | Common pattern |
| OAuth/SSO login | State missing -> CSRF account linking | Egor Homakov, multiple |
| SVG/HTML profile upload | Stored XSS in avatar -> steal session cookies | Ahmad Mugh33ra (2022) |
| Social login (Login with Google) | OAuth flows often skip MFA entirely | Multiple programs |
| JSON response with `success: true` | Response manipulation: change false to true | rez0 (2022), $5,000 |
| Array type accepted in JSON | Email change: `{"email": ["victim", "attacker"]}` | GitLab (2020), $35,000 |

## Real-World Attack Flow: Host Header Injection ATO

```
Step 1: Manipulate Host header during password reset
Request:  POST /api/auth/forgot-password
Host: attacker.com
{"email": "victim@target.com"}

Step 2: Server sends reset email with attacker's domain
Email received by victim contains:
"Click here to reset: https://attacker.com/reset?token=abc123xyz"

Step 3: If victim clicks (or even if they don't - wait for automated scanners)
Attacker's server receives the token at /reset?token=abc123xyz

Step 4: Use token to set new password
Request:  POST /attacker.com/reset
{"token": "abc123xyz", "password": "hacked123"}

Step 5: Login as victim with new password -> full ATO
```

## Bypass Techniques

| Flaw | How to exploit | Check |
|:---|:---|:---|
| No rate limit on OTP | Script 10,000 requests in parallel | `POST /api/auth/verify-otp` |
| Reset flow step skipping | Navigate directly to step 3 | `GET /api/auth/reset/confirm?token=X` |
| Token not invalidated | Reuse the same token twice | `POST /api/auth/reset` with same token |
| Email change no re-auth | Change to attacker email without password | `PUT /api/users/{id}/email` |
| Session not invalidated | Use old session after password change | Check if JWT still works |
| OAuth state parameter | Remove or predict the state value | OAuth authorize URL |
| Array type confusion | Send array instead of string value | All JSON endpoints |

## Validation Checklist

- [ ] **Full takeover proof**: Demonstrate login as the victim account after the attack — not just token possession
- [ ] **Victim perspective**: Show that the legitimate owner loses access or would not detect the takeover
- [ ] **No victim action required** (or minimal): Document exactly what interaction the victim needs (click a link, view a page, none)
- [ ] **Scale assessment**: Is this single-target or mass-exploitable? Sequential IDs + no rate limit = mass ATO
- [ ] **Persistence**: Does the attacker maintain access after the victim resets their password? (Session not invalidated, SSH key added, etc.)
- [ ] **MFA bypass**: If MFA is present, document whether the ATO path bypasses it or only works on non-MFA accounts

## Escalation Paths

- **Single ATO → Mass ATO**: If user IDs are sequential and the flow has no rate limiting, demonstrate automated multi-account takeover
- **User ATO → Admin ATO**: Same vulnerability applied to admin accounts, or privilege escalation after user-level ATO
- **ATO → Data exfil**: Once inside the account, demonstrate access to sensitive data (payment info, messages, documents)
- **ATO → Lateral movement**: Use compromised account's OAuth tokens, API keys, or team memberships to reach other systems
- **Temporary ATO → Persistent access**: Add an SSH key, create an API token, or link an OAuth app for persistent access beyond session lifetime

## NEXT — Related Classes for Chaining

- **→ [01-idor.md](01-idor.md)**: IDOR on email change or profile endpoints is the #1 ATO entry vector
- **→ [03-xss.md](03-xss.md)**: Stored XSS in profiles/messages steals session tokens for silent ATO
- **→ [07-race-conditions.md](07-race-conditions.md)**: Race conditions on MFA verification and token invalidation enable ATO on "protected" accounts
