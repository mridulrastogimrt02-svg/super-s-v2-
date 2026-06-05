# 🔑 OAuth/OIDC — Authorization Flow Attacks

OAuth 2.0 and OpenID Connect are the backbone of "Login with Google/Facebook/GitHub" — but implementation mistakes in redirect_uri validation, state handling, token storage, and flow selection create account takeover chains. Every custom OAuth implementation is a bug waiting to happen.

## Triggers — What to Look For

- **"Login with [Provider]" or "Connect [Service]"** — any social login or third-party integration
- **`redirect_uri` parameter in authorization URL** — the #1 target for manipulation
- **`state` parameter missing or static** — CSRF on OAuth flow = silent account linking
- **Implicit flow (`response_type=token`)** — tokens in URL fragments leak via Referer
- **Mobile app OAuth with custom URI scheme** — `myapp://callback` is claimable by any app
- **Multiple IdPs supported** — IdP confusion when email matching across providers

## Mind Training — Patterns from Real Bugs

1. **"What if redirect_uri validation only checks the domain prefix?"** → Researcher found `redirect_uri=https://legit.com.evil.com` bypassed validation because the check used `startsWith()` instead of exact domain match. Token sent to attacker domain. (Jack Cable — $25,000 Facebook)

2. **"Subdirectory open redirect + redirect_uri = token theft"** → redirect_uri was locked to `https://app.com/callback` but the callback page had an open redirect. Chain: `redirect_uri=https://app.com/callback?next=https://evil.com` → token forwarded to attacker. (Philippe Harewood — $15,000 Facebook)

3. **"Missing state parameter = CSRF account linking"** → Attacker initiates OAuth flow, gets authorization code, sends victim a crafted URL with attacker's code. Victim's account gets linked to attacker's Google. Attacker logs in via Google to victim's account. (Egor Homakov — GitHub, multiple programs)

4. **"response_type=token puts the access_token in the URL fragment"** → Implicit flow sends tokens in `#access_token=...` which gets logged in browser history, leaked via Referer header to any external resource on the page, and accessible to JavaScript on the page. ($5,000-$10,000 — multiple programs)

5. **"PKCE downgrade: strip code_challenge, server doesn't enforce"** → Server supports PKCE but doesn't require it. Remove `code_challenge` from auth request — server issues code without PKCE binding. Stolen auth code is now usable without the verifier. (CVE-2021-44152 — Reprise License Manager; pattern found on multiple custom implementations)

6. **"IdP confusion: same email, different provider = account takeover"** → User registers with email via GitHub. Attacker creates account on GitLab with same email (unverified). App links accounts by email match. Attacker logs in via GitLab → gets access to victim's account. ($7,500 — various SaaS programs)

7. **"Token in Referer header when callback page loads external resources"** → After implicit flow, callback page `https://app.com/callback#token=SECRET` loads Google Analytics JS. Browser sends `Referer: https://app.com/callback#token=SECRET` to Google. (Nir Goldshlager — $5,000+ Yahoo)

8. **"Mobile deep link hijacking: custom scheme not unique"** → App registers `myapp://` as OAuth callback. Attacker publishes app claiming same scheme. On Android, user gets chooser dialog or attacker app intercepts the callback with the auth code. (CVE-2020-15969 pattern — multiple mobile apps)

9. **"Authorization code not bound to redirect_uri on exchange"** → Get auth code via legitimate redirect_uri, then exchange it with `redirect_uri=https://evil.com`. If server doesn't validate redirect_uri matches on token exchange, any code can be exchanged by attacker. (Recurity Labs research — $10,000+ at Microsoft)

10. **"Scope escalation: request minimal scope, upgrade after"** → Initial consent screen shows "read profile" but post-auth token request includes `scope=admin:write`. Some providers don't re-prompt for elevated scopes if user already consented to the app. ($3,000-$8,000 — SaaS programs)


## If You See X -> Test for Y Patterns

| If you see... | Test for... | Real report reference |
|:---|:---|:---|
| "Login with [Provider]" button | redirect_uri manipulation | Jack Cable, $25,000 Facebook |
| Custom OAuth implementation | Check redirect_uri validation logic | Multiple programs |
| redirect_uri: `https://app.com/callback` | Try app.com.evil.com or app.com/callback?next=evil | Multiple programs |
| `state` parameter in OAuth URL | Try removing or setting to static value | GitHub, multiple programs |
| Implicit flow (`response_type=token`) | Token leaks via Referer header | Yahoo (2017), $5,000+ |
| Mobile app with custom URI scheme | Claim `myapp://` scheme with attacker app | CVE-2020-15969 pattern |
| PKCE support | Strip `code_challenge` from request | CVE-2021-44152 pattern |
| Multiple IdPs connected | IdP confusion attack | Various SaaS, $7,500 |

## Real-World Attack Flow: redirect_uri Prefix Bypass

```
Step 1: Identify OAuth endpoint
https://target.com/oauth/authorize?client_id=abc&redirect_uri=https://target.com/callback&response_type=code&scope=openid+email

Step 2: Test redirect_uri validation
Try: https://target.com.evil.com/callback (subdomain confusion)
Try: https://target.com/callback@evil.com (URL parser confusion)
Try: https://evil.com/target.com/callback (path vs domain confusion)
Try: https://target.com/callback?next=https://evil.com (open redirect chain)
Try: https://target.com/callback#@evil.com (fragment vs host confusion)

Step 3: If any bypass works, start OAuth flow with attacker's redirect_uri
Victim clicks "Login with Google" -> auth code sent to attacker's URL

Step 4: Exchange auth code for access token
POST /oauth/token
code=STOLEN_CODE&redirect_uri=https://target.com/callback&client_id=abc
-> Get access_token -> call /userinfo -> full account data
```

## Bypass Table: redirect_uri Validation

| Validation type | Bypass | Example |
|:---|:---|:---|
| startsWith("https://app.com") | Domain prefix confusion | `https://app.com.evil.com` |
| contains("app.com") | Embed in your domain | `https://evilsite.com/app.com/` |
| regex: `https://app\.com/.*` | Open redirect in path | `https://app.com/redirect?url=https://evil.com` |
| exact match | Register a subdomain with same path | Submit legitimate redirect_uri to be reviewed |
| wildcard subdomain | Takeover a subdomain first | `https://evil.app.com` (takeover subdomain then use it) |
| URL parsing confusion | Use @ symbol or # fragment | `https://app.com#@evil.com` or `https://app.com:password@evil.com` |
| Port variation | Non-standard port | `https://app.com:443.evil.com` |

## Validation Checklist

- [ ] **Token/code lands on attacker-controlled domain**: Prove the redirect actually sends credentials to your server
- [ ] **Auth code is usable**: Exchange the stolen code for an access token — prove it works
- [ ] **Access token grants meaningful access**: Show what API calls you can make (read email, modify account, etc.)
- [ ] **Not blocked by SameSite cookies**: If relying on CSRF in OAuth, confirm cookies are sent cross-site
- [ ] **Victim interaction is realistic**: One-click or zero-click — describe the exact user interaction required

## Escalation Paths

- **Redirect_uri bypass → Full ATO**: Steal access token → call `/me` API → read PII, change email/password
- **State CSRF → Silent account link**: Link attacker's social account to victim → persistent backdoor login
- **Implicit flow leak → Session hijack**: Stolen token used to authenticate as victim across all connected services
- **PKCE downgrade + code intercept → ATO on mobile**: Combine lack of PKCE enforcement with auth code interception on mobile
- **Scope escalation → Admin access**: Start with basic scope, upgrade to admin → manage other users' data

## NEXT — Related Classes

- **→ 19-mfa-bypass.md** — OAuth ATO bypasses MFA since social login often skips 2FA entirely
- **→ 18-cors.md** — CORS misconfig can allow cross-origin token theft from OAuth callback pages
- **→ 03-auth-bypass.md** — OAuth flaws are a subcategory of authentication bypass
