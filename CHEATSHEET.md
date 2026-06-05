# ⚡ Super Saiyan Quick-Reference Cheatsheet

Use mid-hunt for instant pattern matching.

## 🏆 Category A: High-Value Targets ($1K-$30K+)

| If you see... | Test for... | How to test |
|:---|:---|:---|
| `id=` or `uuid=` in request | **IDOR** | Swap ID with another user's. Test both GET and PUT/POST/DELETE |
| App fetches a URL (webhooks, image imports) | **SSRF** | Provide interactsh/collaborator URL or internal IP (`169.254.169.254`) |
| HTML decoded client-side before DOM insert | **DOM XSS** | Inject event handlers encoded as HTML entities |
| GraphQL queries | **GraphQL IDOR / Batching** | Alias batching: `u1:user(id:1){email} u2:user(id:2){email}` |
| Multi-step flow (checkout, password reset) | **Business Logic / TOCTOU** | Skip steps. Jump to final step directly. Race with Turbo Intruder |
| File uploads (especially images) | **XXE / SSRF / XSS** | Upload SVG with XXE/XSS payload |
| `sort=` or `order_by=` parameter | **SQLi** | Inject into ORDER BY — rarely whitelisted |
| Template/wiki editor with user strings | **SSTI** | Send `{{7*7}}` — if `49` appears, confirmed |

## 🔐 Category B: Auth & Session ($500-$35K)

| If you see... | Test for... | How to test |
|:---|:---|:---|
| OAuth `redirect_uri` | **Open Redirect / ATO** | Change to attacker domain to steal auth code |
| JWT in Authorization header | **JWT attacks** | Try `alg:none`, RS256→HS256 confusion, kid injection |
| Password reset flow | **ATO** | Check if token is bound to account. Try email array injection |
| MFA/2FA setup | **MFA Bypass** | Skip 2FA step entirely. Race condition on enable |
| Session cookie without flags | **Session Theft** | Missing HttpOnly → steal via XSS. Missing Secure → MITM |
| SAML/SSO login | **SAML attacks** | XSW (XML Signature Wrapping), comment injection |
| `user[email]` parameter | **Type Coercion** | Send as JSON array → password reset to multiple addresses |

## 🔓 Category C: Infrastructure ($200-$10K)

| If you see... | Test for... | How to test |
|:---|:---|:---|
| CNAME to cloud service | **Subdomain Takeover** | Check if service is unclaimed. `dig CNAME` + claim |
| XML/SOAP endpoint | **XXE** | External entity injection, blind OOB exfil |
| Reverse proxy / CDN | **HTTP Smuggling** | CL.TE / TE.CL / H2.CL with conflicting headers |
| CORS headers in response | **CORS Misconfig** | `Origin: evil.com` reflected? Null origin allowed? |
| Cache headers (Age, X-Cache) | **Cache Poisoning** | Unkeyed header → inject into cached response |
| JSON merge / deep clone | **Prototype Pollution** | `{"__proto__":{"admin":true}}` in any JSON input |

## ⚡ Quick Escalation Chains

| Start | + Chain | = Impact |
|:---|:---|:---|
| Self-XSS | + Login CSRF | Stored XSS on victim |
| IDOR (read) | + Email change | Full ATO |
| SSRF (blind) | + Cloud metadata | AWS keys → RCE |
| Open Redirect | + OAuth flow | Auth code theft → ATO |
| XSS (any) | + No HttpOnly | Session theft → ATO |
| SVG Upload | + XXE | SSRF → Internal access |

## 🛑 Don't Report (Always Rejected)

- DNS-only SSRF without further impact
- Self-XSS without delivery mechanism
- Missing security headers alone (HSTS, X-Frame)
- Clickjacking on static pages
- CSRF on login/logout
- Rate limiting on non-auth endpoints
- Software version disclosure
- SPF/DKIM/DMARC misconfiguration
- Open redirect without OAuth/auth chain
