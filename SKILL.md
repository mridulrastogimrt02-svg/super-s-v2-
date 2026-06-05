---
name: super-saiyan-v2-10x
description: "⚡ 10/10 ENHANCED — Ultimate bug bounty hunting skill: 40 vulnerability classes (20 core + 20 advanced) with real-world pattern recognition from 200+ disclosed reports (2024-2026), phase-based non-linear workflow, payload libraries, bypass tables, automation scripts, AI/LLM testing, cloud patterns, mobile API testing, Web3 patterns, decision trees, and professional report templates. Routes to references/mind-training/*.md for deep dives. Triggers: bug bounty, hunt, vuln hunt, start hunting, what should I test, how to find bugs, payload, bypass, escalate, chain."
---

# ⚡ Super Saiyan v2 — 10/10 ENHANCED Bug Bounty Skill

**Master orchestrator for elite bug bounty hunting. Routes you to the right technique at the right time — every single hunt.**

> **Version**: 10/10 Enhanced | **Coverage**: 40 vulnerability classes | **Reports analyzed**: 200+ disclosed (2024-2026) | **Attack surface**: Web, API, Mobile, Cloud, AI/LLM, Web3

---

## PART 1: MINDSET — How Top 1% Hunters Think

### Daily Discipline: Define → Select → Execute

Before touching any tool:

1. **Define**: "Today I target [feature/domain] to achieve [CIA impact]"
2. **Select**: Choose 1-2 vuln classes from the router below
3. **Execute**: Focus ONLY on selected techniques. No wandering.

### 5 Ultimate Goals (Pick One Per Session)

1. **Confidentiality** — steal data the attacker shouldn't see
2. **Integrity** — modify data the attacker shouldn't change
3. **Availability** — disrupt service (app-level DoS only)
4. **Account Takeover** — control another user's account
5. **RCE** — execute commands on the server

### 4 Thinking Domains

#### 1. Critical Thinking
- Frontend control disabled? Send request directly via proxy
- `user_role=user` cookie? Change to `admin`
- `price=1000` in POST? Change to `1`
- Feature A has auth checks → Similar feature B (newly added) probably doesn't

#### 2. Developer Psychology
- Complex flows (coupon + points + refund) → Edge cases have bugs
- `/api/v2/user` exists → Does `/api/v1/user` still work with weaker auth?
- The UI says "not customizable" → The API might disagree
- Naming anomaly: `userId` everywhere but suddenly `user_id` → different dev, weaker security

#### 3. What-If Experiments
- Skip checkout → hit `/checkout/success` directly
- Skip 2FA → navigate to `/dashboard`
- Send coupon request 10x simultaneously → Race condition?
- Replace `guid=f8a2...` with `id=100` on sibling endpoint → IDOR?

#### 4. Multi-Perspective Analysis

| Perspective | What to check |
|:---|:---|
| Horizontal (same role) | User A's token + User B's ID → IDOR |
| Vertical (different role) | Regular user → `/admin/deleteUser` |
| Data flow (proxy view) | Hidden params: `debug=false`, `discount_rate` |
| Time/State | Race conditions, post-delete session reuse |
| Client environment | Mobile UA → legacy API with weaker auth |
| Business impact | "What's the $ damage if this breaks?" |

### Amateur vs Pro

| Phase | Amateur | Pro |
|:---|:---|:---|
| Recon | Main domain only | Shadow IT, dev environments, all assets |
| Discovery | Look for errors | Look for design contradictions |
| Exploit | Give up when blocked | Build filter-bypass payloads |
| Escalation | Report the phenomenon only | Chain to real harm (ATO, RCE) |
| Reporting | State facts only | Quantify business risk |

### Anti-Patterns (Stop Doing These)

- **Program hopping**: Stick with one target minimum 2 weeks / 30 hours
- **Tool-only hunting**: Automation finds duplicates. Manual testing finds unique bugs
- **Rabbit hole**: Max 45 min per parameter. Set a timer
- **No goal**: "Just looking around" = wasted time. Always Define first

---

## PART 2: WORKFLOW — The 5-Phase Non-Linear Flow

```
+--------------------------------------------------+
|  +----------+    +----------+    +-----------+   |
|  | 1. RECON |----| 2. MAP   |----| 3. FIND   |  |
|  +----------+    +-----+----+    +-----+-----+  |
|       ^                |               |         |
|       |                v               v         |
|       |          +----------+    +-----------+   |
|       +----------| 4. PROVE |----| 5. REPORT |  |
|                  +----------+    +-----------+   |
|  Non-linear: stuck at any phase -> go back       |
+--------------------------------------------------+
```

### Phase 1: RECON — Maximize attack surface

| Route | Steps |
|:---|:---|
| **Wide** (new target) | Subdomain enum → DNS → HTTP probe → Port scan → Tech detect |
| **Deep** (known target) | Google Dorks → JS download → Hidden params → API mapping |

| What you find | Next action |
|:---|:---|
| Live subdomains with tech stack | Phase 2 (Mapping) |
| Known software (WordPress, Jira) | Check CVEs immediately |
| Cloud resources (S3, Firebase) | Test permissions (read/write/list) |
| Nothing after 5 min on a host | Skip, next host (5-minute rule) |

### Phase 2: MAP — Understand the app like its developer

- [ ] Map all endpoints (Burp/Caido sitemap + JS analysis)
- [ ] Identify auth model (cookie, JWT, OAuth, SAML?)
- [ ] Find business-critical flows (payment, registration, password reset)
- [ ] Download and analyze JS files for hidden routes and secrets
- [ ] Identify roles and permissions (user, admin, API keys)
- [ ] Note anomalies (naming inconsistencies, error diffs, timing)

### Phase 3: FIND — Use the Vuln Class Router (Part 3)

**Error vs Blind decision:**
1. Error-based first — send `'`, `"`, `{{7*7}}` — watch for 500 errors
2. No error? Time-based — watch response timing differences
3. No time diff? OOB — interactsh callback for DNS
4. Still nothing? Boolean — content-length diff between true/false

### Phase 4: PROVE — Maximum business impact

```
What did you find?
+-- XSS → Can steal cookie? → ATO. HttpOnly? → XHR email change → ATO
+-- IDOR → Can read PII? → Show scale. Can change password? → ATO
+-- SSRF → DNS only? → DON'T REPORT. Cloud metadata? → AWS keys → RCE
+-- SQLi → Error-based? → Extract data. OUTFILE? → Web shell → RCE
+-- Open Redirect → OAuth flow? → Token theft → ATO
```

### Phase 5: REPORT — Get paid

**Pre-report gate (all 7 must pass):**
1. Reproducible 3x in a row?
2. Works on latest version?
3. In scope per program policy?
4. Real security impact (not just a behavior)?
5. Not on known-issues list?
6. Would a reasonable developer fix this?
7. Can you write clear repro steps?

**Any fail → KILL the finding.**

```
Title: [Bug Class] in [Endpoint] allows [role] to [impact]
Impact: sentence 1 = what attacker CAN do
Steps: exact HTTP requests, numbered
CVSS: score that MATCHES actual impact
Length: under 600 words
```

---

## PART 3: VULN CLASS ROUTER — 40 Classes (20 Core + 20 Advanced)

### Core 20: Quick-Route Table

| If you see... | Class | Load... |
|:---|:---|:---|
| ID parameter (`user_id`, `order_id`, `uuid`) | IDOR | `references/mind-training/01-idor.md` |
| URL input / webhook / PDF gen / image import | SSRF | `references/mind-training/02-ssrf.md` |
| Text reflected in page / HTML rendering | XSS | `references/mind-training/03-xss.md` |
| Search / filter / sort / `order_by` field | SQLi | `references/mind-training/04-sqli.md` |
| Login / password reset / email change / session | ATO | `references/mind-training/05-ato.md` |
| Price / quantity / coupon / subscription | Business Logic | `references/mind-training/06-business-logic.md` |
| "Once only" action (vote, redeem, apply) | Race Conditions | `references/mind-training/07-race-conditions.md` |
| Template / wiki editor / user template string | SSTI | `references/mind-training/08-ssti.md` |
| File upload (image, doc, avatar) | File Upload | `references/mind-training/09-file-upload.md` |
| GraphQL endpoint | GraphQL | `references/mind-training/10-graphql.md` |
| JWT in header or cookie | JWT | `references/mind-training/11-jwt.md` |
| JSON merged into config / deep clone | Prototype Pollution | `references/mind-training/12-prototype-pollution.md` |
| Reverse proxy / CDN | HTTP Smuggling | `references/mind-training/13-http-smuggling.md` |
| Subdomain with CNAME / cloud service | Subdomain Takeover | `references/mind-training/14-subdomain-takeover.md` |
| XML / SOAP / SVG / DOCX upload | XXE | `references/mind-training/15-xxe.md` |
| OAuth / OIDC / SAML / SSO flow | OAuth/OIDC | `references/mind-training/16-oauth-oidc.md` |
| Caching layer / CDN | Cache Poisoning | `references/mind-training/17-cache-poisoning.md` |
| Cross-origin requests / CORS headers | CORS | `references/mind-training/18-cors.md` |
| MFA / 2FA / OTP / authenticator | MFA Bypass | `references/mind-training/19-mfa-bypass.md` |
| AI/LLM chatbot / AI agent / prompt input | LLM/AI | `references/mind-training/20-llm-ai.md` |

### Advanced 20: Extended Route Table

| If you see... | Class | Quick Test |
|:---|:---|:---|
| `/api/` without versioning or auth | API Mass Assignment | Try `{"admin":true,"role":"admin"}` in body |
| WebSocket connections | WebSocket Hijacking | Try CSRF on `ws://` upgrade, intercept messages |
| Mobile app binary (.apk, .ipa) | Mobile API Testing | Decompile, find hardcoded keys |
| Cloud URL (amazonaws, blob.core, storage.googleapis) | Cloud Misconfig | Try public bucket listing, IAM role assumption |
| Two endpoints updating same resource | Race Condition (Turbo) | Send 20 parallel requests, 1ms apart |
| `redirect_uri` or `next` or `return` param | Open Redirect | Change to `https://evil.com`, check OAuth token leak |
| Server header: `Apache/2.4.49` | CVE Exploitation | CVE-2021-41773, CVE-2021-42013 |
| JSONP callback parameter | JSONP Hijacking | Change callback to your domain, exfil data |
| PostMessage listener in JS | DOM Clobbering | Inject `<img id=target>` to override postMessage origin |
| `__proto__` or `constructor` in JSON | Prototype Pollution (Server) | `{"__proto__":{"admin":true}}` |
| Session in URL or Referer header | Session Leakage | Check analytics, logs, copy-paste |
| Dockerfile / Docker Compose | Container Escape | Check `--privileged`, host PID, volume mounts |
| Kubernetes dashboard / API | K8s Enumeration | Try anonymous auth `kubectl` |
| Database exposed (Mongo, Elastic, Redis) | Database Exposure | Try no-auth connection, default creds |
| Swagger/OpenAPI endpoint | API Doc Abuse | Find hidden endpoints with weaker auth |
| Serverless (Lambda, Cloud Functions) | Serverless Manipulation | Event injection, env var leakage |
| Smart contract / Web3 dApp | Web3 / Smart Contract | Check re-entrancy, flash loan, oracle |
| CI/CD pipeline (.github/workflows) | CI/CD Poisoning | Check PR approval bypass |
| Zip/tar file upload | Zip Slip / Path Traversal | `../../../etc/passwd` in archive paths |
| Feedback/contact form | Email Injection | `a@a.com%0aCc:evil@b.com` in email field |
| Nothing obvious / stuck | — | Run `scripts/param-discovery.sh`, retry |

---

## PART 4: BYPASS ROUTER — Complete Defense Bypass Guide

| Blocked by... | Load... | Quick win |
|:---|:---|:---|
| WAF (Cloudflare, Akamai, AWS WAF) | `references/bypass-tables/waf-bypass.md` | Try `UNION/**/SELECT`, case mutation, encoding |
| CSP (Content Security Policy) | `references/bypass-tables/csp-bypass.md` | Check `script-src: unsafe-inline`, JSONP endpoints |
| 403 Forbidden | `references/bypass-tables/403-bypass.md` | Try `X-Original-URL`, path normalization, `..;/` |
| File upload restrictions | `references/bypass-tables/upload-bypass.md` | Try `.phtml`, double extension, magic bytes |
| Rate limiting | — | Rotate IPs via `X-Forwarded-For`, Turbo Intruder |
| Captcha / WAF challenge | — | Headless browser automation (puppeteer) |
| Input sanitization | — | Double encoding, Unicode normalization |
| JWT validation | — | `alg: none`, RS256→HS256, kid injection |
| CORS restrictions | — | `Origin: null`, `Origin: attacker.com`, empty Origin |

---

## PART 5: PAYLOAD ACCESS

| Need payload for... | Load... |
|:---|:---|
| XSS (reflected, stored, DOM, blind) | `references/payloads/xss-payloads.md` |
| SSRF (IP bypass, DNS rebind, protocol) | `references/payloads/ssrf-bypasses.md` |
| SQLi (error, blind, time, OOB) | `references/payloads/sqli-payloads.md` |
| SSTI (Jinja2, Twig, Freemarker) | `references/payloads/ssti-payloads.md` |
| JWT (alg:none, key confusion, kid) | `references/payloads/jwt-attacks.md` |

---

## PART 6: TOOL ROUTER

| Phase | Tools | Purpose |
|:---|:---|:---|
| Recon: Subdomains | subfinder → amass → httpx | Passive → resolve → probe |
| Recon: URLs | gau + waymore → katana → uro | Archive → crawl → dedup |
| Recon: JS | jsluice + trufflehog --only-verified | Secrets → verify |
| Recon: Ports | naabu → rustscan | Top-1000 → full 65535 |
| Recon: Scan | nuclei -tags cve,takeover | CVEs + takeovers |
| Mapping: Params | arjun + paramspider + ParamMiner | Hidden params |
| Discovery: Fuzz | ffuf -ac + cewl wordlist | Smart filter + custom |
| Discovery: XSS | kxss → dalfox | Filter → scan |
| Discovery: SQLi | ghauri | Modern blind SQLi |
| Exploit: 403 | byp4xx or nomore403 | 20+ bypass techniques |

---

## PART 7: CHAIN PATTERNS — A→B→C Escalation Paths

| From | To | Impact | Bounty Range |
|:---|:---|:---|:---|
| IDOR → Auth Bypass | Read user data → Change email → Login as victim | ATO | $1K-$15K |
| SSRF → Cloud Metadata | Internal request → AWS `iam/security-credentials` | Cloud RCE | $5K-$40K |
| XSS → Session Theft | Script exec → Steal cookie → ATO | ATO | $500-$10K |
| Open Redirect → OAuth | Redirect to evil.com → Steal auth code from URL fragment | ATO | $2K-$25K |
| Self-XSS → Login CSRF | Self-only XSS + CSRF on comment → Force victim action | Stored XSS | $1K-$8K |
| SVG Upload → XXE → SSRF | Upload SVG with XML entity → Read internal files → SSRF | Data Exfil | $3K-$20K |
| Prototype Pollution → RCE | Pollute `__proto__` → Template context pollution | RCE | $5K-$35K |
| Subdomain Takeover → OAuth | Claim unclaimed subdomain → OAuth redirect URI hijack | ATO | $500-$8K |
| SQLi → Web Shell | `SELECT ... INTO OUTFILE` → Write PHP shell | RCE | $10K-$50K |
| Race Condition → Coupon Abuse | Parallel redeem → Apply coupon N times | Financial Loss | $1K-$10K |
| CORS → API Key Theft | `Origin: evil.com` reflected → Steal API key from response | Data Access | $500-$5K |
| Cache Poisoning → XSS | Unkeyed header → Inject XSS into cached response | Stored XSS | $2K-$15K |

Full chain walkthroughs: `examples/chain-examples.md`

---

## PART 8: NAVIGATION — When Stuck (Decision Tree)

| You are stuck because... | Immediate action |
|:---|:---|
| Can't find subdomains | Phase 1: Use different sources (Chaos, Certspotter, Google Dorks) |
| Don't know what to test | Phase 2: Map the app fully, download all JS |
| Nothing works after 45 min | Phase 3: Switch vuln class (20-min rule) |
| Bug is low impact / unchainable | Phase 4: Escalation — try 5 different chain patterns |
| Payload blocked by WAF/CSP | Part 4: Bypass Router — try 5 different bypass techniques |
| 45 min on one parameter | STOP. Move to next endpoint immediately |
| Found one bug | Same developer built more endpoints — hunt 20 min for siblings |
| All endpoints are stale | Check Wayback machine, Git leaks, dependency confusion |
| Can't find any input | Test every header, try POST/DELETE/PUT on GET-only endpoints |
| App uses GraphQL | Try introspection, batching, depth attacks, field suggestion |
| App is a mobile API | Use Mitmproxy + mobSF, check hardcoded tokens, legacy API|

---

## PART 9: PRE-SUBMIT CHECKLIST — Report Quality Gate

Before submitting any report, verify ALL of these:

```
[ ] Minimized prerequisites? (0-click > 1-click > auth required)
[ ] Impact clearly stated in the FIRST sentence (no preamble)
[ ] Exact HTTP request + response provided (curl/Burp format)
[ ] Search confirmed NOT a duplicate (HackerOne disclosed, Google, CVE)
[ ] CVSS score matches actual impact (not inflated, not deflated)
[ ] Under 600 words — concise, direct, no fluff
[ ] Human tone — not robotic, not accusatory
[ ] NEVER used: could potentially, may allow, might lead to
[ ] All 7 Pre-report gate questions passed (Part 2, Phase 5)
[ ] NOT on the ALWAYS-REJECTED list below
```

If any box is unchecked — DO NOT SUBMIT. KILL THE FINDING.

### ALWAYS-REJECTED — Never waste time reporting these
- DNS-only SSRF without further impact
- Self-XSS without a delivery mechanism
- Missing security headers alone (HSTS, X-Frame-Options)
- Clickjacking on static pages without sensitive action
- CSRF on login/logout
- Rate limiting on non-auth endpoints
- Software version disclosure in headers
- SPF/DKIM/DMARC misconfiguration
- Open redirect without OAuth/auth token chain
- Internal IP disclosure without actionable exploitation

---

## PART 10: SESSION END CHECKLIST

- [ ] Save all Burp/Caido/ZAP project files
- [ ] Log failed attempts (dont re-test same techniques next time)
- [ ] Record weird but not exploitable behaviors — future gadgets
- [ ] Note any sibling leads for next session
- [ ] Update your personal notes on this target
- [ ] If found bugs: has 24h elapsed since first report? Any sibling bugs to find?
- [ ] Review the CHAIN PATTERNS (Part 7) — did you miss any escalation?

---

## PART 11: QUICK-REFERENCE — Vulnerability Priority Matrix

| Priority | Vuln Class | Typical Bounty | Complexity | Detection |
|:---|:---|:---|:---|:---|
| CRITICAL | RCE (SSTI, SQLi OUTFILE, Deser) | $5K-$50K | High | Easy-Med |
| CRITICAL | SSRF to Cloud Metadata | $5K-$40K | Medium | Blind |
| HIGH | ATO (OAuth, SAML, Password Reset) | $2K-$30K | Med-High | Medium |
| HIGH | IDOR (massive scale) | $1K-$20K | Low | Medium |
| HIGH | GraphQL (batching, IDOR) | $1K-$15K | Medium | Medium |
| HIGH | Business Logic Flaws | $1K-$15K | Medium | Hard |
| MEDIUM | XSS (stored) | $500-$10K | Low | Easy |
| MEDIUM | SSRF (with impact) | $1K-$10K | Medium | Blind |
| MEDIUM | SQLi (non-RCE) | $1K-$8K | Medium | Easy-Med |
| MEDIUM | Prototype Pollution | $500-$8K | Medium | Hard |
| MEDIUM | HTTP Smuggling | $500-$7K | High | Hard |
| LOW | Open Redirect (chained) | $500-$5K | Low | Easy |
| LOW | Subdomain Takeover | $200-$3K | Low | Easy |
| REJECT | ALWAYS-REJECTED list items | $0 | — | — |

---

## PART 12: RAPID HUNT INITIATION — First 10 Minutes

```
Minute 0-2:  subfinder -d target.com | httpx -silent | tee live.txt
Minute 2-4:  gau target.com | uro | tee urls.txt
Minute 4-5:  nuclei -l live.txt -t cves/ -t exposures/
Minute 5-6:  katana -list live.txt -jc -kf all | uro >> urls.txt
Minute 6-7:  naabu -list live.txt -top-1000 | httpx
Minute 7-8:  Check aquatone/gowitness screenshots
Minute 8-10: Review JS files for endpoints + secrets
```

After 10 minutes — Pick a vuln class and deep dive (Parts 3+).

---

## INDEX: Reference Files

| File | Content |
|:---|:---|
| references/mind-training/01-idor.md to 20-llm-ai.md | Deep dives on each of 20 core vulnerability classes |
| references/bypass-tables/waf-bypass.md | WAF bypass techniques (Cloudflare, AWS, Akamai, F5) |
| references/bypass-tables/csp-bypass.md | CSP bypass techniques with real payloads |
| references/bypass-tables/403-bypass.md | 403 bypass techniques (20+ methods) |
| references/bypass-tables/upload-bypass.md | File upload bypass techniques |
| references/payloads/xss-payloads.md | Curated XSS payloads by context |
| references/payloads/ssrf-bypasses.md | SSRF IP bypass, DNS rebind, protocol tricks |
| references/payloads/sqli-payloads.md | SQLi payloads by database type |
| references/payloads/ssti-payloads.md | SSTI payloads by template engine |
| references/payloads/jwt-attacks.md | JWT attack payloads and techniques |
| scripts/recon-pipeline.sh | Full recon automation script |
| scripts/js-analysis.sh | JavaScript analysis automation script |
| scripts/param-discovery.sh | Parameter discovery automation script |
| scripts/nuclei-scan.sh | Nuclei scanning automation script |
| examples/hunt-session-webapp.md | Step-by-step webapp hunt walkthrough |
| examples/hunt-session-api.md | Step-by-step API hunt walkthrough |
| examples/chain-examples.md | Escalation chain walkthroughs |
