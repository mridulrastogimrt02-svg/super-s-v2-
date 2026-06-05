# 🌐 SSRF — Server-Side Request Forgery

The server becomes your proxy. Every feature that fetches a URL, processes an image, or calls a webhook is a candidate.
Pays $1,000–$17,500. Blind SSRF with no response = low. SSRF → cloud metadata = critical.

## Triggers — What to Look For

- **URL input fields**: "Import from URL", "Fetch preview", webhook URLs, avatar-by-URL, RSS feed readers
- **Image/video processing**: FFmpeg, ImageMagick, Puppeteer, wkhtmltopdf — all follow redirects and resolve internal hosts
- **SVG file upload**: SVG supports `<image href>`, `<use>`, and inline `<script>` — an XXE/SSRF trojan horse
- **OAuth/SSO integrations**: Custom callback URLs, JWKS URI fetching, OpenID discovery endpoints
- **PDF generation**: HTML-to-PDF converters that resolve `<link>`, `<img>`, `<iframe>` against internal network
- **Webhook configuration**: Any "test webhook" or "send notification to URL" feature

## Mind Training — Patterns from Real Bugs

1. **"Google Drive import is an SSRF goldmine — it fetches whatever URL you give it"**
   → Dropbox (2018), $17,500: The Google Drive file import feature followed attacker-controlled redirects. Researcher chained a redirect through Google's own infrastructure to reach AWS metadata at 169.254.169.254 and extracted IAM credentials.

2. **"FFmpeg processes playlists — playlists can reference local files"**
   → TikTok (2021), $2,700: Video upload with a crafted M3U8 playlist containing a `file:///etc/passwd` reference. FFmpeg dutifully read the local file and embedded its contents in the output video frames.

3. **"DNS rebinding turns 'validated' hostnames into internal IPs"**
   → GitLab (2021), $10,000: Webhook URL validation resolved the hostname to a public IP on first check, but DNS TTL=0 made the second resolution (actual fetch) hit 127.0.0.1. Bypassed all allowlist/blocklist controls.

4. **"OAuth JWKS URI fetch is SSRF with a business justification"**
   → GitLab (2020), $4,000: Jira integration fetched the JWKS endpoint from an attacker-controlled URL. By pointing it at internal services, the researcher mapped the internal network topology.

5. **"Cloud metadata v1 has no auth — one SSRF = full cloud takeover"**
   → Multiple Programs (2020–2024): Pattern: SSRF to http://169.254.169.254/latest/meta-data/iam/security-credentials/ returns temporary AWS credentials. Works on EC2, ECS, Lambda. IMDSv2 blocks this with token requirements, but many hosts still run v1.

6. **"Response-based vs blind — timing tells you what you can't see"**
   → Uber (2019), $2,000: Blind SSRF with no response body. Researcher measured response times: internal hosts responded in 2ms, external in 200ms, closed ports timed out at 10s. Built a full internal port map from timing alone.

7. **"Redirect chains bypass URL validation — validate the final destination, not the first"**
   → Shopify (2020), $3,500: URL validator checked the initial URL against a blocklist. Researcher used a 302 redirect from their server to http://169.254.169.254. The validator saw `attacker.com` (allowed), the fetcher followed the redirect to metadata.

8. **"CloudFront with wildcard origins trusts any subdomain — including your XSS'd one"**
   → AWS-hosted Programs (2022): CloudFront distributions with `*.target.com` origin trust any subdomain. XSS on `blog.target.com` + SSRF via CloudFront = internal service access through the CDN layer.

9. **"Kubernetes service discovery is DNS-based — SSRF can query internal services by name"**
   → Multiple K8s Programs (2023): SSRF to `http://metadata.google.internal`, `http://kubernetes.default.svc`, or `http://<service>.<namespace>.svc.cluster.local` exposes K8s secrets and service tokens.

10. **"PDF generators are the most underrated SSRF vector"**
    → Various Programs (2021–2024): HTML-to-PDF features (using wkhtmltopdf, Puppeteer, or Prince) that render user-controlled HTML. Inject an iframe or img tag pointing to internal endpoints — the PDF engine fetches it server-side.


## If You See X → Test for Y Patterns

| If you see... | Test for... | Real report reference |
|:---|:---|:---|
| URL import feature ("Import from URL", "Fetch preview") | SSRF to cloud metadata | Dropbox (2018), 7,500 |
| Video/image upload that creates thumbnails | FFmpeg/ImageMagick SSRF via crafted file | TikTok (2021), ,700 |
| Webhook URL configuration | DNS rebinding to reach internal services | GitLab (2021), 0,000 |
| OAuth/JWKS URI field | Point to attacker server to map internal network | GitLab (2020), ,000 |
| PDF generation from HTML | Inject iframe/img pointing to internal endpoints | Multiple (2021-2024) |
| SVG file upload | SVG with embedded image href to internal URLs | Multiple programs |
| Any URL validation that resolves DNS | DNS rebinding (TTL=0, first check passes, second hits internal) | Kettle/PortSwigger research |
| Redirect endpoint | Chain redirect to bypass URL blocklists | Shopify (2020), ,500 |

## Real-World Attack Flow: Blind SSRF → Cloud Credentials



## Bypass Techniques

| Technique | Payload | Why it works |
|:---|:---|:---|
| Decimal IP | http://2130706433/ | 127.0.0.1 in decimal bypasses string filters |
| Hex IP | http://0x7f000001/ | IP parser resolves hex to 127.0.0.1 |
| Octal IP | http://0177.0.0.1/ | Leading zeros = octal interpretation |
| IPv6 loopback | http://[::1]:80/ | Blocklists only check IPv4 addresses |
| DNS wildcard | http://127.0.0.1.nip.io/ | Free DNS resolves subdomain to embedded IP |
| URL parser confusion | http://expected.com@127.0.0.1 | Library parses domain differently than HTTP client |
| Redirect chain | http://attacker.com/redirect?to=http://169.254.169.254 | Validator checks initial URL, fetcher follows redirect |
| DNS rebinding | Custom domain with TTL=0, alternating IPs | First query = public IP (passes check), second = internal IP |
| Gopher protocol | gopher://127.0.0.1:6379/_*1%0d%0a%0d%0a... | Talks to Redis/Memcached with raw TCP |
| Cloud metadata | http://metadata.google.internal | GCP-specific metadata endpoint |
| K8s service DNS | http://kubernetes.default.svc.cluster.local | Access internal K8s API server |

## Validation Checklist

- [ ] **Callback confirmation**: Use Burp Collaborator, interactsh, or webhook.site to prove the server made an outbound request
- [ ] **Internal reach**: Demonstrate access to a non-public resource (metadata endpoint, internal service, localhost port)
- [ ] **Bypass documentation**: If URL validation exists, document exactly which bypass technique worked (redirect, DNS rebinding, IPv6, etc.)
- [ ] **Impact beyond "can reach internal"**: Show what data was returned — cloud creds, internal API responses, service banners
- [ ] **Not a self-hit**: Confirm the request originates from the TARGET server's IP, not your own browser

## Escalation Paths

- **Blind SSRF → Response-based**: Try protocols that reflect data: `gopher://`, `dict://`, `file:///`. If HTTP-only, use timing to map ports
- **SSRF → Cloud credential theft**: Hit metadata endpoints (AWS/GCP/Azure) for IAM credentials → S3 access → data exfil. Turns $2K into $15K+
- **SSRF → Internal service RCE**: Redis (`gopher://` + SLAVEOF), Elasticsearch, Memcached, internal Jenkins — all have unauthenticated RCE vectors
- **SSRF → Port scan + service map**: Even blind SSRF provides internal network topology via timing — valuable for chaining with other vulns
- **Partial SSRF → Full SSRF via redirect**: If you can only hit allowed domains, find an open redirect on an allowed domain and chain through it

## NEXT — Related Classes for Chaining

- **→ [03-xss.md](03-xss.md)**: XSS on a trusted subdomain can feed into SSRF via CloudFront wildcard origin trust
- **→ [01-idor.md](01-idor.md)**: IDOR on webhook URL fields often leads to SSRF when the server fetches the stored URL
- **→ [04-sqli.md](04-sqli.md)**: SSRF to internal database admin panels (phpMyAdmin, Adminer) can chain into SQLi
