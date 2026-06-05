# 🚂 HTTP Request Smuggling

When a front-end proxy and back-end server disagree on where one HTTP request ends and the next begins,
an attacker's request gets "smuggled" into another user's connection. Bypasses WAFs, hijacks sessions, poisons caches. Pays $5K–$30K+.

## Triggers — What to Look For

- **Reverse proxy + backend architecture**: Any setup with a CDN, load balancer, or API gateway in front of an application server (nginx→Apache, CloudFront→origin, HAProxy→Node.js)
- **Both Content-Length and Transfer-Encoding headers accepted**: The fundamental prerequisite — front-end uses one, back-end uses the other
- **HTTP/2 to HTTP/1.1 downgrade**: Front-end speaks HTTP/2 but backend only speaks HTTP/1.1 — the proxy must translate, creating parsing differentials
- **Response time anomalies**: Sending a crafted request causes the next request to timeout or return unexpected data — classic smuggling signal
- **WAF in front of application**: If a WAF blocks payloads but the app processes them anyway, smuggling bypasses the WAF entirely
- **Inconsistent request handling**: Same request returns different results when sent directly vs through the proxy chain

## Mind Training — Patterns from Real Bugs

1. **"CL.TE — front-end uses Content-Length, back-end uses Transfer-Encoding"**
   → The front-end reads Content-Length bytes and forwards the entire body. The back-end processes Transfer-Encoding: chunked, stops at `0\r\n\r\n`, and treats the remaining bytes as the START of the next request. Those trailing bytes are your smuggled request — it gets prepended to the next legitimate user's request.

2. **"TE.CL — front-end uses Transfer-Encoding, back-end uses Content-Length"**
   → The reverse: front-end processes chunks and forwards the decoded body. The back-end reads only Content-Length bytes and treats the rest as a new request. You control where the back-end thinks the first request ends and the smuggled request begins.

3. **"H2.CL downgrade — HTTP/2 doesn't have Content-Length ambiguity, but the downgrade to HTTP/1.1 creates it"**
   → James Kettle (2021), multiple programs, $50,000+ total: HTTP/2 front-ends that downgrade to HTTP/1.1 backends must translate the framing. By sending an HTTP/2 request with a manipulated Content-Length header (which HTTP/2 technically ignores), the downgraded HTTP/1.1 request to the backend has a CL/TE mismatch. This bypasses H2-aware WAFs that think H2 is immune to smuggling.

4. **"Time-based detection — if your 'smuggled' prefix causes the next request to timeout, smuggling works"**
   → Send a smuggling probe designed to make the back-end wait for more data on the next request. If a normal follow-up request takes 5+ seconds instead of milliseconds, the back-end is reading your smuggled bytes as the start of a new incomplete request. Timeout = confirmed desync.

5. **"Smuggling bypasses WAFs — the WAF sees one request, the backend sees two"**
   → James Kettle (2019), multiple programs, $30,000+: WAF inspects the first request (benign) and passes it through. The smuggled second request (containing the actual payload) reaches the backend directly, never inspected by the WAF. SQL injection, XSS, path traversal — any blocked payload can be smuggled past the WAF.

6. **"Request hijacking — steal another user's request by smuggling a partial request"**
   → Smuggle an incomplete POST request that ends with `Content-Length: 500\r\n\r\n` — the backend treats the NEXT user's entire request (including their cookies, auth headers, and body) as the body of your smuggled request. You receive their request reflected back in your response. Session hijacking without any user interaction.

7. **"Cache poisoning via smuggling — poison the CDN cache for all users"**
   → Smuggle a request for `/static/main.js` where the response contains your malicious content. If the CDN caches this response, every user requesting `/static/main.js` gets your payload. Persistent XSS affecting all users, served from the CDN with correct cache headers.

8. **"Transfer-Encoding obfuscation — dozens of ways to confuse parsers"**
   → Kettle's research documented 20+ TE header variations that different servers parse differently: `Transfer-Encoding: chunked`, `Transfer-Encoding : chunked` (space before colon), `Transfer-Encoding: xchunked`, `Transfer-Encoding: chunked\r\nTransfer-Encoding: x`, tab characters, vertical tabs, mixed case. Each creates a potential desync between proxy and backend.

9. **"HTTP/2 exclusive smuggling — no downgrade needed with H2 request tunneling"**
   → When both front-end and back-end speak HTTP/2, smuggling is still possible via CRLF injection in HTTP/2 pseudo-headers (`:path`, `:method`). Some H2 implementations don't validate header values for newline characters, allowing injection of entire HTTP/1.1 requests within a single H2 header.

10. **"WebSocket upgrade smuggling — hijack the WebSocket tunnel for TCP-level smuggling"**
    → Send an HTTP Upgrade request to initiate a WebSocket connection. If the proxy upgrades but the backend doesn't, the proxy treats subsequent data as WebSocket frames while the backend treats it as HTTP. The proxy stops inspecting content, creating an unrestricted tunnel to the backend.

11. **"Response queue poisoning — desync the response queue to serve responses to wrong clients"**
    → Instead of smuggling a request to be prepended to another user's request, smuggle a complete request that generates a response. This response sits in the connection's response queue and gets served to the next user's request, creating a response mismatch. User asks for `/home`, gets the smuggled response instead.

12. **"Client-side desync — the browser itself can be the front-end that desyncs"**
    → Kettle (2022): Using `fetch()` with specific keep-alive and content-length configurations, a malicious website can cause the victim's browser to desync its own connection pool. The browser smuggles the attacker's payload into subsequent requests to the target origin, enabling XSS without any server-side proxy.


## If You See X -> Test for Y Patterns

| If you see... | Test for... | Real report reference |
|:---|:---|:---|
| CDN + origin server (CloudFront, Cloudflare, Akamai) | CL.TE or TE.CL smuggling | Kettle research, $50K+ total |
| HTTP/2 front-end + HTTP/1.1 back-end | H2.CL downgrade smuggling | Kettle (2021), multiple programs |
| WAF in front of app server | Smuggle blocked payload past WAF | Kettle (2019), $30K+ |
| Response timeout anomalies | Time-based desync detection | Multiple (2021-2024) |
| WebSocket support | WS upgrade smuggling for unrestricted tunnel | Multiple programs |
| Transfer-Encoding: chunked accepted | Try 20+ TE header variations | Kettle's TE obfuscation research |
| `Alt-Svc` header (HTTP/2 support) | CL.0 desync via HTTP/2->H1 translation | Kettle (2023) |

## Real-World Attack Flow: CL.TE Smuggling to WAF Bypass

```
Step 1: Detect CL.TE desync
Request:
POST / HTTP/1.1
Host: target.com
Content-Length: 44
Transfer-Encoding: chunked

0

GET /admin HTTP/1.1
X-Ignore: X

=> If /admin response appears after next normal request, desync confirmed

Step 2: Bypass WAF with smuggled SQLi
Smuggled request:
POST / HTTP/1.1
Host: target.com
Content-Length: 73
Transfer-Encoding: chunked

0

GET /search?q='+UNION+SELECT+1,2,3-- HTTP/1.1
X-Ignore: X

=> WAF sees clean first request, smuggled SQLi reaches backend unblocked

Step 3: Cache poisoning via smuggling
Smuggled request:
GET /static/app.js HTTP/1.1
Host: target.com

=> Cache stores malware JS for /static/app.js, all users get attacker's script
```

## TE Header Obfuscation Techniques

| Variation | How | Which parser breaks |
|:---|:---|:---|
| Space before colon | `Transfer-Encoding : chunked` | Front-end accepts, back-end rejects |
| Tab character | `Transfer-Encoding:	chunked` | Some parsers see as malformed |
| Horizontal tab | `Transfer-Encoding:[HT]chunked` | AWS ELB vs Apache differential |
| Pre-filled value | `Transfer-Encoding: xchunked` | IIS accepts xchunked as valid |
| Multiple headers | `TE: chunked
TE:` (Hop-by-hop) | Front-end collapses, back-end uses first |
| CRLF injection | `Transfer-Encoding:
 chunked` | Inject newline in header value |
| HTTP/2 exclusive | Send CL in H2 pseudo-headers | H2 ignores CL, downgraded H1 uses it |

## Detection: Time-Based Desync Probe

```
Send this request - it makes the backend wait for chunk 2:
POST / HTTP/1.1
Host: target.com
Transfer-Encoding: chunked
Content-Length: 6

0

X


Then send a normal follow-up request.
If follow-up request times out (>5s) -> backend is still waiting for second chunk
Timeout = confirmed desync between front-end and back-end
```

## Validation Checklist

- [ ] **Desync confirmed**: Timing differential (timeout on follow-up request) or response content mismatch proves front-end/back-end disagree on request boundaries
- [ ] **Smuggled request reaches backend**: The smuggled content is processed by the backend as a separate request (visible in responses, logs, or side effects)
- [ ] **Impact demonstrated**: Showed WAF bypass, request hijacking, cache poisoning, or auth bypass — not just the desync itself
- [ ] **Reliable reproduction**: Attack works consistently, not just intermittently — document exact byte-level request format
- [ ] **Proxy chain identified**: Documented the specific front-end/back-end combination and which uses CL vs TE

## Escalation Paths

- **Smuggling → WAF bypass → any blocked vuln**: Smuggle SQL injection, XSS, path traversal payloads past the WAF — the smuggled request is never inspected
- **Smuggling → Session hijacking**: Capture other users' requests including auth cookies/tokens — mass account takeover without user interaction
- **Smuggling → Cache poisoning**: Poison CDN/proxy cache to serve malicious content to ALL users — persistent stored XSS at infrastructure level
- **Smuggling → Internal service access**: Smuggle requests to internal-only backend paths that the front-end proxy normally blocks — access admin panels, internal APIs
- **H2.CL → Bypassing "HTTP/2 is safe" assumptions**: Programs that dismissed smuggling because they use HTTP/2 are vulnerable to downgrade attacks

## NEXT — Related Classes for Chaining

- **→ [03-xss.md](03-xss.md)**: Smuggling + cache poisoning = stored XSS affecting every user who hits the poisoned cache
- **→ [05-ssrf.md](05-ssrf.md)**: Smuggled requests to internal paths behave like SSRF — access metadata endpoints, internal APIs
- **→ [02-auth-bypass.md](02-auth-bypass.md)**: Smuggle past auth proxy layers — request reaches the backend without authentication headers being checked
