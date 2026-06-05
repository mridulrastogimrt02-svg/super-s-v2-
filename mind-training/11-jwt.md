# 🔑 JWT Attacks

JSON Web Tokens are the backbone of modern stateless authentication — and every implementation decision is a potential vulnerability.
The spec is flexible by design, and that flexibility is the attack surface. Pays $1K–$20K. Algorithm confusion alone has paid six figures across programs.

## Triggers — What to Look For

- **JWT in cookies, Authorization headers, or URL parameters**: Base64-encoded three-part tokens (`xxxxx.yyyyy.zzzzz`) — decode the header to see the algorithm
- **`alg` field in JWT header**: Check if the server actually validates this — it might accept whatever algorithm the client specifies
- **RS256 or asymmetric algorithms in use**: Key confusion attacks convert asymmetric verification to symmetric, using the public key as HMAC secret
- **`jku`, `jwk`, `x5u`, or `x5c` header parameters**: These point to external key sources — if the server fetches keys from attacker-controlled URLs, game over
- **`kid` (Key ID) parameter**: Often used to look up keys from a database or filesystem — SQL injection and path traversal candidates
- **Short or predictable tokens**: JWTs with small payloads and common claims may use weak/default signing secrets

## Mind Training — Patterns from Real Bugs

1. **"alg:none — set the algorithm to 'none' and remove the signature entirely"**
   → The JWT spec defines `"alg": "none"` for unsecured JWTs. Vulnerable libraries accept this without checking: change the header to `{"alg":"none"}`, remove the signature (keep the trailing dot), and the server accepts the forged token. Variations: `"None"`, `"NONE"`, `"nOnE"` bypass case-sensitive checks.

2. **"RS256→HS256 confusion — the public key becomes the HMAC secret"**
   → When a server uses RS256 (asymmetric), it verifies with the public key. If you change `alg` to HS256 (symmetric), the server uses that same public key as the HMAC secret. Since public keys are public, you sign your own tokens. Critical (2015) disclosed by Tim McLean, still found in production today.

3. **"JKU injection — tell the server to fetch your signing key from your server"**
   → The `jku` (JWK Set URL) header parameter tells the server where to download the verification key. Set it to `https://attacker.com/.well-known/jwks.json`, host your own key pair, and sign the token with your private key. The server fetches your public key and validates successfully.

4. **"kid path traversal — point the Key ID to /dev/null and sign with empty string"**
   → The `kid` parameter often maps to a filename or database lookup. Set `kid` to `../../../dev/null` — the server reads an empty file as the key. Sign the token with an empty string as the HMAC secret. The signature matches. Works on Linux servers using file-based key storage.

5. **"kid SQL injection — UNION SELECT your own signing secret"**
   → If `kid` is used in a SQL query like `SELECT key FROM keys WHERE id = '$kid'`, inject: `kid: "x' UNION SELECT 'my-secret-key' -- "`. The server retrieves your chosen secret as the signing key. Sign the token with `my-secret-key` and it validates. SQL injection in authentication infrastructure = Critical.

6. **"Empty HMAC secret — fast-jwt and friends accept empty string as valid key"**
   → fast-jwt library CVE: When configured with an empty HMAC secret (misconfiguration during setup), the library successfully verified tokens signed with an empty key. Attacker signs any payload with `HMAC-SHA256("")` and the server accepts it. Found in Node.js applications using default configurations.

7. **"JWE + PlainJWT confusion — CVE-2026-29000 CVSS 10.0 — encrypted context accepts unencrypted tokens"**
   → CVE-2026-29000 (2026), CVSS 10.0: Applications expecting JWE (encrypted) tokens also accepted plain unencrypted JWTs. The library's token parsing didn't enforce the expected token type. Attacker sends an unsigned, unencrypted JWT where the server expects JWE — bypasses both encryption and signature validation simultaneously. Authentication completely defeated.

8. **"Weak secrets are crackable — hashcat cracks JWT HMAC secrets offline at GPU speed"**
   → Capture any valid JWT signed with HS256/HS384/HS512. Run hashcat in JWT mode against wordlists and rule sets. Common secrets: `secret`, `password`, `changeme`, company name, application name. If cracked, forge any token. Tools: `jwt_tool`, `hashcat -m 16500`, `john --format=HMAC-SHA256`.

9. **"JWK embedding — include your public key IN the token header itself"**
   → The `jwk` header parameter can embed a full JWK key directly in the token. Generate your own RSA key pair, sign the token with your private key, and embed your public key in the `jwk` header. If the server trusts the embedded key without validation, it verifies your forged token against your own key.

10. **"x5c certificate chain injection — embed a self-signed cert chain in the header"**
    → The `x5c` parameter contains an X.509 certificate chain. Create a self-signed certificate, sign the JWT with its private key, and embed the certificate in `x5c`. Vulnerable servers extract the public key from the embedded cert without validating the certificate chain against a trusted root.

11. **"Token expiration not enforced — expired JWTs still accepted by the server"**
    → Some implementations parse the JWT but never check the `exp` claim. Capture any valid token, let it expire, and replay it days later. If accepted, session management is fundamentally broken. Also test: remove the `exp` claim entirely and see if the token is accepted without expiration.

12. **"JWT in URL parameters — tokens in query strings leak via Referer headers and logs"**
    → JWTs passed as URL parameters (`?token=eyJ...`) get logged in server access logs, browser history, proxy logs, and leaked via `Referer` headers to third-party resources. This is a token exposure finding even without forging — the secret leaks through normal browsing.


## If You See X -> Test for Y Patterns

| If you see... | Test for... | Real report reference |
|:---|:---|:---|
| JWT in Authorization header | Try alg:none attack | Multiple programs |
| JWT with RS256 algorithm | Try RS256->HS256 key confusion | CVE-2016-10555, Auth0 |
| `jku` header parameter | Point to your JWKS server | Multiple (2021-2024) |
| `kid` header parameter | Path traversal -> /dev/null -> empty key | Multiple programs |
| `jwk` header parameter | Embed your own RSA public key | CVE-2018-0114, Cisco |
| `x5u` or `x5c` header parameters | Self-signed cert chain injection | Multiple programs |
| JWT in URL query parameter | Leaks via Referer header, logs | Multiple (2023) |
| Weak HMAC secret (`secret`, `changeme`) | Crack with hashcat mode 16500 | Common finding |
| JWT cookie without HttpOnly | XSS -> cookie theft -> session hijack | Multiple programs |
| Expired JWT still accepted | Server doesn't validate exp claim | Multiple (2023) |
| JWT not in blacklist on logout | Logout doesn't invalidate token | By design, common flaw |

## Real-World Attack Flow: RS256 to HS256 Key Confusion

```
Step 1: Get the server's public key
Request:  GET /.well-known/jwks.json
Response: {"keys": [{"kty": "RSA", "n": "...", "e": "AQAB", "kid": "key1"}]}
Extract: modulus (n) and exponent (e)

Step 2: Forge a new JWT
- Keep original header except change "alg": "RS256" -> "alg": "HS256"
- Modify payload claims (sub, role, exp)
- Sign with the PUBLIC KEY as HMAC secret

Step 3: Verify and use forged token
Send: Authorization: Bearer <forged JWT>
Server verifies with public key (used as HMAC secret) -> ACCEPTED

Step 4: Test
Request:  GET /api/admin/users
Header:   Authorization: Bearer <forged JWT with role:admin>
Response: 200 OK - Admin panel returned with forged token
```

## Bypass Decision Tree

```
Found a JWT?
|-- Decode header: what's the alg?
|   |-- "none" -> Try alg:none first (easiest)
|   |-- "HS256" -> Try to crack weak secret (hashcat -m 16500)
|   |-- "RS256" -> Try key confusion (RS->HS with public key)
|   |-- "ES256" -> Try psychic signatures (r=0,s=0)
|   |-- Has jku/jwk -> Host your own key, embed own key
|
|-- Check kid parameter
|   |-- Path traversal? -> ../../dev/null
|   |-- SQL injection? -> ' UNION SELECT 'secret'
|
|-- Check token validity
|   |-- Expired token accepted?
|   |-- Token works after password change?
|   |-- Token works after logout?
```

## Validation Checklist

- [ ] **Token forged and accepted**: Modified JWT (changed claims, role, user ID) is accepted by the server with a valid response
- [ ] **Algorithm attack confirmed**: `alg:none`, key confusion, or JKU/JWK injection results in server accepting attacker-signed token
- [ ] **Privilege escalation demonstrated**: Changed `role`, `is_admin`, `sub`, or similar claims to access higher-privilege functionality
- [ ] **Secret cracked (if applicable)**: HMAC secret recovered via offline brute force — forge arbitrary tokens as any user
- [ ] **Impact scoped**: Documented what an attacker can do with forged tokens — ATO, admin access, data exfiltration

## Escalation Paths

- **alg:none → Full authentication bypass**: Forge tokens as any user including admin — complete ATO across the platform
- **Key confusion → Signing as any user**: Use the public key (freely available) to sign tokens for any account — mass ATO
- **kid SQLi → Database access + token forging**: SQL injection in kid gives both database access AND the ability to forge any JWT
- **Weak secret → Persistent backdoor**: Cracked HMAC secret allows indefinite token forging until the secret is rotated
- **JWE confusion → Encryption bypass + auth bypass**: CVE-2026-29000 defeats both confidentiality and authentication in one shot

## NEXT — Related Classes for Chaining

- **→ [02-auth-bypass.md](02-auth-bypass.md)**: JWT attacks ARE authentication bypass — the token is the entire auth mechanism
- **→ [04-sqli.md](04-sqli.md)**: kid parameter SQL injection chains JWT forgery with database compromise
- **→ [01-idor.md](01-idor.md)**: Forged JWT with different user ID = IDOR via token manipulation — access any user's data
