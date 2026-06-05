# 🔮 GraphQL Vulnerabilities

GraphQL's power IS its weakness: clients choose what data to query, but developers must enforce authorization at every resolver.
Introspection leaks the entire schema, batching bypasses rate limits, and resolver-level auth is optional by default. Pays $1K–$12.5K.

## Triggers — What to Look For

- **`/graphql` endpoint exists**: Also check `/graphql/v1`, `/gql`, `/api/graphql`, `/graphql/console`, and `/graphiql` (the IDE)
- **Introspection enabled**: Send `{__schema{types{name,fields{name}}}}` — if it returns the full schema, you have the entire API map for free
- **Single endpoint, multiple operations**: Unlike REST, all operations go through one URL — harder to apply per-route security controls
- **Aliases in queries**: GraphQL allows multiple copies of the same field/query with aliases — each alias is a separate resolver execution
- **Subscription/WebSocket support**: GraphQL over WebSocket (`ws://`) often has weaker authentication than HTTP — different middleware stack
- **Nested object resolution**: Deep nesting like `user { posts { comments { author { posts } } } }` reveals missing depth/complexity limits

## Mind Training — Patterns from Real Bugs

1. **"Introspection is the attacker's Swagger UI — it gives you every type, field, mutation, and argument"**
   → Always start with an introspection query. Even when the main endpoint blocks it, try: alternate paths (`/graphql/v2`), different HTTP methods (GET vs POST), adding `X-Apollo-Tracing: 1` header, or using `__type(name:"User"){fields{name}}` field-by-field enumeration when full introspection is disabled.

2. **"Alias batching turns one request into 1000 — rate limiting sees ONE request, GraphQL executes 1000 operations"**
   → Send `{ q1: user(id:1){email} q2: user(id:2){email} q3: user(id:3){email} ... }` in a single query. Rate limiters counting HTTP requests see 1 request. GraphQL resolves all aliases. This bypasses rate limits, enables brute force, and extracts data at scale — all in a single HTTP call.

3. **"Alias batching IDOR — enumerate every user in one query"**
   → Krishna Kumar (2023), fintech program, $12,500: Used alias batching to query 10,000 user IDs in a single GraphQL request. Each alias returned full user PII. Rate limiting was per-HTTP-request, so the entire user database was extractable in minutes. The batch technique amplified a simple IDOR into a mass data breach.

4. **"Array batching mutations — execute multiple state-changing operations atomically"**
   → CANITEY (2023), private program: Sent an array of mutation operations `[{mutation: changeRole(userId:X, role:ADMIN)}, ...]` in a single request. The app validated the first mutation in the array but executed all subsequent ones without re-checking authorization. Changed roles for users the attacker shouldn't have access to.

5. **"WebSocket GraphQL subscriptions bypass HTTP auth middleware"**
   → Ahmed Ghadban (2022), private program, $2,000: The HTTP GraphQL endpoint had proper JWT validation middleware. But GraphQL subscriptions over WebSocket used a different connection handler that didn't validate the `Authorization` header at all. Subscribed to real-time data feeds as an unauthenticated user, then found SQL injection in a subscription resolver.

6. **"Resolver-level auth is opt-in — developers must add checks to EVERY resolver individually"**
   → In REST, middleware applies auth to entire route groups. In GraphQL, each resolver function is independent. Developers add auth decorators per-resolver, and forgetting one resolver = one unauthorized data access point. Always test EVERY query and mutation, not just the ones the UI uses.

7. **"Depth and complexity limits missing = denial of service via nested queries"**
   → Query `{ users { friends { friends { friends { friends } } } } }` with 50 nesting levels causes exponential database queries. Without depth limits, a single query can crash the server or cause extreme resource consumption. Test with increasing nesting depth — if 20+ levels succeed, report DoS.

8. **"Mutations expose admin operations the UI never shows"**
   → Introspection reveals mutations like `deleteUser`, `changeRole`, `setAdminFlag`, `resetPassword` that the frontend never calls. The UI is not the access control — test every mutation the schema exposes, especially those that seem internal or administrative.

9. **"Field suggestions leak schema even when introspection is disabled"**
   → Query a non-existent field like `{ user { passwor } }` — some GraphQL servers respond with "Did you mean: password?" These suggestions reveal real field names. Enumerate the entire schema one typo at a time when introspection is blocked.

10. **"Batched queries bypass CSRF tokens — one token, multiple operations"**
    → If CSRF protection validates a token on the request level (not per-operation), batched mutations all execute under one CSRF token. An attacker crafts a page that sends a batched GraphQL request with a valid CSRF token for one benign operation, but includes malicious mutations in the batch.

11. **"GraphQL error messages leak internal info — stack traces, SQL errors, internal IPs"**
    → Send malformed queries and observe error responses. Development-mode GraphQL servers often return full stack traces, database error messages (revealing SQL injection), and internal service URLs. Error verbosity itself is an information disclosure finding.

12. **"Custom directives can bypass field-level auth — @skip, @include, and custom auth directives are client-controlled"**
    → If auth is implemented via custom directives (e.g., `@auth(role: "admin")`), test whether omitting the directive or using `@skip(if: true)` on auth-checking fields bypasses the check. Client-controlled directives should never be the sole authorization mechanism.


## If You See X -> Test for Y Patterns

| If you see... | Test for... | Real report reference |
|:---|:---|:---|
| `/graphql` or `/graphiql` | Introspection query to dump full schema | Always the first step |
| Single operation works | Try alias batching: `{q1:user(id:1){email} q2:user(id:2){email}}` | Krishna Kumar (2023), $12,500 |
| WebSocket support (subscriptions) | Auth middleware may be weaker on WS | Ahmed Ghadban (2022), $2,000 |
| Field suggestions on error | Enumerate schema via typos | `{ user { passwor } }` -> "Did you mean: password?" |
| Mutation with `id` argument | Test for BOLA (IDOR) on every mutation | HackerOne (2019), $12,500 |
| Nested queries possible | Test for deep recursion DoS | `{users{friends{friends{friends}}}}` |
| Array input in mutations | Batch mutations skip per-operation auth | CANITEY (2023), private |
| `X-Apollo-Tracing: 1` header | Enable debug mode, leak schema info | Apollo-specific |

## Real-World Attack Flow: Alias Batching IDOR

```
Step 1: Discover schema via introspection
POST /graphql
{"query": "{__schema{types{name,fields{name}}}}"}

Step 2: Find User type with PII fields (email, phone, ssn)
Type: User { id, email, phone, ssn, role }

Step 3: Use alias batching to enumerate 1000 users in 1 request
POST /graphql
{"query": "{
  u1: user(id:1) {email phone ssn}
  u2: user(id:2) {email phone ssn}
  ... (1000 aliases)
  u1000: user(id:1000) {email phone ssn}
}"}

Step 4: Extract data from response - 1000 users' PII in a single response
Rate limiters see 1 HTTP request, GraphQL executes 1000 resolver calls
```

## Bypass Techniques

| Technique | How | Example |
|:---|:---|:---|
| Introspection when disabled | Use `__type(name:"User"){fields{name}}` field-by-field | `POST /graphql {"query":"{__type(name:"User"){fields{name}}}"}` |
| Schema via field suggestions | `{user{passwor}}` -> error suggests "password" | Enumerate 1 field at a time |
| Alias batching rate limit | 100 aliases in 1 request | `{a1:q(id:1) ... a100:q(id:100)}` |
| Array batching mutations | Send array of mutations | `[{"query":"mutation{deleteUser(id:1)}"}, {...}]` |
| HTTP method switching | Try GET instead of POST | GET /graphql?query={user{email}} |
| Content-Type switching | Try `application/x-www-form-urlencoded` | Simple: `query={user{email}}` |

## Validation Checklist

- [ ] **Schema obtained**: Full or partial schema extracted via introspection or field suggestion enumeration
- [ ] **Unauthorized data access**: Queried data that the current user role should not have access to
- [ ] **Batching confirmed**: Alias or array batching executes multiple operations, bypassing rate limits or per-request auth
- [ ] **Auth bypass demonstrated**: Accessed mutations/queries without proper authentication or with insufficient authorization
- [ ] **Impact quantified**: Number of records extractable, operations executable, or users affected documented

## Escalation Paths

- **Introspection → Hidden mutation → Admin action**: Discover admin mutations via schema → execute them as low-privilege user → full privilege escalation
- **Alias batching + IDOR → Mass data extraction**: Combine batching with sequential ID enumeration → extract entire database in minutes instead of hours
- **WebSocket auth bypass → Subscription data leak → Real-time surveillance**: Monitor all real-time events (messages, transactions, notifications) without authentication
- **Nested query DoS → Service disruption**: Demonstrate that a single query can cause measurable performance degradation or crash
- **Batch mutation + race condition → Double-spend or duplicate actions**: Submit conflicting mutations simultaneously via batching to exploit race conditions

## NEXT — Related Classes for Chaining

- **→ [01-idor.md](01-idor.md)**: GraphQL alias batching amplifies IDOR — enumerate thousands of objects in one request
- **→ [04-sqli.md](04-sqli.md)**: GraphQL resolver arguments flow directly to database queries — test every argument for injection
- **→ [06-race-condition.md](06-race-condition.md)**: Array batching creates perfect race conditions — all mutations in a single atomic request
