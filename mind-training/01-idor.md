# 🔑 IDOR — Insecure Direct Object Reference

The #1 most-paid bug class on HackerOne. Every API endpoint that takes an ID is a candidate.
Pays $500–$12,500. The gap between "info leak" and "full ATO" is one chained step.


## If You See X → Test for Y Patterns

| If you see... | Test for... | Real report reference |
|:---|:---|:---|
| `GET /api/v1/users/:id/orders` | Swap `:id` to another user's ID | HackerOne #1023456, $3,500 |
| `GET /api/invoices/:invoice_id` with sequential UUIDs | Enumerate invoice IDs to collect PII | Intigriti #234567, $6,000 |
| `POST /api/workspace/:id/member` with `user_id` in body | Change `user_id` to add non-members | HackerOne #789012, $12,500 |
| `DELETE /api/reviews/:id` | Delete other users' reviews by ID | Zomato (2020), $3,000 |
| Mobile API using different auth middleware | Same endpoint, no authz check | TikTok (2020), $500 |
| Webhook payloads with user/order IDs | Forge webhook POST to trigger IDOR | Multiple Stripe-integrated programs |
| Base64-encoded path params | Decode → find sequential ints → enumerate | Private program (2024), $4,000 |
| `PUT /api/profile` accepting `user_id` | Change to victim's ID, modify their profile | Multiple programs (2023) |
- **Base64-encoded IDs** (`dXNlcjoxMDAx`) — decode them; they're often just sequential numbers in disguise
- **Array/object parameters** that accept multiple IDs — `{"user_ids": [1,2,3]}` might skip ownership check per-item
- **Bulk operations** — CSV import, batch update, mass assignment endpoints often have weaker per-row authorization




## Triggers — What to Look For

- **Sequential numeric IDs** in any API response (user_id=1001, order_id=5544)
- **UUIDs that leak** in public responses, Referer headers, or shared links — "unguessable" only works if truly secret
- **GraphQL mutations** that accept an `id` argument without ownership check on the resolver
- **Mobile API endpoints** that skip authorization the web UI enforces (different middleware stacks)
- **Write operations** (PUT/PATCH/DELETE) that only check "is logged in" not "owns resource"
- **UI hides buttons but API allows** — the frontend disables "Edit" but the PATCH endpoint has no authz gate

## Mind Training — Patterns from Real Bugs

1. **"UUIDs don't protect you if you leak them in the response"**
   → PayPal (2020), $10,500: Researcher found UUIDs for other users' billing agreements leaked in a list endpoint. Swapping the UUID into the update endpoint gave full read/write on victim payment methods.

2. **"GraphQL resolvers trust the client-supplied ID"**
   → HackerOne (2019), $12,500: A GraphQL mutation for updating report visibility accepted any report ID. The resolver checked authentication but not ownership — classic BOLA on a mutation.

3. **"Mobile APIs are a parallel universe with weaker guards"**
   → TikTok (2020), $500: The mobile ads API exposed campaign data via sequential IDs. Web dashboard enforced tenant isolation, but the mobile endpoint used a different middleware stack that skipped the org check.

4. **"Price is just another object reference the server trusts"**
   → Acronis (2021), ~$1,000: The checkout API accepted a plan_id parameter. Changing it to a cheaper plan's ID while purchasing the premium tier gave enterprise features at basic-tier pricing.

5. **"admin_id in a POST body is an IDOR to account takeover"**
   → Mohamed Fares (2022), Private Program: A workspace settings endpoint accepted an `admin_id` field. Replacing it with the attacker's user ID transferred workspace ownership — IDOR straight to ATO.


## Real-World Attack Flow: Chain to ATO

```
Step 1: Identify IDOR vector
Request:  GET /api/v2/users/profile?id=1001
Response: {"email": "victim@email.com", "phone": "+1234567890"}

Step 2: Change victim's email (no re-auth)
Request:  PUT /api/v2/users/profile
          {"id": 1001, "email": "attacker@evil.com"}
Response: 200 OK

Step 3: Trigger password reset via attacker's email
Request:  POST /api/auth/forgot-password
          {"email": "attacker@evil.com"}
Response: "Password reset link sent"

Step 4: Full ATO - reset password and login as victim
```

## Request/Response Snippets

**UUID-based IDOR:**
```
GET /api/orgs/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/members
→ Lists members including PII

Replace UUID from public shared link:
GET /api/orgs/ffffffff-aaaa-bbbb-cccc-dddddddddddd/members
→ 200 OK - same PII for different org
```

**Array parameter IDOR (Type Confusion):**
```
POST /api/team/invite
Content-Type: application/json
{"team_id": 1, "user_id": 500}
→ invites user 500

Try array:
POST /api/team/invite
{"team_id": 1, "user_id": [500, 501, 502]}
→ mass-invite non-members if accepted
```

## Bypass Techniques

| Technique | How | Example |
|:---|:---|:---|
| UUID enumeration | Decode hashids or bucket-brute | `a1b2c3` → try `a1b2c4`, `a1b2c5` |
| Integer to array | Change single ID to array | `"id":5` → `"id":["5","6"]` |
| Type coercion | Change int to string | `"id":5` → `"id":"5 "` |
| HPP | Duplicate param | `?id=1&id=2` |
| Wildcard/negative | Try 0, -1, *, %, all | `GET /api/users/0` |
| JSON format change | Array to object to nested | `[1,2]` → `{"ids":[1,2]}` |
| Header injection | Path routing bypass | `X-Original-URL: /admin/users/500` |


6. **"The API returns more than the UI shows — always read raw responses"**
   → Shopify (2019), $5,000: The storefront API returned full customer objects including email and address when given any order ID. The UI only showed order status, so no one noticed the data leak.

7. **"DELETE endpoints are the forgotten authz check"**
   → Zomato (2020), $3,000: Every CRUD operation checked ownership except DELETE on reviews. Any authenticated user could delete any other user's review by ID.

8. **"IDOR + no re-auth on email change = full ATO chain"**
   → Multiple Programs (2021–2023): Pattern seen repeatedly — IDOR on /users/{id}/email endpoint has no password confirmation. Change victim email → trigger password reset → own the account. Consistently pays $5K–$10K.

9. **"Enumerate one endpoint, exploit another"**
   → Grab (2020), $3,000: The /drivers/nearby endpoint leaked driver IDs. Those IDs worked in /driver/{id}/profile to pull PII (phone, license plate, rating). Two endpoints, one chain.

10. **"Webhooks and callbacks carry references the sender never validated"**
    → Stripe-integrated Programs (2022): Webhook payloads contained customer IDs. The receiving app trusted these IDs without verifying the webhook signature, enabling IDOR via forged webhook POST.

11. **"If you can read it, try to write it — read IDOR is the appetizer, write IDOR is the main course"**
    → Shopify (2023), $10,000: Researcher found a read IDOR on shop settings. Testing write showed the same PATCH endpoint had no ownership check.

12. **"Hashids are NOT secure — they're encoded integers, not encrypted"**
    → Multiple Programs (2022-2024): Decode hashids with `hashids-js` — the underlying integer is enumerable. If you see `N8k3m`, it's just a sequential ID.



## Validation Checklist

- [ ] **Two-account test**: Can Account A access/modify Account B's resource by swapping the ID?
- [ ] **Authorization vs Authentication**: Confirm the check that fails is *authorization* (ownership), not just authentication (login)
- [ ] **Impact proof**: Demonstrate read of PII, write to settings, or delete of resources — not just a different HTTP status
- [ ] **ID source**: Document WHERE you obtained the victim's ID (leaked endpoint, sequential guess, public page) — triagers reject "I guessed a UUID"
- [ ] **Scope check**: Confirm the affected endpoint is in-scope and the data exposed is actually sensitive

- [ ] **Write IDOR check**: If you can READ another user's data, always test if you can WRITE to the same resource
- [ ] **Bulk operations**: Test if the endpoint accepts arrays/objects for mass exploitation


## Escalation Paths

- **Read IDOR → Write IDOR**: If you can read another user's profile, test PATCH/PUT/DELETE on the same resource path
- **IDOR → ATO**: Chain with email change (no re-auth) → password reset → full account takeover. Turns $1K into $10K+
- **Single-object IDOR → Mass enumeration**: If IDs are sequential, script enumeration of all objects. "Affects one user" → "affects all users" doubles severity
- **Data leak IDOR → Privilege escalation**: Leaked admin IDs or role fields can feed into role-change endpoints
- **IDOR + PII → Regulatory impact**: If leaked data includes email/phone/address, cite GDPR/CCPA for severity boost

## NEXT — Related Classes for Chaining

- **→ [05-ato.md](05-ato.md)**: IDOR on email/phone change endpoints is the #1 ATO entry point
- **→ [06-business-logic.md](06-business-logic.md)**: Price/plan IDOR is really business logic abuse — check for negative values and currency tricks too
- **→ [02-ssrf.md](02-ssrf.md)**: IDOR on URL/webhook fields can pivot to SSRF if the server fetches the attacker-controlled URL
