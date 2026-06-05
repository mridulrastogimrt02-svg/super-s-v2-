# 🧠 Business Logic — The Bugs Scanners Will Never Find

No CVE. No payload. No signature. Just understanding what the developer ASSUMED and proving them wrong.
Pays $500–$10,000. These bugs require human creativity — automated scanners have zero chance.

## Triggers — What to Look For

- **Multi-step workflows**: Any process with 2+ steps (checkout, onboarding, verification) — what if you skip, reorder, or repeat steps?
- **Numerical inputs with business meaning**: Price, quantity, discount codes, balance, credits — what if negative, zero, fractional, or MAX_INT?
- **Trial/freemium boundaries**: Free tier limits, trial expiration, feature gates — how are they enforced? Client-side? Cookie? API flag?
- **Referral/reward systems**: Sign-up bonuses, referral credits, loyalty points — can you self-refer? Refer the same person twice?
- **Currency/unit conversions**: Multi-currency pricing, unit conversions, timezone-dependent logic — rounding errors compound
- **State-dependent pricing**: Discounts that apply based on user state (first purchase, student, employee) — can you fake the state?

## Mind Training — Patterns from Real Bugs

1. **"Negative quantity × positive price = the company pays you"**
   → Multiple E-commerce Programs (2020–2024): Shopping cart accepts negative quantities. Order total: (2 × $50) + (-3 × $50) = -$50. If the payment processor handles negative amounts, the refund goes to the attacker's payment method. Consistently pays $2K–$5K.

2. **"The checkout has 5 steps — step 3 doesn't verify step 2 happened"**
   → Shopify App (2021), $2,500: Multi-step checkout: (1) cart, (2) shipping, (3) payment, (4) confirm, (5) receipt. Skipping from step 1 to step 3 with a direct API call bypassed shipping cost calculation. Free shipping on any order.

3. **"Race condition + coupon = 50x the discount"**
   → Multiple Programs (2022–2024): "One-use" coupon code applied 50 times in parallel using HTTP/2 single-packet attack. Each request saw the coupon as unused. 50 parallel $10 discounts on a $100 order = $500 credit.

4. **"email+anything@gmail.com is the same inbox — but the app thinks it's a new user"**
   → Multiple SaaS Programs (2020–2024): Gmail ignores the `+` suffix and dots in addresses. `user+1@gmail.com`, `user+2@gmail.com`, `u.s.e.r@gmail.com` all deliver to the same inbox but register as unique users. Unlimited trial accounts, referral bonuses, or sign-up credits.

5. **"Convert USD to JPY, apply discount in JPY, convert back — rounding error profits"**
   → Private Program (2022), $3,000: Application supported multi-currency checkout. Buy in USD, switch currency to JPY (no decimal places), apply percentage discount (rounding in attacker's favor), switch back to USD. Repeated conversions amplified the rounding error.

6. **"Refer yourself from a second account — collect both bonuses"**
   → Fintech Programs (2021–2023): Referral system checked "different email" but not "same device," "same payment method," or "same IP." Create account B, refer from account A, both collect $25 bonus. Automate with email aliases. Programs pay $1K–$3K to fix.

7. **"Downgrade the plan but keep premium features until the billing cycle ends"**
   → SaaS Programs (2022): Downgrade from Premium to Free triggers at end of billing cycle. But the feature check queries `current_plan` not `active_subscription_tier`. Change plan → features revoke → but API endpoints still authorized until sync job runs nightly.

8. **"Zero-amount payment bypasses the payment gateway entirely"**
   → E-commerce (2023), $1,500: Apply a gift card that exactly matches the order total. Payment step is skipped (no charge to process). But the gift card balance check had a TOCTOU bug — same card used in parallel on two orders.

9. **"The free trial checks a cookie, not the server"**
   → SaaS Programs (2020–2024): Trial expiration stored in a client-side cookie or localStorage value. Clear cookies → new trial. Some apps check `trial_start` timestamp client-side — set the clock forward/backward to extend indefinitely.

10. **"Fractional quantities round down to zero cost but still ship one unit"**
    → E-commerce (2023), $2,000: Quantity field accepted decimals. Ordering 0.001 units at $1,000/unit = $1.00 charged. Warehouse system rounded 0.001 up to 1 and shipped a full unit.


## If You See X -> Test for Y Patterns

| If you see... | Test for... | Real report reference |
|:---|:---|:---|
| Multi-step checkout process | Skip/reorder steps via direct API calls | Shopify App (2021), $2,500 |
| Quantity field in cart | Try negative, decimal, or MAX_INT values | Multiple e-commerce (2020-2024) |
| Coupon/discount code field | Reuse via race condition or HTTP/2 single-packet | Multiple (2022-2024) |
| Referral program | Self-refer with email+ alias trick | Multiple SaaS (2020-2024) |
| Free trial feature | Check if enforced via cookie or localStorage | Multiple SaaS (2020-2024) |
| Multi-currency support | Rounding errors in USD->JPY->USD conversions | Private program (2022), $3,000 |
| Plan upgrade/downgrade | Downgrade plan but keep premium features | SaaS programs (2022) |
| Gift card balance | TOCTOU race on balance check | E-commerce (2023), $1,500 |
| "First purchase" discount | Create multiple accounts with email+ trick | Multiple programs |
| Decimal quantity field | 0.001 qty x $1000 = $1 charged, 1 unit shipped | E-commerce (2023), $2,000 |
| Wallet/credit system | Negative balance via race condition | Fintech programs |

## Attack Flow: Email+ Trick for Unlimited Trials

```
Step 1: Register with email alias
Request:  POST /api/auth/register
{"email": "victim+1@gmail.com", "promo": "TRIAL100"}
-> Gets $100 trial credit

Step 2: Register again with different alias
Request:  POST /api/auth/register
{"email": "victim+2@gmail.com", "promo": "TRIAL100"}
-> Gets another $100 trial credit (app thinks it's a new user)

Repeat: victim+3, victim+4, v.i.c.t.i.m@gmail.com (dots ignored by Gmail)
Gmail ignores dots and +suffix: all emails deliver to victim@gmail.com

Impact: Unlimited free trials, referral bonuses, signup credits
```

## Bypass Decision Tree

```
Found numerical field?
|-- Can it be negative? -> Negative price = company pays you
|-- Can it be zero? -> Zero amount may skip payment gateway
|-- Can it be fractional? -> 0.001 qty = $1 for $1000 item
|-- Can it be MAX_INT? -> Overflow may wrap to negative
|-- Can it be an array? -> Type confusion on price

Found multi-step workflow?
|-- Skip step 2, go from step 1 to step 3? -> Bypass validation
|-- Repeat step 2 multiple times? -> Apply discount multiple times
|-- Go backwards from step 3 to step 2? -> Change price after payment
```

## Validation Checklist

- [ ] **Financial impact**: Calculate the exact dollar amount gained/lost per exploitation. "$0.01 rounding error" needs to show compounding to matter
- [ ] **Repeatable**: Demonstrate the attack works consistently, not just once by luck
- [ ] **Not by design**: Confirm the behavior isn't intentional (check ToS, help docs, and expected user flow)
- [ ] **Server-side**: Prove the logic flaw is server-side, not just a UI glitch that the backend rejects
- [ ] **Scale**: Show how many times this can be repeated and the cumulative impact

## Escalation Paths

- **Single exploit → Automated abuse**: Script the attack to show it scales. "One free item" → "1,000 free items" changes the severity conversation
- **Rounding error → Compounding profit**: Show that micro-amounts accumulate. $0.01 per transaction × 100K transactions/day = $1K/day
- **Trial abuse → Revenue loss**: Calculate the company's lost revenue from unlimited free accounts at their customer acquisition cost
- **Coupon race → Financial fraud**: Multi-use coupons at scale = direct financial loss. Document the total exploitable amount
- **Logic flaw + IDOR**: Combine logic bugs with IDOR to apply discounts/credits to other users' orders or steal their rewards

## NEXT — Related Classes for Chaining

- **→ [07-race-conditions.md](07-race-conditions.md)**: Race conditions amplify every business logic bug — coupon reuse, double-spend, parallel trials
- **→ [01-idor.md](01-idor.md)**: IDOR on price/plan/discount fields is a business logic bug with a technical entry point
- **→ [05-ato.md](05-ato.md)**: Business logic flaws in account recovery flows (skip verification steps) lead directly to ATO
