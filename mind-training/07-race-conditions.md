# ⏱️ Race Conditions / TOCTOU — Time-of-Check to Time-of-Use

The gap between "check" and "act" is where money lives. Every non-atomic operation is a candidate.
Pays $500–$5,000. Single race = low. Race × 50 parallel = financial impact = high.

## Triggers — What to Look For

- **"Use once" constraints**: Coupon codes, referral bonuses, vote limits, free trial activations — "once" enforced in app code, not DB constraints
- **Check-then-act patterns**: Balance check → deduct → transfer (if these aren't in one atomic transaction, you can double-spend)
- **File operations**: Check file existence → read/write (symlink swap between check and read = arbitrary file read)
- **CI/CD pipelines**: Workflow trigger validation → execution (branch/label can change between the two)
- **Like/vote/review systems**: "One per user" enforced by INSERT-if-not-exists without UNIQUE constraint
- **HTTP/2 support**: Target supports HTTP/2? Single-packet attack eliminates network jitter — all requests arrive simultaneously

## Mind Training — Patterns from Real Bugs

1. **"HTTP/2 single-packet attack removes all network jitter — true simultaneous arrival"**
   → James Kettle / PortSwigger (2023): In HTTP/1.1, parallel requests have variable network timing. HTTP/2 multiplexes all requests into a single TCP packet. The server processes them in the same event loop tick. Use Turbo Intruder's single-packet mode for reliable exploitation.

2. **"TOCTOU on file check vs file read — symlink swap between the two"**
   → n8n CVE (2024): n8n checked if a file path was within the allowed directory, then read the file in a separate operation. Between check and read, an attacker with local access could swap the file for a symlink pointing to `/etc/shadow` or application secrets.

3. **"Git branch TOCTOU — the branch can change between trigger and execution"**
   → Git Hosting Platforms (2023): CI pipeline checks if the triggering branch is `main` (trusted), then checks out and executes. Between the permission check and the checkout, a force-push changes `main` to contain malicious code. The pipeline runs attacker code with `main` privileges.

4. **"Vote/like systems: 'one per user' enforced in app code, not DB constraints"**
   → Multiple Programs (2022–2024): The app checks `SELECT COUNT(*) FROM votes WHERE user_id=X AND post_id=Y` then inserts if count=0. Send 50 parallel vote requests — all 50 see count=0 and insert. Post gets 50 votes from one user.

5. **"workflow_dispatch TOCTOU in GitHub Actions — Adnan Khan's $25K+ class"**
   → Adnan Khan (2024), Multiple GitHub Programs: `workflow_dispatch` trigger validates the workflow file from the default branch. But the workflow runs on the specified ref. Between validation (default branch) and execution (attacker branch), the attacker's branch has a modified workflow file with secrets exfiltration.

6. **"Coupon race: 50 parallel requests, all see 'unused', all apply the discount"**
   → Multiple E-commerce Programs (2022–2024): Single-use coupon code. The check `is_used=false` and the update `SET is_used=true` are not atomic. HTTP/2 single-packet sends 50 redemption requests simultaneously. 30–40 succeed before the flag flips. Demonstrable financial impact.

7. **"Database UNIQUE constraint vs app-level check — only the DB is atomic"**
   → Security Research (2023): Application checks for duplicate entries with a SELECT, then INSERTs if none found. Race condition creates duplicates. If the DB had a UNIQUE constraint, the second INSERT would fail atomically. Fix tells you the bug: add DB constraints.

8. **"Balance check → deduct → transfer: three operations, zero atomicity"**
   → Fintech Programs (2021–2023): Transfer endpoint: (1) check balance ≥ amount, (2) deduct from sender, (3) credit receiver. Send two $100 transfers simultaneously from a $100 balance. Both pass step 1 (balance=100), both deduct in step 2, sender balance goes to -$100. Net profit: $100.

9. **"Follow/unfollow race creates ghost followers — count says 0, but notifications keep firing"**
   → Social Media Programs (2023): Rapidly follow/unfollow creates an inconsistent state. The follower count decrements but the follower entry isn't fully cleaned up. Victim receives notifications from a "ghost" follower they can't block because they don't appear in the followers list.

10. **"File upload race: upload malicious file, trigger processing, replace with benign file before moderation"**
    → Multiple Programs (2022): Upload a file with malicious content. The moderation scan runs asynchronously. Before the scan completes, replace the file content via an update endpoint. Scan passes on the new benign content, but the original malicious content was already processed/cached.

## Validation Checklist

- [ ] **Reproducibility**: Demonstrate the race succeeds at least 3 out of 10 attempts — one-time flukes get rejected
- [ ] **HTTP/2 confirmation**: Verify the target supports HTTP/2 for single-packet attack reliability
- [ ] **Impact quantification**: Calculate the financial or security impact — "double vote" is low, "double-spend $10K" is critical
- [ ] **Not rate-limited**: Confirm no rate limiting, WAF throttling, or queue serialization prevents parallel requests
- [ ] **Root cause**: Identify whether the fix is DB constraint, distributed lock, or idempotency key — shows you understand the bug

## Escalation Paths

- **Single race → Amplified race**: If one race wins $10, demonstrate 50 parallel races winning $500. Scale is the severity multiplier
- **Double-spend → Financial fraud**: Race on balance deduction = free money. Calculate maximum exploitable amount per time window
- **Vote/like race → Reputation manipulation**: Inflating votes/ratings at scale affects business decisions, search ranking, and trust
- **TOCTOU file read → Credential theft**: Symlink race to read config files, environment variables, or secrets
- **CI/CD race → Supply chain compromise**: GitHub Actions TOCTOU → code execution in trusted pipeline → artifact poisoning → downstream supply chain impact

## NEXT — Related Classes for Chaining

- **→ [06-business-logic.md](06-business-logic.md)**: Every business logic bug with a "once" constraint is a race condition candidate
- **→ [05-ato.md](05-ato.md)**: Race condition on MFA code validation → bypass one-time-use → ATO on MFA-protected accounts
- **→ [01-idor.md](01-idor.md)**: IDOR + race condition on ownership transfer = steal resources before the check catches up
