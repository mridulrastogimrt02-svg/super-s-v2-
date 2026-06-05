# 🏴‍☠️ Subdomain Takeover

A DNS record points to a service that no longer exists. The attacker claims that service and now controls content on the victim's subdomain.
Simple concept, devastating impact when chained with OAuth or cookie scoping. Pays $200–$5K standalone, but $5K–$20K when chained.

## Triggers — What to Look For

- **CNAME pointing to unclaimed cloud service**: DNS CNAME exists but the target service returns 404, "NoSuchBucket", "There isn't a GitHub Pages site here", or NXDOMAIN
- **DNS record exists but service is deprovisioned**: The cloud resource (S3 bucket, Heroku app, Azure website) was deleted but the DNS record was never cleaned up
- **404 or error pages with service-specific fingerprints**: Each cloud provider has a distinctive error page when the target doesn't exist — these are your takeover signals
- **Wildcard DNS or many subdomains**: Large organizations with hundreds of subdomains inevitably have orphaned records — more subdomains = higher probability
- **Recently expired or decommissioned services**: Mergers, migrations, sunset products — any organizational change that decommissions services without DNS cleanup
- **Third-party SaaS integrations**: Zendesk, Freshdesk, Shopify, HubSpot custom domains — when the subscription lapses, the DNS record remains

## Mind Training — Patterns from Real Bugs

1. **"CNAME to S3 — 'NoSuchBucket' means you can create that bucket and own the subdomain"**
   → `blog.target.com` CNAME → `target-blog.s3.amazonaws.com`. If S3 returns "NoSuchBucket", create `target-blog` bucket in your AWS account, upload `index.html`, and `blog.target.com` now serves your content. The most common takeover — S3 bucket names are globally unique and first-come-first-served.

2. **"GitHub Pages takeover — 'There isn't a GitHub Pages site here' is the signal"**
   → `docs.target.com` CNAME → `target.github.io`. If GitHub shows its 404 page, create a repo named `target.github.io` in your GitHub account, add a `CNAME` file with `docs.target.com`, enable Pages, and you control the subdomain. Requires the original GitHub org to not have that repo.

3. **"Heroku — 'No such app' error means the app name is available"**
   → `staging.target.com` CNAME → `target-staging.herokuapp.com`. Heroku returns "No such app" when the app is deleted. Run `heroku create target-staging` — if the name is available, you now control `staging.target.com`.

4. **"Subdomain takeover + OAuth redirect_uri = account takeover for the entire platform"**
   → Frans Rosén (2016), multiple programs, $5,000–$15,000: Took over a subdomain, then used it as an OAuth `redirect_uri` since many OAuth implementations allow any subdomain of the registered domain. Users clicking "Login with Google/GitHub" had their auth codes sent to the attacker-controlled subdomain. Subdomain takeover → OAuth redirect hijack → ATO.

5. **"Cookie scoping makes subdomain takeover dangerous — cookies set on .target.com are sent to evil.target.com"**
   → If the parent domain sets cookies with `Domain=.target.com`, every subdomain (including your taken-over one) receives those cookies. Host a page on the taken-over subdomain that exfiltrates cookies → session hijack for any user who visits or is redirected to the subdomain.

6. **"Azure — 'Resource not found' on *.azurewebsites.net or *.cloudapp.azure.com"**
   → `app.target.com` CNAME → `target-app.azurewebsites.net`. If Azure returns its 404, create an Azure Web App with that name. Azure also applies to Traffic Manager profiles, CDN endpoints, and Blob storage — each has different takeover mechanics.

7. **"Mass scanning with nuclei — the can-i-take-over-xyz project maintains fingerprints for 70+ services"**
   → Enumerate all subdomains (subfinder, amass, Chaos), resolve CNAMEs (dnsx), then check each CNAME target against the can-i-take-over-xyz fingerprint database. Nuclei has subdomain takeover templates that automate this entire pipeline. One scan across thousands of subdomains finds orphaned records in minutes.

8. **"CloudFront — distribution deleted but DNS still points to *.cloudfront.net"**
   → `cdn.target.com` CNAME → `d1234.cloudfront.net`. If the distribution is deleted, create a new CloudFront distribution with `cdn.target.com` as an alternate domain name. CloudFront allows any distribution to claim any domain as an alternate name if no existing distribution claims it.

9. **"Broken link hijacking — not DNS takeover, but expired domains in page content"**
   → EdOverflow (2017): Found links in application pages pointing to expired domains. Register the expired domain, host malicious content, and every user who clicks the link (or scripts loading from that domain) executes attacker-controlled code. Different from DNS takeover but same impact — third-party dependency exploitation.

10. **"Shopify custom domain takeover — remove the domain from your store and someone else claims it"**
    → `shop.target.com` configured as Shopify custom domain. If the Shopify store removes the custom domain but DNS persists, anyone with a Shopify store can add `shop.target.com` as their custom domain. Shopify verifies via DNS CNAME, which still points to Shopify.

11. **"Zendesk takeover — 'Help Center Closed' page is the fingerprint"**
    → `support.target.com` CNAME → `target.zendesk.com`. If Zendesk shows "Help Center Closed" or the account is deleted, register a new Zendesk account with the `target` subdomain. Now `support.target.com` shows your Zendesk instance — phishing under the victim's domain.

12. **"Netlify drop — unclaimed Netlify sites are available to any Netlify user"**
    → `preview.target.com` CNAME → `target-preview.netlify.app`. If the Netlify site doesn't exist, create it in your Netlify account and add the custom domain. Netlify's "Page Not Found" default page is the fingerprint. Deploy any HTML/JS to serve under the victim's subdomain.


## If You See X -> Test for Y Patterns

| If you see... | Test for... | Real report reference |
|:---|:---|:---|
| CNAME to `*.s3.amazonaws.com` returning 404 | Create S3 bucket with same name | Most common takeover |
| CNAME to `*.herokuapp.com` with "No such app" | Create Heroku app with that name | Multiple (2020-2024) |
| CNAME to `*.github.io` with 404 | Create GitHub Pages repo | Multiple programs |
| CNAME to `*.azurewebsites.net` with 404 | Create Azure Web App | Azure-specific |
| CNAME to `*.cloudfront.net` with error | Create CloudFront distribution | Multiple programs |
| CNAME to `*.zendesk.com` with "Help Center Closed" | Create Zendesk subdomain | Multiple programs |
| CNAME to `*.freshdesk.com` with error | Create Freshdesk account | Multiple programs |
| CNAME to `*.netlify.app` with "Page Not Found" | Claim Netlify site | Multiple programs |
| CNAME to `*.tumblr.com` with 404 | Claim Tumblr blog | Multiple programs |
| CNAME to `*.shopify.com` with no page | Create Shopify store | Multiple programs |
| A record pointing to IP with no service | Check if IP is a cloud load balancer | Multiple programs |

## Attack Flow: Subdomain Takeover -> OAuth Hijack -> ATO

```
Step 1: Find orphaned subdomain
nslookup blog.target.com -> CNAME blog.target.com.s3.amazonaws.com
curl -v http://blog.target.com -> 404 NoSuchBucket (Takeover confirmed!)

Step 2: Claim the bucket
aws s3 mb s3://blog.target.com.s3.amazonaws.com --region us-east-1
aws s3 website s3://blog.target.com.s3.amazonaws.com --index-document index.html
aws s3 sync ./my-site/ s3://blog.target.com.s3.amazonaws.com

Step 3: Now you control blog.target.com
Set up OAuth redirect page:
/index.html -> <script>location.href='https://target.com/login/oauth?code='+url_fragment</script>

Step 4: Register blog.target.com as OAuth redirect URI
If OAuth allows any subdomain of target.com, users who "Login with Google"
are redirected to blog.target.com with the auth code -> attacker steals it
-> Full account takeover for anyone using OAuth login
```

## Scanning Pipeline (Automated)

```bash
# Step 1: Enumerate subdomains
subfinder -d target.com -silent | tee subs.txt

# Step 2: Resolve CNAMEs
dnsx -l subs.txt -cname -o cnames.txt

# Step 3: Check for takeover fingerprints
nuclei -l subs.txt -t takeovers/ -o takeovers.txt

# Step 4: Manual verification
# Check each finding against can-i-take-over-xyz fingerprint database
```

## Validation Checklist

- [ ] **DNS record confirmed**: CNAME (or A record) points to a service endpoint that returns error/404/NXDOMAIN
- [ ] **Service claimable**: Verified that the target service name/identifier is available for registration by a new account
- [ ] **Takeover successful**: Created the service, configured the domain, and confirmed content is served at the victim's subdomain
- [ ] **Content controlled**: Your custom HTML/content is visible when visiting the subdomain in a browser
- [ ] **Impact documented**: Explained cookie scoping, OAuth redirect abuse, or phishing implications — not just "I control a subdomain"

## Escalation Paths

- **Takeover → OAuth redirect hijack → ATO**: Use the controlled subdomain as OAuth `redirect_uri` — steal authorization codes for any user who initiates the OAuth flow
- **Takeover → Cookie theft**: If parent domain cookies are scoped to `.target.com`, exfiltrate session cookies from any visitor to the taken-over subdomain
- **Takeover → Phishing under trusted domain**: Host convincing phishing pages on `support.target.com` or `login.target.com` — users trust the legitimate domain name
- **Takeover → Supply chain attack**: If the taken-over subdomain previously hosted JavaScript loaded by other pages (`cdn.target.com/app.js`), your JS executes on every page that includes it
- **Takeover → Email security bypass**: SPF/DKIM/DMARC may authorize the subdomain for sending email — send phishing emails from `noreply@takeover.target.com`

## NEXT — Related Classes for Chaining

- **→ [07-oauth.md](07-oauth.md)**: Subdomain takeover's highest-value chain — use the controlled subdomain as OAuth redirect_uri for account takeover
- **→ [03-xss.md](03-xss.md)**: Content on a taken-over subdomain with parent-domain cookie access is equivalent to stored XSS
- **→ [05-ssrf.md](05-ssrf.md)**: If internal services trust requests from `*.target.com`, a taken-over subdomain can make trusted internal requests
