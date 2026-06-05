# 📚 Wordlist Reference: orwagodfather

The **orwagodfather** GitHub repository is a curated collection of high‑quality wordlists for various fuzzing scenarios, including:

- **Subdomain enumeration** (e.g., `subdomains.txt`)
- **Directory brute‑forcing** (e.g., `common_dirs.txt`)
- **Parameter discovery** (e.g., `param_list.txt`)
- **Password & credential lists** (e.g., `rockyou.txt` subset)
- **Custom payload collections** for XSS, SQLi, SSRF, etc.

## How to use with Super Saiyan v2

### Enhanced Mode
- Clone the repo locally:
  ```bash
  git clone https://github.com/orwagodfather/orwagodfather.git
  ```
- Point the built‑in `ffuf`/`dirsearch` wrappers to the appropriate list:
  ```bash
  ./scripts/fuzz_subdomains.sh -w orwagodfather/subdomains.txt -t target.com
  ```
- Combine with the skill’s **mind‑training** triggers for smarter targeting (e.g., run subdomain fuzzing before IDOR checks).

### Advanced Mode
- Use the **parameter wordlist** together with the skill’s GraphQL/REST modules to automatically discover hidden endpoints:
  ```bash
  ./scripts/fuzz_params.sh -w orwagodfather/param_list.txt -u https://target.com/api
  ```
- Leverage the **payload collections** for XSS/SSRF to feed directly into the skill’s payload generator:
  ```bash
  ./scripts/run_payloads.sh -p orwagodfather/xss_payloads.txt -t https://vuln-site.com
  ```
- Integrate with the **CI/CD** pipeline (GitHub Actions) to run nightly scans using these wordlists, ensuring your bug‑bounty engagements stay up‑to‑date.

## Tips for Best Results
- Keep the wordlists updated (`git pull` regularly).
- Trim lists to keep scans fast (e.g., use `head -n 5000` for large lists).
- Combine multiple lists with `cat list1.txt list2.txt > merged.txt` for broader coverage.
- Use the skill’s **frequency‑based scoring** to prioritize findings from high‑impact wordlists (e.g., subdomains targeting admin panels).

---
*This reference is part of the **Enhanced & Advanced** resources for the Super Saiyan v2 skill.*
