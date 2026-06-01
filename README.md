# Subdomain Takeover Scanner (evidence-scored)

A subdomain takeover scanner that aims to be **more accurate than fingerprint-only
tools** (e.g. Subzy) by combining multiple signals into a weighted evidence score
instead of flagging a takeover on a single error-page match.

A subdomain takeover happens when a DNS record (usually a `CNAME`) points to a
third-party service — GitHub Pages, Heroku, S3, Azure, Vercel, … — that no longer
hosts an active resource. An attacker who registers that resource can then serve
their own content from the victim's subdomain (e.g. `blog.victim.com`).

> ⚠️ **For authorized security testing and responsible-disclosure research only.**
> Only scan domains you own or have explicit written permission to test.

## How it works

Each subdomain runs through an 8-step pipeline. Steps add or subtract points; the
final score maps to a risk level. Subtracting points for evidence that the resource
still exists is what suppresses the false positives that plague fingerprint-only tools.

| Step | Check | Score |
|------|-------|-------|
| 1 | **DNS resolution** — resolve IP + follow the CNAME chain (skips if no resolution) | — |
| 2 | **Provider identification** — match the CNAME target against known providers | **+20** |
| 3 | **HTTP fetch** — retrieve body / headers / title (HTTPS, falling back to HTTP) | — |
| 4 | **Fingerprint match** — known service error strings (e.g. *"There isn't a GitHub Pages site here"*) | **+30** |
| 5 | **Response sanity** — `404`/`410` expected for a dangling resource (`+5`); `200` means content is served (`-10`) | +5 / −10 |
| 6 | **Provider verification** — provider-specific dangling / ownership checks | +30 dangling · −50 ownership-required · −80 resource-exists |
| 7 | **Claimability** — actively probe whether the resource is registrable (S3 bucket, GitHub user); others flagged for manual review | **+50** |
| 8 | **Classify** — map the total score to a risk level | — |

### Risk levels

| Score | Risk |
|-------|------|
| > 80  | HIGH |
| > 50  | MEDIUM |
| > 20  | LOW |
| ≤ 20  | NEGLIGIBLE |

Roughly 38 providers are covered, including GitHub Pages, Heroku, Shopify, AWS S3,
Azure, Vercel, Netlify, Fastly, Cloudfront, Zendesk, Ghost, Webflow, Squarespace,
and more.

## Installation

Requires **Python 3.7+**. The only dependency is optional but strongly recommended:

```bash
pip install -r requirements.txt   # installs dnspython
```

`dnspython` provides accurate CNAME-chain resolution, which the provider-identification
step depends on. Without it the scanner falls back to a limited standard-library lookup
and prints a warning.

## Usage

```bash
python takeover_scoring.py -i subs.txt -o results.json
```

The input file holds one subdomain per line; blank lines and lines starting with `#`
are ignored.

```
sub1.example.com
shop.example.com
# this line is a comment
```

### Options

| Flag | Description | Default |
|------|-------------|---------|
| `-i`, `--input` | Input file with subdomains (one per line) — **required** | — |
| `-o`, `--output` | Output JSON file | `results.json` |
| `-t`, `--threads` | Concurrent worker threads | `10` |
| `-v`, `--verbose` | Per-subdomain step-by-step output | off |
| `--min-risk` | Minimum risk level to include (`HIGH`/`MEDIUM`/`LOW`/`NEGLIGIBLE`) | `LOW` |

### Example

```bash
python takeover_scoring.py -i subs.txt -o results.json -t 20 --min-risk MEDIUM -v
```

## Output

Results are written to JSON and printed as a color-coded, score-sorted summary.
Each result records the evidence trail that produced its score, so findings can be
reviewed and triaged by hand:

```json
{
  "subdomain": "blog.example.com",
  "score": 135,
  "provider": "github_pages",
  "http_status": 404,
  "dns": { "ip": null, "cname": "octocat.github.io", "cname_chain": ["octocat.github.io"] },
  "fingerprint": { "provider": "github_pages", "matched_field": "body", "pattern": "There isn't a GitHub Pages site here" },
  "provider_check": { "dangling": true, "ownership_required": false, "resource_exists": false },
  "resource_name": "octocat",
  "claimability": { "claimable": true, "method": "Register GitHub account + Pages", "notes": "GitHub user 'octocat' does not exist" },
  "risk": "HIGH",
  "evidence": [
    "Provider identified: github_pages (+20)",
    "Fingerprint match: 'There isn't a GitHub Pages site here' in body (+30)",
    "HTTP 404 (expected error page) (+5)",
    "Provider check: resource dangling (+30)",
    "Claimability confirmed: Register GitHub account + Pages (+50)"
  ]
}
```

## Notes & limitations

- **Claimability** is automatically probed for S3 and GitHub Pages. Other providers are
  flagged `[MANUAL CHECK REQUIRED]` because confirming availability requires
  authenticated, provider-specific API calls — always verify a finding by hand before
  acting on it.
- A high score is a strong *lead*, not proof. Confirm ownership of the dangling resource
  before reporting.
- Status: work in progress — fingerprints and provider rules are added over time.

## Legal

This tool is intended for authorized security assessments, bug-bounty programs with
appropriate scope, and educational research. You are responsible for ensuring you have
permission to test any target. The authors assume no liability for misuse.
