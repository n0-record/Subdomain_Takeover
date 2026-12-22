#!/usr/bin/env python3
"""
Subdomain Takeover Scanner
--------------------------
A more accurate alternative to fingerprint-only tools like Subzy.
Uses a weighted evidence scoring system:
  DNS resolution → Provider identification → Fingerprint confidence
  → Provider-specific verification → Claimability check → Risk score

Author: Generated for responsible disclosure research
Usage:  python3 takeover_scoring.py -i subs.txt -o results.json
"""

import argparse
import json
import socket
import ssl
import sys
import time
import random
import re
import urllib.request
import urllib.error
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Optional

# dnspython gives accurate CNAME-chain resolution, which the entire
# provider-identification step depends on. It is optional: when it is not
# installed we fall back to a more limited stdlib socket lookup.
try:
    import dns.resolver
    import dns.exception
    _HAS_DNSPYTHON = True
except ImportError:
    _HAS_DNSPYTHON = False


# ─────────────────────────────────────────────────────────────────────────────
# DATA STRUCTURES
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class DNSResult:
    exists: bool
    cname: Optional[str] = None
    ip: Optional[str] = None
    raw_cname_chain: list = field(default_factory=list)


@dataclass
class HTTPResponse:
    status: int = 0
    body: str = ""
    headers: dict = field(default_factory=dict)
    title: str = ""
    error: Optional[str] = None


@dataclass
class ProviderResult:
    dangling: bool = False
    ownership_required: bool = False
    resource_exists: bool = False
    notes: str = ""


@dataclass
class ClaimResult:
    claimable: bool = False
    method: str = ""
    notes: str = ""


# ─────────────────────────────────────────────────────────────────────────────
# FINGERPRINT DATABASE
# Maps provider name → list of (field, pattern) tuples
# field: "body" | "title" | "header:<name>"
# ─────────────────────────────────────────────────────────────────────────────

FINGERPRINTS = {
    "github_pages": [
        ("body", "There isn't a GitHub Pages site here"),
        ("body", "For root URLs (like http://example.com/) you must provide an index.html file"),
    ],
    "heroku": [
        ("body", "No such app"),
        ("body", "herokucdn.com/error-pages/no-such-app.html"),
        ("title", "No Such App"),
    ],
    "shopify": [
        ("body", "Sorry, this shop is currently unavailable"),
        ("body", "Only one step away from your own online store"),
    ],
    "fastly": [
        ("body", "Fastly error: unknown domain"),
        ("body", "Please check that this domain has been added to a service"),
    ],
    "ghost": [
        ("body", "The thing you were looking for is no longer here"),
        ("body", "Failed to load resource"),
    ],
    "cargo": [
        ("body", "Cargo site does not exist"),
        ("body", "There's nothing here, yet"),
    ],
    "s3": [
        ("body", "NoSuchBucket"),
        ("body", "The specified bucket does not exist"),
        ("body", "BucketNotFound"),
    ],
    "azure": [
        ("body", "404 Web Site not found"),
        ("body", "Microsoft Azure App Service"),
        ("body", "This Azure website has been stopped"),
    ],
    "wordpress_com": [
        ("body", "Do you want to register"),
        ("body", "doesn't exist"),
    ],
    "zendesk": [
        ("body", "Help Center Closed"),
        ("body", "This help center no longer exists"),
    ],
    "tumblr": [
        ("body", "Whatever you were looking for doesn't currently exist at this address"),
    ],
    "bitbucket": [
        ("body", "Repository not found"),
    ],
    "unbounce": [
        ("body", "The requested URL was not found on this server"),
        ("body", "Sorry, but we can't find that page"),
    ],
    "tilda": [
        ("body", "Please renew your Tilda subscription"),
    ],
    "smartjobboard": [
        ("body", "This job board website is either expired or its domain name is invalid"),
    ],
    "strikingly": [
        ("body", "But if you're looking to build your own website"),
    ],
    "surge": [
        ("body", "project not found"),
    ],
    "vercel": [
        ("body", "The deployment could not be found"),
        ("body", "DEPLOYMENT_NOT_FOUND"),
    ],
    "netlify": [
        ("body", "Not Found - Request ID"),
    ],
    "render": [
        ("body", "Service not found"),
    ],
    "launchrock": [
        ("body", "It looks like you may have taken a wrong turn somewhere"),
    ],
    "webflow": [
        ("body", "The page you are looking for doesn't exist or has been moved"),
        ("body", "design.webflow.com"),
    ],
    "feedpress": [
        ("body", "The feed has not been found"),
    ],
    "helpjuice": [
        ("body", "We could not find what you're looking for"),
    ],
    "helpscout": [
        ("body", "No settings were found for this company"),
    ],
    "intercom": [
        ("body", "This page is reserved for artistic dogs"),
    ],
    "pingdom": [
        ("body", "Sorry, couldn't find the status page"),
    ],
    "statuspage": [
        ("body", "You are being redirected"),
    ],
    "cloudfront": [
        ("body", "Bad request"),
        ("header:x-cache", "Error from cloudfront"),
    ],
    "kinsta": [
        ("body", "No Site For Domain"),
    ],
    "squarespace": [
        ("body", "DOMAIN NOT CLAIMED"),
        ("body", "This domain is not claimed"),
    ],
    "wordpress_vip": [
        ("body", "Do you want to register"),
    ],
    "agile_crm": [
        ("body", "Sorry, this page is no longer available"),
    ],
    "campaign_monitor": [
        ("body", "Double check the URL or"),
    ],
    "hubspot": [
        ("body", "does not exist"),
    ],
    "readme_io": [
        ("body", "Project doesnt exist... yet"),
    ],
    "acquia": [
        ("body", "The site you are looking for could not be found"),
    ],
}


# ─────────────────────────────────────────────────────────────────────────────
# CNAME → PROVIDER MAPPING
# ─────────────────────────────────────────────────────────────────────────────

# Keys are DNS suffixes: "github.io" matches "user.github.io" but not
# "github.io.evil.com". S3 is matched by _S3_CNAME_RE below instead, because a
# bare "amazonaws.com" would also catch ELB, EC2, API Gateway, etc.
CNAME_PROVIDERS = {
    "github.io":             "github_pages",
    "github.com":            "github_pages",
    "herokuapp.com":         "heroku",
    "herokussl.com":         "heroku",
    "herokudns.com":         "heroku",
    "heroku.com":            "heroku",
    "myshopify.com":         "shopify",
    "myshopify.io":          "shopify",
    "fastly.net":            "fastly",
    "cargo.site":            "cargo",
    "cargocollective.com":   "cargo",
    "azurewebsites.net":     "azure",
    "cloudapp.net":          "azure",
    "trafficmanager.net":    "azure",
    "wordpress.com":         "wordpress_com",
    "zendesk.com":           "zendesk",
    "tumblr.com":            "tumblr",
    "bitbucket.io":          "bitbucket",
    "unbounce.com":          "unbounce",
    "unbouncepages.com":     "unbounce",
    "tilda.ws":              "tilda",
    "tildacdn.com":          "tilda",
    "smartjobboard.com":     "smartjobboard",
    "strikingly.com":        "strikingly",
    "surge.sh":              "surge",
    "vercel.app":            "vercel",
    "now.sh":                "vercel",
    "netlify.app":           "netlify",
    "netlify.com":           "netlify",
    "onrender.com":          "render",
    "launchrock.com":        "launchrock",
    "webflow.io":            "webflow",
    "webflow.com":           "webflow",
    "ghost.io":              "ghost",
    "feedpress.me":          "feedpress",
    "helpjuice.com":         "helpjuice",
    "helpscoutsites.com":    "helpscout",
    "custom.intercom.help":  "intercom",
    "stats.pingdom.com":     "pingdom",
    "statuspage.io":         "statuspage",
    "cloudfront.net":        "cloudfront",
    "kinsta.cloud":          "kinsta",
    "squarespace.com":       "squarespace",
    "agilecrm.com":          "agile_crm",
    "createsend.com":        "campaign_monitor",
    "hs-sites.com":          "hubspot",
    "hubspot.com":           "hubspot",
    "readme.io":             "readme_io",
    "acquia-sites.com":      "acquia",
}

# S3 endpoints: bucket.s3.amazonaws.com, bucket.s3.us-east-1.amazonaws.com,
# bucket.s3-website-us-east-1.amazonaws.com, bucket.s3-website.eu-west-1.amazonaws.com, ...
_S3_CNAME_RE = re.compile(r"(^|\.)s3([.-][a-z0-9-]+)*\.amazonaws\.com(\.cn)?$")


# ─────────────────────────────────────────────────────────────────────────────
# PROVIDER RULES
# ownership_required=True means the service needs verification; 
# a match alone isn't enough (e.g. CloudFront needs distribution ownership).
# ─────────────────────────────────────────────────────────────────────────────

PROVIDER_RULES = {
    "github_pages":   {"ownership_required": False},
    "heroku":         {"ownership_required": False},
    "shopify":        {"ownership_required": False},
    "fastly":         {"ownership_required": True},   # needs service config
    "ghost":          {"ownership_required": False},
    "cargo":          {"ownership_required": False},
    "s3":             {"ownership_required": False},
    "azure":          {"ownership_required": False},
    "wordpress_com":  {"ownership_required": False},
    "zendesk":        {"ownership_required": False},
    "tumblr":         {"ownership_required": False},
    "bitbucket":      {"ownership_required": False},
    "unbounce":       {"ownership_required": False},
    "tilda":          {"ownership_required": False},
    "surge":          {"ownership_required": False},
    "vercel":         {"ownership_required": False},
    "netlify":        {"ownership_required": False},
    "render":         {"ownership_required": False},
    "webflow":        {"ownership_required": False},
    "cloudfront":     {"ownership_required": True},   # needs AWS distribution
    "hubspot":        {"ownership_required": False},
    "readme_io":      {"ownership_required": False},
    "kinsta":         {"ownership_required": False},
    "squarespace":    {"ownership_required": False},
    "statuspage":     {"ownership_required": False},
    "pingdom":        {"ownership_required": False},
    "intercom":       {"ownership_required": False},
}


# ─────────────────────────────────────────────────────────────────────────────
# STEP 1: DNS RESOLUTION
# ─────────────────────────────────────────────────────────────────────────────

def resolve_dns(subdomain: str) -> DNSResult:
    """Resolve DNS for a subdomain, following the CNAME chain.

    Provider identification depends entirely on the CNAME target, so accurate
    resolution matters. Uses dnspython when available; otherwise falls back to
    a limited stdlib lookup that uses the getaddrinfo canonical name.
    """
    if _HAS_DNSPYTHON:
        return _resolve_dns_dnspython(subdomain)
    return _resolve_dns_socket(subdomain)


def _resolve_dns_dnspython(subdomain: str) -> DNSResult:
    resolver = dns.resolver.Resolver()
    resolver.timeout = 5.0
    resolver.lifetime = 5.0

    # Follow the CNAME chain to its end, guarding against loops.
    cname_chain = []
    final_cname = None
    name = subdomain
    seen = set()
    while name not in seen:
        seen.add(name)
        try:
            answer = resolver.resolve(name, "CNAME")
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            break
        except dns.exception.DNSException:
            break
        target = str(answer[0].target).rstrip(".")
        cname_chain.append(target)
        final_cname = target
        name = target

    # Resolve the A record (dnspython follows the CNAME chain automatically).
    ip = None
    try:
        a_answer = resolver.resolve(subdomain, "A")
        if a_answer:
            ip = a_answer[0].address
    except dns.exception.DNSException:
        ip = None

    # A dangling CNAME (CNAME present, target unregistered → no A record) is
    # exactly the takeover case, so the name still "exists" if either resolves.
    exists = bool(ip) or final_cname is not None
    if not exists:
        return DNSResult(exists=False)

    return DNSResult(
        exists=True,
        cname=final_cname,
        ip=ip,
        raw_cname_chain=cname_chain,
    )


def _resolve_dns_socket(subdomain: str) -> DNSResult:
    """Stdlib fallback. Cannot expose the full CNAME chain, but the
    getaddrinfo canonical name (AI_CANONNAME) is the end of the chain, which
    is far more reliable than socket.getfqdn (a reverse-DNS lookup)."""
    try:
        infos = socket.getaddrinfo(
            subdomain, None, proto=socket.IPPROTO_TCP, flags=socket.AI_CANONNAME
        )
        if not infos:
            return DNSResult(exists=False)
        ip = infos[0][4][0]
        canon = infos[0][3] or ""
        canon = canon.rstrip(".")
        cname = canon if canon and canon.lower() != subdomain.lower() else None
        chain = [cname] if cname else []
        return DNSResult(exists=True, ip=ip, cname=cname, raw_cname_chain=chain)
    except (socket.gaierror, socket.herror, OSError):
        return DNSResult(exists=False)


# ─────────────────────────────────────────────────────────────────────────────
# STEP 2: PROVIDER IDENTIFICATION
# ─────────────────────────────────────────────────────────────────────────────

def _match_provider(host: str) -> Optional[str]:
    """Map one hostname to a provider by DNS suffix (longest suffix wins)."""
    host = host.lower().rstrip(".")
    if _S3_CNAME_RE.search(host):
        return "s3"
    best = None
    for suffix, provider in CNAME_PROVIDERS.items():
        if host == suffix or host.endswith("." + suffix):
            if best is None or len(suffix) > len(best[0]):
                best = (suffix, provider)
    return best[1] if best else None


def identify_provider(dns_result: DNSResult) -> Optional[tuple]:
    """Return (provider, matching_cname) for the first CNAME hop that belongs
    to a known provider, or None.

    The whole chain is walked, not just its last hop: providers often CNAME
    onward to internal infrastructure (bucket.s3.amazonaws.com ->
    s3-1-w.amazonaws.com, app.azurewebsites.net -> waws-prod-....cloudapp.net),
    and only the first hop carries the resource name (bucket, app, user).
    """
    chain = dns_result.raw_cname_chain or ([dns_result.cname] if dns_result.cname else [])
    for name in chain:
        provider = _match_provider(name)
        if provider:
            return provider, name
    return None


# ─────────────────────────────────────────────────────────────────────────────
# STEP 3: HTTP FETCH
# ─────────────────────────────────────────────────────────────────────────────

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/17.4.1 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
]


# A dangling custom domain almost never has a valid certificate for its own
# name (GitHub/Heroku/Azure serve their wildcard cert), so a verifying fetch
# fails before the error page -- the fingerprint -- can be read. We only read
# the page to fingerprint it, so certificate checks are off for this fetch.
_FETCH_SSL_CTX = ssl.create_default_context()
_FETCH_SSL_CTX.check_hostname = False
_FETCH_SSL_CTX.verify_mode = ssl.CERT_NONE


def _extract_title(body: str) -> str:
    m = re.search(r"<title[^>]*>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
    return m.group(1).strip() if m else ""


def fetch_http(subdomain: str, timeout: int = 10) -> HTTPResponse:
    """Attempt HTTPS then HTTP, return HTTPResponse."""
    ua = random.choice(USER_AGENTS)
    headers = {
        "User-Agent": ua,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.5",
        "Connection": "close",
    }

    last_error = None
    for scheme in ("https", "http"):
        url = f"{scheme}://{subdomain}"
        req = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=_FETCH_SSL_CTX) as resp:
                body_bytes = resp.read(1024 * 512)   # max 512 KB
                body = body_bytes.decode("utf-8", errors="replace")
                resp_headers = dict(resp.headers)
                return HTTPResponse(
                    status=resp.status,
                    body=body,
                    headers={k.lower(): v for k, v in resp_headers.items()},
                    title=_extract_title(body),
                )
        except urllib.error.HTTPError as e:
            # An HTTP error response (404/410/…) is still a valid response and
            # carries the very fingerprint we care about, so return it.
            body = ""
            try:
                body = e.read(1024 * 256).decode("utf-8", errors="replace")
            except Exception:
                pass
            return HTTPResponse(
                status=e.code,
                body=body,
                headers={k.lower(): v for k, v in dict(e.headers).items()},
                title=_extract_title(body),
            )
        except urllib.error.URLError as e:
            # Connection-level failure (refused, TLS, timeout): try the next
            # scheme before giving up.
            last_error = str(e.reason)
            continue
        except Exception as e:
            last_error = str(e)
            continue

    return HTTPResponse(status=0, error=last_error or "All schemes failed")


# ─────────────────────────────────────────────────────────────────────────────
# STEP 4: FINGERPRINT MATCHING
# ─────────────────────────────────────────────────────────────────────────────

def match_fingerprint(response: HTTPResponse, provider: str) -> Optional[dict]:
    """Return the matched pattern for *provider*'s fingerprints, or None.

    Only the provider identified from the CNAME is checked. Checking every
    provider let generic strings from unrelated services ("does not exist",
    "Bad request", ...) award +30 to any page that happened to contain them.
    """
    body_lower = response.body.lower()
    title_lower = response.title.lower()

    for (field, pattern) in FINGERPRINTS.get(provider, []):
        pattern_lower = pattern.lower()
        if not pattern_lower:
            continue
        if field == "body" and pattern_lower in body_lower:
            return {"provider": provider, "matched_field": "body", "pattern": pattern}
        elif field == "title" and pattern_lower in title_lower:
            return {"provider": provider, "matched_field": "title", "pattern": pattern}
        elif field.startswith("header:"):
            hname = field.split(":", 1)[1]
            hval = response.headers.get(hname, "").lower()
            if pattern_lower in hval:
                return {"provider": provider, "matched_field": field, "pattern": pattern}

    return None


# ─────────────────────────────────────────────────────────────────────────────
# STEP 5 + 6: PROVIDER-SPECIFIC VERIFICATION
# ─────────────────────────────────────────────────────────────────────────────

def provider_verify(provider: str, dns: DNSResult, response: HTTPResponse) -> ProviderResult:
    """Run provider-specific checks beyond fingerprinting."""
    rules = PROVIDER_RULES.get(provider, {})
    result = ProviderResult()

    if rules.get("ownership_required"):
        result.ownership_required = True

    # --- GitHub Pages ---
    if provider == "github_pages":
        if "there isn't a github pages site here" in response.body.lower():
            result.dangling = True
        # If returns a real 200, resource exists
        if response.status == 200 and "there isn't a github pages site here" not in response.body.lower():
            result.resource_exists = True

    # --- Heroku ---
    elif provider == "heroku":
        if "no such app" in response.body.lower():
            result.dangling = True
        if response.status == 200:
            result.resource_exists = True

    # --- Shopify ---
    elif provider == "shopify":
        if "unavailable" in response.body.lower() or response.status == 404:
            result.dangling = True
        if response.status == 200:
            result.resource_exists = True

    # --- AWS S3 ---
    elif provider == "s3":
        if "nosuchbucket" in response.body.lower() or "bucketnotfound" in response.body.lower():
            result.dangling = True
        elif response.status == 200:
            result.resource_exists = True

    # --- Azure ---
    elif provider == "azure":
        if "404 web site not found" in response.body.lower():
            result.dangling = True
        if response.status == 200:
            result.resource_exists = True

    # --- CloudFront (ownership required = high FP risk) ---
    elif provider == "cloudfront":
        result.ownership_required = True
        if response.status in (400, 403):
            result.dangling = False   # likely misconfigured, not dangling

    # --- Cargo ---
    elif provider == "cargo":
        if "cargo site does not exist" in response.body.lower():
            result.dangling = True
        if response.status == 200:
            result.resource_exists = True

    # --- Vercel ---
    elif provider == "vercel":
        if "deployment_not_found" in response.body.lower() or response.status == 404:
            result.dangling = True
        if response.status == 200:
            result.resource_exists = True

    # --- Netlify ---
    elif provider == "netlify":
        if response.status == 404:
            result.dangling = True
        if response.status == 200:
            result.resource_exists = True

    # --- Zendesk ---
    elif provider == "zendesk":
        if "help center closed" in response.body.lower() or "no longer exists" in response.body.lower():
            result.dangling = True
        if response.status == 200:
            result.resource_exists = True

    # --- Fastly ---
    elif provider == "fastly":
        result.ownership_required = True
        if "unknown domain" in response.body.lower():
            result.dangling = True

    # --- Generic fallback ---
    else:
        if response.status in (404, 410):
            result.dangling = True
        elif response.status == 200:
            result.resource_exists = True

    return result


# ─────────────────────────────────────────────────────────────────────────────
# STEP 7: CLAIMABILITY CHECK
# (Lightweight: checks known public registration endpoints / naming patterns)
# Note: actual API calls are provider-specific; we flag for manual verification
# for most providers because automated claiming checks require auth tokens.
# ─────────────────────────────────────────────────────────────────────────────

def extract_resource_name(provider_cname: Optional[str], provider: str) -> Optional[str]:
    """Try to extract the resource identifier (bucket, app name, etc.) from the
    CNAME hop that matched the provider (see identify_provider)."""
    if not provider_cname:
        return None

    cname = provider_cname.lower().rstrip(".")

    if provider == "s3":
        # bucket-name.s3.amazonaws.com or bucket-name.s3-website-region.amazonaws.com
        m = re.match(r"^([a-z0-9._-]+)\.s3[\.-]", cname)
        return m.group(1) if m else None

    if provider == "github_pages":
        # user.github.io or org.github.io
        m = re.match(r"^([a-z0-9_-]+)\.github\.io", cname)
        return m.group(1) if m else None

    if provider == "heroku":
        # appname.herokuapp.com / appname.herokussl.com / xxx.herokudns.com
        m = re.match(r"^([a-z0-9_-]+)\.heroku(?:app|ssl|dns)\.", cname)
        return m.group(1) if m else None

    if provider == "cargo":
        # mysite.cargo.site
        m = re.match(r"^([a-z0-9_-]+)\.cargo\.site", cname)
        return m.group(1) if m else None

    if provider == "azure":
        # appname.azurewebsites.net
        m = re.match(r"^([a-z0-9_-]+)\.azurewebsites\.net", cname)
        return m.group(1) if m else None

    return cname.split(".")[0]   # best-effort first label


def test_claimability(provider: str, resource_name: Optional[str]) -> ClaimResult:
    """
    Heuristic claimability check.
    For providers where we can do a public availability check (S3, GitHub),
    we make a lightweight probe. For others we flag for manual review.
    """
    if not resource_name:
        return ClaimResult(claimable=False, notes="Could not determine resource name")

    # --- S3: check if bucket name is available via HEAD ---
    if provider == "s3":
        # Bucket names with dots break TLS on the virtual-hosted URL (the
        # *.s3.amazonaws.com wildcard covers one label only), so use path style.
        if "." in resource_name:
            url = f"https://s3.amazonaws.com/{resource_name}"
        else:
            url = f"https://{resource_name}.s3.amazonaws.com/"
        try:
            req = urllib.request.Request(url, method="HEAD",
                                         headers={"User-Agent": random.choice(USER_AGENTS)})
            with urllib.request.urlopen(req, timeout=8) as resp:
                if resp.status == 200:
                    return ClaimResult(claimable=False, notes="Bucket exists and is public")
        except urllib.error.HTTPError as e:
            if e.code == 403:
                # Bucket exists but is private
                return ClaimResult(claimable=False, notes="Bucket exists (private/403)")
            if e.code in (301, 307, 400):
                # S3 answers a bucket in another region with a redirect: it exists.
                return ClaimResult(claimable=False, notes=f"Bucket exists (HTTP {e.code}, other region)")
            if e.code == 404:
                return ClaimResult(claimable=True, method="Register S3 bucket",
                                   notes=f"Bucket '{resource_name}' appears unclaimed")
        except Exception:
            pass
        return ClaimResult(claimable=False, notes="S3 claimability check inconclusive")

    # --- GitHub Pages: check if username/org exists ---
    if provider == "github_pages":
        url = f"https://api.github.com/users/{resource_name}"
        try:
            req = urllib.request.Request(url,
                                         headers={"User-Agent": random.choice(USER_AGENTS),
                                                  "Accept": "application/vnd.github+json"})
            with urllib.request.urlopen(req, timeout=8) as resp:
                if resp.status == 200:
                    return ClaimResult(claimable=False, notes="GitHub user/org exists")
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return ClaimResult(claimable=True, method="Register GitHub account + Pages",
                                   notes=f"GitHub user '{resource_name}' does not exist")
        except Exception:
            pass
        return ClaimResult(claimable=False, notes="GitHub claimability check inconclusive")

    # --- For all other providers: flag for manual verification ---
    manual_providers = {
        "heroku":        "Check if app name is available on dashboard.heroku.com",
        "cargo":         "Check if site name is available on cargo.site",
        "azure":         "Check Azure Portal for app name availability",
        "netlify":       "Check Netlify dashboard for site name",
        "vercel":        "Check Vercel dashboard for project name",
        "shopify":       "Check Shopify partner portal",
        "zendesk":       "Check Zendesk for subdomain availability",
        "ghost":         "Check Ghost.io for subdomain availability",
        "webflow":       "Check Webflow dashboard",
        "surge":         "Check if domain is claimed on surge.sh CLI",
        "tumblr":        "Check Tumblr blog name availability",
        "wordpress_com": "Check WordPress.com blog name availability",
    }

    note = manual_providers.get(provider, "Manual verification required")
    return ClaimResult(
        claimable=False,  # we don't know for sure without auth
        method="manual",
        notes=f"[MANUAL CHECK REQUIRED] {note} for resource: '{resource_name}'"
    )


# ─────────────────────────────────────────────────────────────────────────────
# STEP 8: SCORING + CLASSIFICATION
# ─────────────────────────────────────────────────────────────────────────────

def score_and_classify(candidate: dict) -> dict:
    score = candidate.get("score", 0)
    if score > 80:
        candidate["risk"] = "HIGH"
    elif score > 50:
        candidate["risk"] = "MEDIUM"
    elif score > 20:
        candidate["risk"] = "LOW"
    else:
        candidate["risk"] = "NEGLIGIBLE"
    return candidate


# ─────────────────────────────────────────────────────────────────────────────
# MAIN SCAN FUNCTION
# ─────────────────────────────────────────────────────────────────────────────

def scan_subdomain(subdomain: str, verbose: bool = False) -> Optional[dict]:
    subdomain = subdomain.strip().lower()
    if not subdomain:
        return None

    candidate = {
        "subdomain": subdomain,
        "score": 0,
        "evidence": [],
    }

    def log(msg):
        if verbose:
            print(f"  [{subdomain}] {msg}")

    # ── STEP 1: DNS ──────────────────────────────────────────────────────────
    dns = resolve_dns(subdomain)
    if not dns.exists:
        log("DNS: no resolution → skip")
        return None
    candidate["dns"] = {
        "ip": dns.ip,
        "cname": dns.cname,
        "cname_chain": dns.raw_cname_chain,
    }
    log(f"DNS: ip={dns.ip}, cname={dns.cname}")

    # ── STEP 2: PROVIDER ─────────────────────────────────────────────────────
    match = identify_provider(dns)
    if not match:
        log("Provider: unknown → skip (no CNAME match)")
        return None
    provider, provider_cname = match

    candidate["provider"] = provider
    candidate["provider_cname"] = provider_cname
    candidate["score"] += 20
    candidate["evidence"].append(f"Provider identified: {provider} (+20)")
    log(f"Provider: {provider}")

    # ── STEP 3: HTTP FETCH ───────────────────────────────────────────────────
    response = fetch_http(subdomain)
    candidate["http_status"] = response.status
    log(f"HTTP: status={response.status}")

    if response.error and response.status == 0:
        candidate["evidence"].append(f"HTTP fetch failed: {response.error}")
        # Don't skip — a connection refusal with known provider is still interesting

    # ── STEP 4: FINGERPRINT ──────────────────────────────────────────────────
    fingerprint = match_fingerprint(response, provider)
    if fingerprint:
        candidate["score"] += 30
        candidate["fingerprint"] = fingerprint
        candidate["evidence"].append(
            f"Fingerprint match: '{fingerprint['pattern']}' in {fingerprint['matched_field']} (+30)"
        )
        log(f"Fingerprint: {fingerprint}")

    # ── STEP 5: RESPONSE SANITY ──────────────────────────────────────────────
    if response.status in (404, 410):
        candidate["score"] += 5
        candidate["evidence"].append(f"HTTP {response.status} (expected error page) (+5)")
    elif response.status == 200:
        candidate["score"] -= 10
        candidate["evidence"].append("HTTP 200 (content served) (-10)")

    # ── STEP 6: PROVIDER-SPECIFIC VERIFICATION ───────────────────────────────
    pv = provider_verify(provider, dns, response)
    candidate["provider_check"] = {
        "dangling": pv.dangling,
        "ownership_required": pv.ownership_required,
        "resource_exists": pv.resource_exists,
        "notes": pv.notes,
    }

    if pv.dangling:
        candidate["score"] += 30
        candidate["evidence"].append("Provider check: resource dangling (+30)")
    if pv.ownership_required:
        candidate["score"] -= 50
        candidate["evidence"].append("Provider requires ownership verification (-50)")
    if pv.resource_exists:
        candidate["score"] -= 80
        candidate["evidence"].append("Provider check: resource still exists (-80)")

    log(f"Provider check: dangling={pv.dangling}, ownership_req={pv.ownership_required}, exists={pv.resource_exists}")

    # ── STEP 7: CLAIMABILITY ─────────────────────────────────────────────────
    resource_name = extract_resource_name(provider_cname, provider)
    claim = test_claimability(provider, resource_name)
    candidate["resource_name"] = resource_name
    candidate["claimability"] = {
        "claimable": claim.claimable,
        "method": claim.method,
        "notes": claim.notes,
    }

    if claim.claimable:
        candidate["score"] += 50
        candidate["claimable"] = True
        candidate["evidence"].append(f"Claimability confirmed: {claim.method} (+50)")
    else:
        candidate["evidence"].append(f"Claimability: {claim.notes}")

    log(f"Claimability: {claim.claimable} ({claim.notes})")

    # ── STEP 8: CLASSIFY ─────────────────────────────────────────────────────
    candidate = score_and_classify(candidate)
    log(f"Final score={candidate['score']} risk={candidate['risk']}")

    return candidate


# ─────────────────────────────────────────────────────────────────────────────
# CLI ENTRY POINT
# ─────────────────────────────────────────────────────────────────────────────

def normalize_host(line: str) -> Optional[str]:
    """Turn one input line into a bare hostname, or None to skip it.

    Accepts plain hosts and the URL-style lines other tools emit
    ("https://shop.example.com:8443/path", "https://x.example.com [200]").
    """
    s = line.strip()
    if not s or s.startswith("#"):
        return None
    s = s.split()[0]                                   # drop trailing "[200]" etc.
    s = re.sub(r"^[a-z][a-z0-9+.-]*://", "", s, flags=re.IGNORECASE)
    s = re.split(r"[/?#]", s, maxsplit=1)[0]           # path / query / fragment
    s = s.rsplit("@", 1)[-1]                           # user@host
    s = re.sub(r":\d+$", "", s)                        # port
    s = s.strip(".").lower()
    return s or None


def print_banner():
    print("""
╔══════════════════════════════════════════════════════════╗
║       Subdomain Takeover Scanner  (evidence-scored)      ║
║       For responsible disclosure research only           ║
╚══════════════════════════════════════════════════════════╝
""")


def print_result_summary(results: list):
    print("\n" + "═" * 60)
    print(f"  RESULTS  ({len(results)} candidates scored)")
    print("═" * 60)

    risk_order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "NEGLIGIBLE": 3}
    sorted_results = sorted(results, key=lambda r: (-r["score"], risk_order.get(r["risk"], 99)))

    for r in sorted_results:
        risk = r.get("risk", "?")
        risk_icon = {"HIGH": "🔴", "MEDIUM": "🟡", "LOW": "🟢", "NEGLIGIBLE": "⚪"}.get(risk, "❓")
        print(f"\n{risk_icon}  [{risk}]  {r['subdomain']}  (score: {r['score']})")
        print(f"   Provider  : {r.get('provider', 'unknown')}")
        print(f"   HTTP      : {r.get('http_status', 'N/A')}")
        if r.get('fingerprint'):
            fp = r['fingerprint']
            print(f"   Fingerprint: '{fp['pattern']}' [{fp['matched_field']}]")
        pc = r.get("provider_check", {})
        print(f"   Dangling  : {pc.get('dangling', '?')}  |  Exists: {pc.get('resource_exists', '?')}")
        cl = r.get("claimability", {})
        print(f"   Claimable : {cl.get('claimable', '?')}  — {cl.get('notes', '')}")
        print(f"   Evidence  :")
        for ev in r.get("evidence", []):
            print(f"     • {ev}")

    print("\n" + "═" * 60)
    high = [r for r in results if r.get("risk") == "HIGH"]
    med  = [r for r in results if r.get("risk") == "MEDIUM"]
    print(f"  HIGH: {len(high)}   MEDIUM: {len(med)}   Total scored: {len(results)}")
    print("═" * 60 + "\n")


def main():
    # The banner and risk icons use Unicode that the default Windows console
    # encoding (cp1252) cannot render; force UTF-8 so the tool runs anywhere.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")
        except (AttributeError, OSError):
            pass

    print_banner()

    parser = argparse.ArgumentParser(
        description="Subdomain takeover scanner with evidence scoring"
    )
    parser.add_argument("-i", "--input",   required=True,  help="Input file with subdomains (one per line)")
    parser.add_argument("-o", "--output",  default="results.json", help="Output JSON file (default: results.json)")
    parser.add_argument("-t", "--threads", type=int, default=10,   help="Concurrent threads (default: 10)")
    parser.add_argument("-v", "--verbose", action="store_true",    help="Verbose per-subdomain output")
    parser.add_argument("--min-risk",      default="LOW",
                        choices=["HIGH", "MEDIUM", "LOW", "NEGLIGIBLE"],
                        help="Minimum risk level to include in output (default: LOW)")
    args = parser.parse_args()

    try:
        # utf-8-sig: tolerate a BOM from files saved by Windows editors.
        with open(args.input, encoding="utf-8-sig", errors="replace") as f:
            hosts = (normalize_host(line) for line in f)
            # dict.fromkeys dedupes while keeping the input order.
            subdomains = list(dict.fromkeys(h for h in hosts if h))
    except FileNotFoundError:
        print(f"[ERROR] Input file not found: {args.input}")
        sys.exit(1)

    if not subdomains:
        print(f"[ERROR] No subdomains found in {args.input}")
        sys.exit(1)

    print(f"[*] Loaded {len(subdomains)} subdomains from {args.input}")
    print(f"[*] Threads: {args.threads}  |  Verbose: {args.verbose}")
    if not _HAS_DNSPYTHON:
        print("[!] dnspython not installed — CNAME resolution is degraded. "
              "Install it for best accuracy:  pip install dnspython")
    print()

    results = []
    risk_order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "NEGLIGIBLE": 3}
    min_risk_val = risk_order.get(args.min_risk, 2)

    with ThreadPoolExecutor(max_workers=args.threads) as executor:
        futures = {executor.submit(scan_subdomain, sd, args.verbose): sd for sd in subdomains}
        done = 0
        for future in as_completed(futures):
            done += 1
            sd = futures[future]
            # Wipe the progress bar line so result lines don't get appended to it.
            print("\r" + " " * 70 + "\r", end="")
            try:
                result = future.result()
                if result:
                    r_val = risk_order.get(result.get("risk", "NEGLIGIBLE"), 3)
                    if r_val <= min_risk_val:
                        results.append(result)
                        risk = result.get("risk", "?")
                        icon = {"HIGH": "🔴", "MEDIUM": "🟡", "LOW": "🟢"}.get(risk, "⚪")
                        print(f"  {icon} {sd} → {risk} (score: {result['score']})")
            except Exception as e:
                print(f"  ⚠  {sd} → ERROR: {e}")

            progress = int((done / len(subdomains)) * 40)
            bar = "█" * progress + "░" * (40 - progress)
            print(f"\r  [{bar}] {done}/{len(subdomains)}", end="", flush=True)

    print()  # newline after progress bar

    # Sort by score descending
    results.sort(key=lambda r: -r.get("score", 0))

    # Save JSON
    with open(args.output, "w") as f:
        json.dump(results, f, indent=2)
    print(f"\n[✓] Results saved to {args.output}")

    # Print summary
    print_result_summary(results)


if __name__ == "__main__":
    main()
