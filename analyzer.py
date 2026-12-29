"""Multi-signal Phishing URL Analyzer engine using Python standard library."""

from __future__ import annotations

import ipaddress
import re
import socket
import ssl
import unicodedata
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any
from urllib.parse import unquote, urlparse

# Known legitimate registrable domains (exact domain + public suffix)
TRUSTED_DOMAINS: set[str] = {
    "google.com",
    "youtube.com",
    "gmail.com",
    "microsoft.com",
    "live.com",
    "outlook.com",
    "apple.com",
    "icloud.com",
    "github.com",
    "gitlab.com",
    "paypal.com",
    "amazon.com",
    "netflix.com",
    "facebook.com",
    "instagram.com",
    "whatsapp.com",
    "web.whatsapp.com",
    "x.com",
    "twitter.com",
    "linkedin.com",
    "binance.com",
    "coinbase.com",
    "stripe.com",
    "cloudflare.com",
    "bkash.com",
    "nagad.com.bd",
    "dutchbanglabank.com",
    "wikipedia.org",
    "stackoverflow.com",
}

# Protected brand names for typosquatting & subdomain-spoofing detection
PROTECTED_BRANDS: dict[str, str] = {
    "google": "google.com",
    "gmail": "gmail.com",
    "microsoft": "microsoft.com",
    "outlook": "outlook.com",
    "apple": "apple.com",
    "icloud": "icloud.com",
    "paypal": "paypal.com",
    "amazon": "amazon.com",
    "netflix": "netflix.com",
    "facebook": "facebook.com",
    "instagram": "instagram.com",
    "whatsapp": "whatsapp.com",
    "linkedin": "linkedin.com",
    "binance": "binance.com",
    "coinbase": "coinbase.com",
    "github": "github.com",
    "stripe": "stripe.com",
    "bkash": "bkash.com",
    "nagad": "nagad.com.bd",
}

HIGH_RISK_TLDS: set[str] = {
    "tk", "ml", "ga", "cf", "gq",
    "xyz", "top", "click", "loan", "work",
    "zip", "mov", "kim", "country", "stream",
    "gdn", "mom", "xin", "men", "bid",
    "icu", "cyou", "cfd", "sbs",
}

URL_SHORTENERS: set[str] = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "is.gd", "buff.ly", "adf.ly", "rb.gy", "cutt.ly",
    "shorturl.at", "tiny.cc", "rebrand.ly", "s.id",
}

PHISHING_KEYWORDS: set[str] = {
    "login", "signin", "sign-in", "verify", "verification",
    "secure", "security", "account", "update", "confirm",
    "password", "passwd", "credential", "wallet", "banking",
    "otp", "kyc", "suspended", "unlock", "restore",
    "invoice", "payment", "billing", "refund", "webscr",
    "auth", "authorize", "recover", "claim", "bonus",
}

MULTI_PART_TLDS: set[str] = {
    "co.uk", "org.uk", "ac.uk", "com.au", "net.au",
    "com.bd", "org.bd", "net.bd", "edu.bd", "gov.bd",
    "co.in", "com.br", "co.jp", "com.sg", "com.my",
}

LEET_MAP = str.maketrans({
    "0": "o",
    "1": "l",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "8": "b",
    "@": "a",
    "$": "s",
})


@dataclass
class Signal:
    id: str
    name: str
    severity: str  # "critical", "high", "medium", "low", "info", "safe"
    score_delta: int
    description: str


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _extract_domain_parts(host: str) -> tuple[str, str, str]:
    """Return (subdomains, registrable_domain, tld) for a hostname."""
    host = host.strip(".").lower()
    parts = [p for p in host.split(".") if p]
    if len(parts) < 2:
        return "", host, ""

    last_two = ".".join(parts[-2:])
    if last_two in MULTI_PART_TLDS and len(parts) >= 3:
        registrable = ".".join(parts[-3:])
        subdomains = ".".join(parts[:-3])
        tld = last_two
    else:
        registrable = last_two
        subdomains = ".".join(parts[:-2])
        tld = parts[-1]
    return subdomains, registrable, tld


def _is_ip_host(host: str) -> bool:
    clean = host.strip("[]")
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        pass
    # Hex/octal/integer IPv4 obfuscation like 0x7f000001 or 2130706433
    if re.fullmatch(r"(0x[0-9a-fA-F]+|\d{7,10})", clean):
        return True
    return False


def _detect_mixed_scripts(text: str) -> set[str]:
    scripts: set[str] = set()
    for ch in text:
        if not ch.isalpha():
            continue
        name = unicodedata.name(ch, "")
        if "CYRILLIC" in name:
            scripts.add("Cyrillic")
        elif "GREEK" in name:
            scripts.add("Greek")
        elif "LATIN" in name:
            scripts.add("Latin")
        elif name:
            scripts.add(name.split()[0])
    return scripts


def _check_live_dns_and_tls(host: str, port: int, scheme: str) -> dict[str, Any]:
    result: dict[str, Any] = {
        "checked": True,
        "dns_resolved": False,
        "ip_addresses": [],
        "tls_checked": False,
        "tls_valid": None,
        "tls_issuer": None,
        "tls_expires": None,
        "error": None,
    }
    try:
        infos = socket.getaddrinfo(host, port or (443 if scheme == "https" else 80), type=socket.SOCK_STREAM)
        ips = sorted({info[4][0] for info in infos})
        result["dns_resolved"] = len(ips) > 0
        result["ip_addresses"] = ips[:5]
    except Exception as exc:
        result["error"] = f"DNS lookup failed: {exc}"
        return result

    if scheme == "https":
        result["tls_checked"] = True
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, port or 443), timeout=3.5) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
                    result["tls_valid"] = True
                    if cert:
                        issuer_parts = dict(x[0] for x in cert.get("issuer", ()))
                        result["tls_issuer"] = issuer_parts.get("organizationName") or issuer_parts.get("commonName")
                        result["tls_expires"] = cert.get("notAfter")
        except Exception as exc:
            result["tls_valid"] = False
            result["error"] = f"TLS verification issue: {exc}"
    return result


def analyze_url(raw_url: str, live_check: bool = False) -> dict[str, Any]:
    """Analyze a URL across structural, lexical, brand, and optional live network signals."""
    url_input = raw_url.strip()
    if not url_input:
        raise ValueError("URL cannot be empty.")

    lower_input = url_input.lower()
    if lower_input.startswith(("javascript:", "data:", "vbscript:")):
        return {
            "url": url_input,
            "normalized_url": url_input,
            "score": 100,
            "verdict": "PHISHING / MALICIOUS",
            "risk_level": "critical",
            "summary": "Executable or embedded data URI scheme detected. Never open untrusted links with this scheme.",
            "parsed": {"scheme": lower_input.split(":", 1)[0], "host": "", "registrable_domain": "", "path": ""},
            "signals": [
                asdict(Signal(
                    id="dangerous_scheme",
                    name="Dangerous URI Scheme",
                    severity="critical",
                    score_delta=100,
                    description=f"Uses `{lower_input.split(':', 1)[0]}:` scheme which can execute scripts or hide payloads.",
                ))
            ],
            "live_check": {"checked": False},
            "analyzed_at": datetime.now(timezone.utc).isoformat(),
        }

    normalized = url_input if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url_input) else f"https://{url_input}"
    parsed = urlparse(normalized)
    scheme = parsed.scheme.lower()
    netloc = parsed.netloc
    raw_host = (parsed.hostname or "").lower()
    port = parsed.port
    path_and_query = unquote(f"{parsed.path or ''}?{parsed.query or ''}").lower()

    if not raw_host:
        raise ValueError("Could not extract a valid hostname from the URL.")

    subdomains, registrable_domain, tld = _extract_domain_parts(raw_host)
    is_trusted_domain = registrable_domain in TRUSTED_DOMAINS or raw_host in TRUSTED_DOMAINS

    signals: list[Signal] = []
    score = 0

    def add_signal(sig_id: str, name: str, severity: str, delta: int, desc: str) -> None:
        nonlocal score
        score += delta
        signals.append(Signal(sig_id, name, severity, delta, desc))

    # 1. Credential / Userinfo '@' trick
    if "@" in netloc:
        add_signal(
            "userinfo_at",
            "Credential Masking (@ Symbol)",
            "critical",
            45,
            "URL contains `@` in the authority section. Browsers ignore everything before `@`, a classic trick to disguise the real destination.",
        )

    # 2. Raw IP address or obfuscated IP
    if _is_ip_host(raw_host):
        add_signal(
            "ip_host",
            "Raw or Obfuscated IP Host",
            "high",
            35,
            f"Host `{raw_host}` is an IP address rather than a registered domain name.",
        )

    # 3. Punycode / IDN Homograph attack
    if "xn--" in raw_host:
        try:
            decoded_host = raw_host.encode("ascii").decode("idna")
        except Exception:
            decoded_host = raw_host
        add_signal(
            "punycode_idn",
            "Punycode / IDN Homograph Risk",
            "high",
            30,
            f"Domain uses Punycode (`xn--`), decoded as `{decoded_host}`. Attackers use lookalike Unicode characters to spoof brands.",
        )

    scripts = _detect_mixed_scripts(raw_host)
    if len(scripts) > 1:
        add_signal(
            "mixed_script",
            "Mixed Unicode Scripts",
            "critical",
            40,
            f"Hostname mixes multiple character scripts ({', '.join(sorted(scripts))}), a strong indicator of a homograph attack.",
        )

    # 4. Brand impersonation & typosquatting
    domain_label = registrable_domain.split(".")[0] if registrable_domain else raw_host
    leet_label = domain_label.translate(LEET_MAP)

    if not is_trusted_domain:
        for brand, official_domain in PROTECTED_BRANDS.items():
            # Brand appears in subdomain while actual domain is different
            if subdomains and brand in subdomains:
                add_signal(
                    f"subdomain_brand_{brand}",
                    "Brand Spoofing in Subdomain",
                    "critical",
                    48,
                    f"Subdomain references `{brand}`, but the actual controlling domain is `{registrable_domain}` (not `{official_domain}`).",
                )
                break
            # Brand combined with extra words in domain (e.g. paypal-secure-login.com)
            if brand in domain_label and registrable_domain != official_domain:
                add_signal(
                    f"combo_brand_{brand}",
                    "Brand Keyword in Unofficial Domain",
                    "high",
                    38,
                    f"Domain `{registrable_domain}` embeds `{brand}` without being the official `{official_domain}`.",
                )
                break
            # Typosquatting via Levenshtein or leet-speak
            dist_raw = _levenshtein(domain_label, brand)
            dist_leet = _levenshtein(leet_label, brand)
            if (1 <= dist_raw <= 2 or dist_leet == 0) and len(domain_label) >= 4:
                add_signal(
                    f"typosquat_{brand}",
                    "Potential Typosquatting",
                    "critical",
                    50,
                    f"Domain `{registrable_domain}` closely mimics `{official_domain}` (edit/lookalike similarity).",
                )
                break

    # 5. High-risk TLD
    if tld in HIGH_RISK_TLDS:
        add_signal(
            "high_risk_tld",
            "High-Abuse Top-Level Domain",
            "medium",
            18,
            f"Uses `.{tld}`, a TLD frequently abused in phishing campaigns.",
        )

    # 6. URL Shortener
    if registrable_domain in URL_SHORTENERS or raw_host in URL_SHORTENERS:
        add_signal(
            "url_shortener",
            "URL Shortener Service",
            "medium",
            22,
            f"`{registrable_domain}` masks the true destination URL. Expand and verify before clicking.",
        )

    # 7. Excessive subdomains
    sub_count = len([s for s in subdomains.split(".") if s]) if subdomains else 0
    if sub_count >= 3:
        add_signal(
            "deep_subdomains",
            "Excessive Subdomain Nesting",
            "medium",
            16,
            f"Hostname has {sub_count} subdomain levels (`{subdomains}`), often used to push the real domain out of view on mobile screens.",
        )

    # 8. Excessive hyphens in domain
    if domain_label.count("-") >= 3:
        add_signal(
            "many_hyphens",
            "Multiple Hyphens in Domain",
            "low",
            12,
            f"Domain `{registrable_domain}` contains {domain_label.count('-')} hyphens, common in generated phishing domains.",
        )

    # 9. Phishing keywords in URL
    found_keywords = sorted({kw for kw in PHISHING_KEYWORDS if re.search(rf"(?<![a-z0-9]){re.escape(kw)}(?![a-z0-9])", f"{subdomains}.{path_and_query}")})
    if found_keywords and not is_trusted_domain:
        pts = min(28, 10 + 5 * len(found_keywords))
        add_signal(
            "phishing_keywords",
            "Sensitive Action Keywords",
            "medium" if len(found_keywords) < 3 else "high",
            pts,
            f"Contains sensitive credential/account keywords: {', '.join(found_keywords[:6])}.",
        )
    elif found_keywords and is_trusted_domain:
        # Check for open-redirect style parameters on trusted domains
        if re.search(r"(redirect|next|url|return|dest|continue)=https?%3a", parsed.query.lower()) or re.search(r"(redirect|next|url|return|dest|continue)=https?://", parsed.query.lower()):
            add_signal(
                "open_redirect_param",
                "External Redirect Parameter",
                "medium",
                20,
                "Trusted domain includes a query parameter pointing to another external URL (potential open redirect abuse).",
            )

    # 10. Unencrypted HTTP
    if scheme == "http":
        add_signal(
            "insecure_http",
            "Unencrypted HTTP Protocol",
            "medium" if not found_keywords else "high",
            15 if not found_keywords else 25,
            "Uses plain `http://` without TLS encryption. Never enter credentials or personal data.",
        )

    # 11. Non-standard port
    if port and port not in (80, 443):
        add_signal(
            "non_standard_port",
            "Non-Standard Network Port",
            "medium",
            15,
            f"Connects over unusual port `:{port}` instead of standard web ports (80/443).",
        )

    # 12. Excessive length or double slash in path
    if len(url_input) > 120:
        add_signal(
            "long_url",
            "Unusually Long URL",
            "low",
            10,
            f"URL is {len(url_input)} characters long, which can be used to obscure suspicious parameters.",
        )
    if "//" in (parsed.path or ""):
        add_signal(
            "double_slash_path",
            "Double Slash in Path",
            "low",
            10,
            "Path contains `//`, sometimes used to confuse URL parsers or mimic another URL.",
        )

    # 13. Trusted domain positive signal
    if is_trusted_domain and score < 20:
        signals.append(Signal(
            "trusted_domain",
            "Recognized Official Domain",
            "safe",
            0,
            f"`{registrable_domain}` matches a well-known official domain.",
        ))

    # Optional live DNS + TLS check
    live_info: dict[str, Any] = {"checked": False}
    if live_check and not _is_ip_host(raw_host):
        live_info = _check_live_dns_and_tls(raw_host, port or (443 if scheme == "https" else 80), scheme)
        if live_info.get("tls_checked") and live_info.get("tls_valid") is False:
            add_signal(
                "invalid_tls",
                "Invalid or Untrusted TLS Certificate",
                "high",
                25,
                live_info.get("error") or "TLS certificate could not be verified.",
            )
        elif live_info.get("tls_checked") and live_info.get("tls_valid") is True:
            signals.append(Signal(
                "valid_tls",
                "Valid TLS Certificate",
                "info",
                0,
                f"Certificate verified (Issuer: {live_info.get('tls_issuer') or 'Unknown'}).",
            ))

    clamped_score = max(0, min(100, score))

    if clamped_score >= 60:
        verdict = "PHISHING / HIGH RISK"
        risk_level = "critical"
        summary = "Multiple high-confidence phishing indicators detected. Do not open or enter any credentials."
    elif clamped_score >= 30:
        verdict = "SUSPICIOUS"
        risk_level = "warning"
        summary = "Suspicious characteristics found. Verify the sender and domain independently before proceeding."
    else:
        verdict = "LIKELY SAFE"
        risk_level = "safe"
        summary = "No strong phishing indicators detected in URL structure. Always remain cautious with unexpected links."

    return {
        "url": url_input,
        "normalized_url": normalized,
        "score": clamped_score,
        "verdict": verdict,
        "risk_level": risk_level,
        "summary": summary,
        "parsed": {
            "scheme": scheme,
            "host": raw_host,
            "subdomains": subdomains,
            "registrable_domain": registrable_domain,
            "tld": tld,
            "port": port,
            "path": parsed.path or "/",
        },
        "signals": [asdict(s) for s in signals],
        "live_check": live_info,
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
