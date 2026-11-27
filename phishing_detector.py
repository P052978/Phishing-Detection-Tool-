"""
Phishing URL Detector - Rule Based
-----------------------------------
Ye tool kisi bhi URL ko analyze karke uska "phishing risk score" nikalta hai.
Har suspicious feature ke liye points add hote hain. Jitna zyada score,
utna zyada chance hai ki URL phishing hai.

Sirf Python standard library use ki gayi hai (urllib, re) - koi extra
install ki zaroorat nahi.
"""

import re
from urllib.parse import urlparse

# Known URL shortener services - phishing links often use these to hide
# the real destination
SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly",
    "is.gd", "buff.ly", "adf.ly", "cutt.ly", "shorturl.at",
}

# Words that commonly appear in phishing URLs because attackers try to
# mimic login/verification pages
SUSPICIOUS_KEYWORDS = [
    "login", "verify", "secure", "account", "update", "confirm",
    "banking", "signin", "webscr", "password", "suspended", "billing",
]

IP_PATTERN = re.compile(
    r"^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}"
    r"(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$"
)


def has_ip_address(hostname: str) -> bool:
    """Phishing URLs sometimes use raw IP addresses instead of domain names."""
    if not hostname:
        return False
    return bool(IP_PATTERN.match(hostname))


def count_subdomains(hostname: str) -> int:
    """Too many subdomains (e.g. paypal.com.secure.login.ru) is a red flag."""
    if not hostname:
        return 0
    parts = hostname.split(".")
    # e.g. "example.com" -> 2 parts -> 0 extra subdomains
    return max(0, len(parts) - 2)


def analyze_url(url: str) -> dict:
    """
    Analyzes a single URL and returns a dict with score, risk level,
    and the list of reasons that contributed to the score.
    """
    reasons = []
    score = 0

    parsed = urlparse(url if "://" in url else "http://" + url)
    hostname = parsed.hostname or ""
    full_url = url.lower()

    # --- Feature 1: IP address instead of domain name ---
    if has_ip_address(hostname):
        score += 25
        reasons.append("URL IP address use kar raha hai domain name ke bajaye")

    # --- Feature 2: URL length ---
    if len(url) > 75:
        score += 15
        reasons.append(f"URL bahut lambi hai ({len(url)} characters)")

    # --- Feature 3: '@' symbol (browser ignores everything before @) ---
    if "@" in url:
        score += 20
        reasons.append("URL mein '@' symbol hai - redirect trick ho sakta hai")

    # --- Feature 4: Excessive subdomains ---
    sub_count = count_subdomains(hostname)
    if sub_count >= 3:
        score += 20
        reasons.append(f"Bahut zyada subdomains hain ({sub_count})")
    elif sub_count == 2:
        score += 10
        reasons.append("Thode zyada subdomains hain")

    # --- Feature 5: No HTTPS ---
    if parsed.scheme != "https":
        score += 10
        reasons.append("HTTPS use nahi ho raha (sirf HTTP hai)")

    # --- Feature 6: Suspicious keywords ---
    found_keywords = [kw for kw in SUSPICIOUS_KEYWORDS if kw in full_url]
    if found_keywords:
        score += 10 * len(found_keywords)
        reasons.append(f"Suspicious keywords mile: {', '.join(found_keywords)}")

    # --- Feature 7: URL shortener ---
    if hostname in SHORTENERS:
        score += 15
        reasons.append("URL shortener service use ho rahi hai (real link chhupi hai)")

    # --- Feature 8: Hyphens in domain (e.g. paypal-secure-login.com) ---
    hyphen_count = hostname.count("-")
    if hyphen_count >= 2:
        score += 15
        reasons.append(f"Domain mein bahut zyada hyphens hain ({hyphen_count})")

    # --- Feature 9: Numbers mixed into domain name ---
    domain_part = hostname.split(".")[0] if hostname else ""
    if re.search(r"\d", domain_part) and re.search(r"[a-zA-Z]", domain_part):
        score += 10
        reasons.append("Domain name mein letters aur numbers mix hain")

    # Cap score at 100
    score = min(score, 100)

    if score >= 60:
        risk = "HIGH RISK - Phishing ho sakta hai"
    elif score >= 30:
        risk = "MEDIUM RISK - Dhyan se check karo"
    else:
        risk = "LOW RISK - Safe lag raha hai"

    return {
        "url": url,
        "score": score,
        "risk": risk,
        "reasons": reasons if reasons else ["Koi suspicious feature nahi mila"],
    }


def print_report(result: dict) -> None:
    print("=" * 60)
    print(f"URL      : {result['url']}")
    print(f"Score    : {result['score']}/100")
    print(f"Risk     : {result['risk']}")
    print("Reasons  :")
    for r in result["reasons"]:
        print(f"   - {r}")
    print("=" * 60)


if __name__ == "__main__":
    # --- Test URLs: mix of legitimate aur suspicious examples ---
    test_urls = [
        "https://www.google.com",
        "http://192.168.1.1/login/verify",
        "http://paypal-secure-login-verify.com/account/update",
        "https://bit.ly/3xYzA1b",
        "https://accounts.google.com/signin",
        "http://secure-bank123.verify-account.com@malicious.ru/login",
    ]

    for test_url in test_urls:
        result = analyze_url(test_url)
        print_report(result)
        print()
