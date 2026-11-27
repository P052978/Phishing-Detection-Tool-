"""
Feature 2: Favicon Mismatch Check
--------------------------------------
Phishing sites apni site ko asli jaisa dikhane ke liye target brand ka
favicon (chhota icon jo tab mein dikhta hai) copy kar lete hain. Hum
favicon ka hash nikal ke check kar sakte hain ki wo kisi known legitimate
site ke favicon se match karta hai ya nahi, jabki domain name alag hai.

INTERNET CONNECTION CHAHIYE isme.
Install: pip install requests
"""

import hashlib
from urllib.parse import urljoin

try:
    import requests
    REQUESTS_AVAILABLE = True
except ImportError:
    REQUESTS_AVAILABLE = False


def get_favicon_hash(url: str, timeout: int = 5) -> dict:
    """
    URL ke favicon ko download karke uska MD5 hash nikalta hai.
    Hash isliye use karte hain kyunki poori image compare karne se
    chhota aur fast hota hai.
    """
    if not REQUESTS_AVAILABLE:
        return {"error": "requests library installed nahi hai. 'pip install requests' chalao."}

    if "://" not in url:
        url = "http://" + url

    favicon_url = urljoin(url, "/favicon.ico")

    try:
        response = requests.get(favicon_url, timeout=timeout)

        if response.status_code != 200 or len(response.content) == 0:
            return {
                "favicon_found": False,
                "error": f"Favicon nahi mila (status: {response.status_code})",
            }

        favicon_hash = hashlib.md5(response.content).hexdigest()

        return {
            "favicon_found": True,
            "favicon_url": favicon_url,
            "hash": favicon_hash,
            "size_bytes": len(response.content),
        }

    except requests.exceptions.RequestException as e:
        return {"favicon_found": False, "error": f"Request fail hui: {e}"}


def compare_with_known_favicons(domain: str, known_favicons: dict) -> dict:
    """
    known_favicons: dictionary jaisa {"google.com": "abc123hash...", ...}
    Pehle tumhe trusted domains ke favicon hashes collect karne honge
    (get_favicon_hash() chalake unhe ek baar store kar lo).

    Agar current domain ka hash kisi DUSRE brand ke hash se match karta
    hai, toh ye suspicious hai (apna hi favicon copy kiya hua hai).
    """
    current = get_favicon_hash(domain)

    if not current.get("favicon_found"):
        return {"suspicious": False, "note": "Favicon analyze nahi ho saka", "details": current}

    current_hash = current["hash"]

    for known_domain, known_hash in known_favicons.items():
        if known_domain in domain:
            continue  # ye khud wahi domain hai, skip karo

        if current_hash == known_hash:
            return {
                "suspicious": True,
                "reason": f"Favicon '{known_domain}' ke favicon se match karta hai, "
                          f"lekin domain '{domain}' alag hai",
            }

    return {"suspicious": False, "note": "Koi known brand se favicon match nahi hua"}


if __name__ == "__main__":
    # Example: pehle ek trusted site ka favicon hash nikal ke dekho
    result = get_favicon_hash("https://www.google.com")
    print("Google favicon info:", result)

    # Phir ek "known_favicons" dictionary banao jisme tumne pehle se
    # collect kiye hue trusted hashes hain, aur naye domain ko compare karo
    # known = {"google.com": result.get("hash")}
    # print(compare_with_known_favicons("suspicious-site.com", known))
