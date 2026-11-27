"""
Step 2: Network / Domain Information
--------------------------------------
IP address aur WHOIS (domain registration) details nikalta hai.
INTERNET CONNECTION CHAHIYE isme.

Install karna padega: pip install python-whois
"""

import socket
from datetime import datetime

try:
    import whois
    WHOIS_AVAILABLE = True
except ImportError:
    WHOIS_AVAILABLE = False


def get_ip_address(domain: str) -> dict:
    """Domain ka IP address nikalta hai using socket library."""
    try:
        ip = socket.gethostbyname(domain)
        return {"ip_address": ip, "error": None}
    except socket.gaierror as e:
        return {"ip_address": None, "error": f"Domain resolve nahi hua: {e}"}


def get_whois_info(domain: str) -> dict:
    """
    Domain registration details nikalta hai:
    - Kab banaya gaya (creation_date)
    - Kab expire hoga (expiration_date)
    - Domain age (days mein) - naya domain phishing ka red flag hota hai
    """
    if not WHOIS_AVAILABLE:
        return {"error": "python-whois library installed nahi hai. 'pip install python-whois' chalao."}

    try:
        w = whois.whois(domain)

        # creation_date kabhi list mein aata hai, kabhi direct value
        creation_date = w.creation_date
        if isinstance(creation_date, list):
            creation_date = creation_date[0]

        domain_age_days = None
        is_new_domain = None
        if creation_date:
            domain_age_days = (datetime.now() - creation_date).days
            # Agar domain 30 din se kam purana hai, suspicious maano
            is_new_domain = domain_age_days < 30

        return {
            "registrar": w.registrar,
            "creation_date": str(creation_date) if creation_date else None,
            "expiration_date": str(w.expiration_date),
            "domain_age_days": domain_age_days,
            "is_new_domain": is_new_domain,
            "error": None,
        }
    except Exception as e:
        return {"error": f"WHOIS lookup fail hua: {e}"}


if __name__ == "__main__":
    test_domain = "google.com"

    print("--- IP Address Info ---")
    print(get_ip_address(test_domain))

    print("\n--- WHOIS Info ---")
    print(get_whois_info(test_domain))
