"""
Step 3: SSL Certificate Information
--------------------------------------
Website ka SSL certificate valid hai ya nahi, kisne issue kiya, kab expire hoga.
INTERNET CONNECTION CHAHIYE isme.
"""

import ssl
import socket
from datetime import datetime


def check_ssl(domain: str, port: int = 443, timeout: int = 5) -> dict:
    """HTTPS website ka SSL certificate check karta hai."""
    context = ssl.create_default_context()

    try:
        with socket.create_connection((domain, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()

        # Issuer info nikalo (dictionary ke andar tuples hote hain)
        issuer = dict(x[0] for x in cert.get("issuer", []))
        subject = dict(x[0] for x in cert.get("subject", []))

        # Expiry date parse karo
        expiry_str = cert.get("notAfter")
        expiry_date = datetime.strptime(expiry_str, "%b %d %H:%M:%S %Y %Z")
        days_until_expiry = (expiry_date - datetime.now()).days

        return {
            "has_valid_ssl": True,
            "issued_to": subject.get("commonName"),
            "issued_by": issuer.get("organizationName", issuer.get("commonName")),
            "expiry_date": str(expiry_date),
            "days_until_expiry": days_until_expiry,
            "error": None,
        }

    except ssl.SSLError as e:
        return {"has_valid_ssl": False, "error": f"SSL error: {e}"}
    except socket.timeout:
        return {"has_valid_ssl": False, "error": "Connection timeout - HTTPS support nahi ho sakta"}
    except Exception as e:
        return {"has_valid_ssl": False, "error": f"Connection fail hui: {e}"}


if __name__ == "__main__":
    test_domain = "google.com"
    result = check_ssl(test_domain)
    for key, value in result.items():
        print(f"{key}: {value}")
