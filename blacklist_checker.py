"""
Feature 4: Public Blacklist Check (Google Safe Browsing)
------------------------------------------------------------
URL ko Google Safe Browsing API ke against check karta hai - ye
Google ki apni database hai jisme known phishing/malware sites
listed hain. Agar URL isme match ho jaye, toh wo confirmed threat hai.

INTERNET CONNECTION CHAHIYE isme.
Install: pip install requests

API Key Kaise Lo (FREE hai):
1. https://console.cloud.google.com/ pe jao
2. Naya project banao
3. "Safe Browsing API" enable karo
4. Credentials -> API Key generate karo
5. Niche API_KEY variable mein daal do
"""

try:
    import requests
    REQUESTS_AVAILABLE = True
except ImportError:
    REQUESTS_AVAILABLE = False

SAFE_BROWSING_URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"


def check_blacklist(url: str, api_key: str) -> dict:
    """
    Google Safe Browsing API ko URL bhejta hai aur check karta hai
    ki wo kisi known threat list mein hai ya nahi.
    """
    if not REQUESTS_AVAILABLE:
        return {"error": "requests library installed nahi hai."}

    if not api_key or api_key == "YOUR_API_KEY_HERE":
        return {"error": "API key set nahi ki gayi hai. File ke comments padho."}

    payload = {
        "client": {
            "clientId": "phishing-detector-project",
            "clientVersion": "1.0.0",
        },
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",  # phishing is category mein aata hai
                "UNWANTED_SOFTWARE",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }

    try:
        response = requests.post(
            SAFE_BROWSING_URL,
            params={"key": api_key},
            json=payload,
            timeout=8,
        )
        response.raise_for_status()
        data = response.json()

        if "matches" in data:
            threat_types = [m["threatType"] for m in data["matches"]]
            return {
                "is_blacklisted": True,
                "threat_types": threat_types,
                "note": "Ye URL Google ki known-threats list mein hai!",
            }

        return {"is_blacklisted": False, "note": "Koi known threat database mein nahi mila"}

    except requests.exceptions.RequestException as e:
        return {"error": f"API request fail hui: {e}"}


if __name__ == "__main__":
    API_KEY = "YOUR_API_KEY_HERE"  # apni API key yaha daalo
    test_url = "http://example.com"
    result = check_blacklist(test_url, API_KEY)
    print(result)
