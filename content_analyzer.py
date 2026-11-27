"""
Feature 5: Page Content Analysis
--------------------------------------
Agar website live hai, toh uska HTML content fetch karke check karte
hain ki usme login form hai ya nahi, aur page ka <title> kya hai.
Login form + suspicious domain ka combination strong phishing signal
hota hai (attacker credentials chura raha hai).

INTERNET CONNECTION CHAHIYE isme.
Install: pip install requests beautifulsoup4
"""

try:
    import requests
    from bs4 import BeautifulSoup
    LIBS_AVAILABLE = True
except ImportError:
    LIBS_AVAILABLE = False


def analyze_page_content(url: str, timeout: int = 8) -> dict:
    """
    Page ka HTML fetch karke check karta hai:
    - Login/password form hai ya nahi
    - Page title kya hai (compare karne ke liye domain se)
    - External forms (jo kisi aur domain pe data submit karte hain)
    """
    if not LIBS_AVAILABLE:
        return {"error": "requests/beautifulsoup4 install karo: pip install requests beautifulsoup4"}

    if "://" not in url:
        url = "http://" + url

    try:
        headers = {"User-Agent": "Mozilla/5.0 (Educational Phishing Detector Project)"}
        response = requests.get(url, timeout=timeout, headers=headers)
        soup = BeautifulSoup(response.text, "html.parser")

        # Page title nikaalo
        title = soup.title.string.strip() if soup.title and soup.title.string else None

        # Password fields dhundo - phishing pages mein almost hamesha hote hain
        password_fields = soup.find_all("input", {"type": "password"})
        has_login_form = len(password_fields) > 0

        # Forms check karo - kaha data submit ho raha hai
        forms = soup.find_all("form")
        external_form_actions = []
        for form in forms:
            action = form.get("action", "")
            # Agar form action ek alag domain pe point kar raha hai, flag karo
            if action.startswith("http") and url not in action:
                external_form_actions.append(action)

        return {
            "page_title": title,
            "has_login_form": has_login_form,
            "password_field_count": len(password_fields),
            "total_forms": len(forms),
            "external_form_submissions": external_form_actions,
            "is_suspicious": has_login_form and len(external_form_actions) > 0,
        }

    except requests.exceptions.RequestException as e:
        return {"error": f"Page fetch nahi ho payi: {e}"}


if __name__ == "__main__":
    test_url = "https://www.google.com"
    result = analyze_page_content(test_url)
    for k, v in result.items():
        print(f"{k}: {v}")
