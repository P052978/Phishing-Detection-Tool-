"""
Feature 3: Redirect Chain Checker
--------------------------------------
Jab tum ek URL open karte ho, wo kabhi-kabhi ek ya zyada baar redirect
hota hai (jaise shortener se asli site tak). Phishing attacks mein
bahut zyada redirects use karke original malicious URL ko chhupaya
jata hai. Hum poori redirect chain track karte hain.

INTERNET CONNECTION CHAHIYE isme.
Install: pip install requests
"""

try:
    import requests
    REQUESTS_AVAILABLE = True
except ImportError:
    REQUESTS_AVAILABLE = False


def trace_redirects(url: str, timeout: int = 8, max_redirects: int = 10) -> dict:
    """
    URL ko request karta hai aur follow karta hai ki wo kaha kaha
    redirect hota hai, final destination tak.
    """
    if not REQUESTS_AVAILABLE:
        return {"error": "requests library installed nahi hai. 'pip install requests' chalao."}

    if "://" not in url:
        url = "http://" + url

    try:
        response = requests.get(
            url,
            timeout=timeout,
            allow_redirects=True,
        )

        # response.history mein saari intermediate redirect responses hoti hain
        chain = [url]
        for resp in response.history:
            chain.append(resp.headers.get("Location", resp.url))

        final_url = response.url
        if final_url not in chain:
            chain.append(final_url)

        redirect_count = len(response.history)

        # Flag karo agar zyada redirects hain ya final domain bahut
        # alag hai starting domain se
        is_suspicious = redirect_count >= 3

        return {
            "original_url": url,
            "final_url": final_url,
            "redirect_count": redirect_count,
            "redirect_chain": chain,
            "is_suspicious": is_suspicious,
            "reason": "Bahut zyada redirects hain" if is_suspicious else None,
        }

    except requests.exceptions.TooManyRedirects:
        return {"error": "Bahut zyada redirects - redirect loop ho sakta hai (suspicious!)"}
    except requests.exceptions.RequestException as e:
        return {"error": f"Request fail hui: {e}"}


if __name__ == "__main__":
    test_url = "https://bit.ly/3xYzA1b"  # example shortener
    result = trace_redirects(test_url)
    for k, v in result.items():
        print(f"{k}: {v}")
