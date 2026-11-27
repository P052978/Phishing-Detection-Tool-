"""
Step 1: Basic URL Structure Information
-----------------------------------------
Ye module URL ko tod kar uske basic parts nikalta hai.
Koi internet connection nahi chahiye isme.
"""

from urllib.parse import urlparse, parse_qs


def get_basic_info(url: str) -> dict:
    # Agar scheme (http/https) nahi diya hai, toh default add karo
    if "://" not in url:
        url = "http://" + url

    parsed = urlparse(url)

    # Subdomain nikalne ke liye: hostname ko "." se split karo
    hostname = parsed.hostname or ""
    parts = hostname.split(".")
    if len(parts) > 2:
        subdomain = ".".join(parts[:-2])
    else:
        subdomain = None

    # Port: agar explicitly diya hai toh wahi, warna scheme ke hisaab se default
    port = parsed.port
    if port is None:
        port = 443 if parsed.scheme == "https" else 80

    info = {
        "original_url": url,
        "scheme": parsed.scheme,
        "domain": hostname,
        "subdomain": subdomain,
        "port": port,
        "path": parsed.path or "/",
        "query_params": parse_qs(parsed.query),  # dictionary form mein
    }

    return info


if __name__ == "__main__":
    test_url = "https://mail.example.com:8080/page?id=123&user=abc"
    result = get_basic_info(test_url)
    for key, value in result.items():
        print(f"{key}: {value}")
