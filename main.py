"""
Main Entry Point - Full URL Analysis Report
---------------------------------------------
Ye sab modules ko combine karke ek complete report deta hai:
1. Basic URL structure (url_parser.py)
2. Network info - IP, WHOIS (network_info.py)
3. SSL certificate info (ssl_checker.py)
4. Phishing risk score (phishing_detector.py)
5. Typosquatting check (typosquat_checker.py)        -- NAYA
6. Favicon mismatch check (favicon_checker.py)        -- NAYA
7. Redirect chain check (redirect_checker.py)          -- NAYA
8. Blacklist check (blacklist_checker.py)              -- NAYA
9. Page content analysis (content_analyzer.py)         -- NAYA
10. Report export CSV/JSON (report_exporter.py)        -- NAYA

Usage:
    python main.py --url "http://example.com"
    python main.py --url "http://example.com" --export csv
    python main.py --url "http://example.com" --safe-browsing-key YOUR_KEY
"""

import argparse
import json

from url_parser import get_basic_info
from network_info import get_ip_address, get_whois_info
from ssl_checker import check_ssl
from phishing_detector import analyze_url
from typosquat_checker import check_typosquatting
from favicon_checker import get_favicon_hash
from redirect_checker import trace_redirects
from blacklist_checker import check_blacklist
from content_analyzer import analyze_page_content
from report_exporter import export_to_csv, export_to_json


def generate_full_report(url: str, safe_browsing_key: str = None) -> dict:
    basic_info = get_basic_info(url)
    domain = basic_info["domain"]

    print(f"\n[*] Analyzing: {url}")

    print("[*] IP address nikal rahe hain...")
    ip_info = get_ip_address(domain)

    print("[*] WHOIS info nikal rahe hain (thoda time lag sakta hai)...")
    whois_info = get_whois_info(domain)

    print("[*] SSL certificate check kar rahe hain...")
    ssl_info = check_ssl(domain) if basic_info["scheme"] == "https" else {
        "has_valid_ssl": False,
        "error": "URL HTTPS use nahi kar raha",
    }

    print("[*] Phishing risk calculate kar rahe hain...")
    phishing_info = analyze_url(url)

    print("[*] Typosquatting check kar rahe hain...")
    # Base domain nikalo (subdomain hata ke) - taaki "evil.paypal-fake.com"
    # jaise cases mein bhi sahi se "paypal.com" se compare ho
    domain_parts = domain.split(".")
    base_domain = ".".join(domain_parts[-2:]) if len(domain_parts) >= 2 else domain
    typosquat_info = check_typosquatting(base_domain)

    print("[*] Favicon check kar rahe hain...")
    favicon_info = get_favicon_hash(url)

    print("[*] Redirect chain trace kar rahe hain...")
    redirect_info = trace_redirects(url)

    print("[*] Page content analyze kar rahe hain...")
    content_info = analyze_page_content(url)

    print("[*] Blacklist check kar rahe hain...")
    if safe_browsing_key:
        blacklist_info = check_blacklist(url, safe_browsing_key)
    else:
        blacklist_info = {"error": "Safe Browsing API key nahi di gayi (--safe-browsing-key use karo)"}

    print()  # blank line, saara progress print hone ke baad

    report = {
        "basic_info": basic_info,
        "ip_info": ip_info,
        "whois_info": whois_info,
        "ssl_info": ssl_info,
        "phishing_analysis": phishing_info,
        "typosquat_analysis": typosquat_info,
        "favicon_analysis": favicon_info,
        "redirect_analysis": redirect_info,
        "content_analysis": content_info,
        "blacklist_analysis": blacklist_info,
    }

    return report


def print_full_report(report: dict) -> None:
    print("=" * 70)
    print("FULL URL ANALYSIS REPORT")
    print("=" * 70)

    print("\n--- Basic Info ---")
    for k, v in report["basic_info"].items():
        print(f"  {k}: {v}")

    print("\n--- Network Info (IP) ---")
    for k, v in report["ip_info"].items():
        print(f"  {k}: {v}")

    print("\n--- WHOIS Info ---")
    for k, v in report["whois_info"].items():
        print(f"  {k}: {v}")

    print("\n--- SSL Info ---")
    for k, v in report["ssl_info"].items():
        print(f"  {k}: {v}")

    print("\n--- Phishing Risk Analysis ---")
    print(f"  Score: {report['phishing_analysis']['score']}/100")
    print(f"  Risk Level: {report['phishing_analysis']['risk']}")
    print("  Reasons:")
    for reason in report["phishing_analysis"]["reasons"]:
        print(f"    - {reason}")

    print("\n--- Typosquatting Analysis ---")
    for k, v in report["typosquat_analysis"].items():
        print(f"  {k}: {v}")

    print("\n--- Favicon Analysis ---")
    for k, v in report["favicon_analysis"].items():
        print(f"  {k}: {v}")

    print("\n--- Redirect Chain Analysis ---")
    for k, v in report["redirect_analysis"].items():
        print(f"  {k}: {v}")

    print("\n--- Page Content Analysis ---")
    for k, v in report["content_analysis"].items():
        print(f"  {k}: {v}")

    print("\n--- Blacklist Analysis (Google Safe Browsing) ---")
    for k, v in report["blacklist_analysis"].items():
        print(f"  {k}: {v}")

    print("=" * 70)


def main():
    parser = argparse.ArgumentParser(description="Full URL Phishing Analysis Tool")
    parser.add_argument("--url", required=True, help="Analyze karne ke liye URL")
    parser.add_argument("--json", action="store_true", help="JSON format mein output chahiye")
    parser.add_argument(
        "--safe-browsing-key", type=str, default=None,
        help="Google Safe Browsing API key (optional, blacklist check ke liye)"
    )
    parser.add_argument(
        "--export", choices=["csv", "json"], default=None,
        help="Result ko scan_history.csv ya scan_history.json mein save karo"
    )
    args = parser.parse_args()

    report = generate_full_report(args.url, safe_browsing_key=args.safe_browsing_key)

    if args.json:
        print(json.dumps(report, indent=2, default=str))
    else:
        print_full_report(report)

    if args.export:
        # export_to_csv/json ek "list of results" expect karte hain,
        # isliye phishing_analysis ko list mein wrap karke bhejte hain
        result_for_export = [report["phishing_analysis"]]
        if args.export == "csv":
            path = export_to_csv(result_for_export)
        else:
            path = export_to_json(result_for_export)
        print(f"\n[*] Report save ho gayi: {path}")


if __name__ == "__main__":
    main()
