"""
Phishing Detector - Command Line Interface
--------------------------------------------
Usage:
    python detector_cli.py --url "http://example.com"
    python detector_cli.py --file urls.txt
"""

import argparse
from phishing_detector import analyze_url, print_report


def check_single_url(url: str) -> None:
    result = analyze_url(url)
    print_report(result)


def check_file(filepath: str) -> None:
    """Reads a text file with one URL per line and checks each one."""
    try:
        with open(filepath, "r") as f:
            urls = [line.strip() for line in f if line.strip()]
    except FileNotFoundError:
        print(f"Error: '{filepath}' file nahi mili.")
        return

    print(f"Total {len(urls)} URLs check ki ja rahi hain...\n")
    high_risk_count = 0

    for url in urls:
        result = analyze_url(url)
        print_report(result)
        print()
        if result["score"] >= 60:
            high_risk_count += 1

    print(f"\nSummary: {high_risk_count}/{len(urls)} URLs HIGH RISK pai gayi.")


def main():
    parser = argparse.ArgumentParser(
        description="Phishing URL Detector - URL ko analyze karke risk score deta hai"
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--url", type=str, help="Ek single URL check karne ke liye")
    group.add_argument(
        "--file", type=str, help="Text file jisme multiple URLs hain (one per line)"
    )

    args = parser.parse_args()

    if args.url:
        check_single_url(args.url)
    elif args.file:
        check_file(args.file)


if __name__ == "__main__":
    main()
