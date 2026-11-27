"""
Feature 6: Report Export (CSV / JSON)
--------------------------------------
Jitne bhi URLs check kiye ho, unka result file mein save karo taaki
baad mein history dekh sako ya kisi ko report bhej sako.

Koi extra library nahi chahiye - 'csv' aur 'json' dono built-in hain.
"""

import csv
import json
from datetime import datetime


def export_to_json(results: list, filepath: str = "scan_history.json") -> str:
    """
    results: list of dictionaries (har ek phishing_detector.analyze_url()
    ka output hai)
    """
    export_data = {
        "exported_at": datetime.now().isoformat(),
        "total_scanned": len(results),
        "results": results,
    }

    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(export_data, f, indent=2, default=str, ensure_ascii=False)

    return filepath


def export_to_csv(results: list, filepath: str = "scan_history.csv") -> str:
    """
    CSV format mein save karta hai - Excel mein khol sakte ho.
    """
    if not results:
        raise ValueError("Export karne ke liye koi results nahi hain")

    # Reasons list hoti hai, CSV ke liye usko string bana denge
    rows = []
    for r in results:
        row = {
            "url": r.get("url"),
            "score": r.get("score"),
            "risk": r.get("risk"),
            "reasons": "; ".join(r.get("reasons", [])),
            "scanned_at": datetime.now().isoformat(),
        }
        rows.append(row)

    fieldnames = ["url", "score", "risk", "reasons", "scanned_at"]

    with open(filepath, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    return filepath


if __name__ == "__main__":
    # Dummy example data (asal mein ye phishing_detector.analyze_url() se aayega)
    sample_results = [
        {
            "url": "http://paypal-secure-login.ru",
            "score": 75,
            "risk": "HIGH RISK",
            "reasons": ["HTTPS missing", "Suspicious keywords mile"],
        },
        {
            "url": "https://www.google.com",
            "score": 0,
            "risk": "LOW RISK",
            "reasons": ["Koi suspicious feature nahi mila"],
        },
    ]

    json_path = export_to_json(sample_results)
    csv_path = export_to_csv(sample_results)

    print(f"JSON report saved: {json_path}")
    print(f"CSV report saved: {csv_path}")
