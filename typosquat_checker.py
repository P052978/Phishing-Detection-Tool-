"""
Feature 1: Typosquatting Detection
--------------------------------------
Checks karta hai ki domain kisi popular/trusted brand se kitna milta-julta
hai (e.g. "gooogle.com" vs "google.com"). Isse detect karne ke liye
Levenshtein Distance algorithm use hota hai - ye batata hai ki ek string
ko dusri string banane ke liye kitne character changes (insert/delete/
replace) chahiye.

Koi internet connection nahi chahiye isme - pure string comparison hai.
"""

# Popular brands jo commonly phishing attacks mein target hote hain
POPULAR_DOMAINS = [
    "google.com", "facebook.com", "amazon.com", "paypal.com",
    "apple.com", "microsoft.com", "netflix.com", "instagram.com",
    "whatsapp.com", "linkedin.com", "twitter.com", "ebay.com",
    "bankofamerica.com", "chase.com", "wellsfargo.com",
]


def levenshtein_distance(s1: str, s2: str) -> int:
    """
    Do strings ke beech minimum edit distance nikalta hai.
    Dynamic programming approach - ek 2D table banate hain.
    """
    if len(s1) < len(s2):
        return levenshtein_distance(s2, s1)

    if len(s2) == 0:
        return len(s1)

    previous_row = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row

    return previous_row[-1]


def check_typosquatting(domain: str, threshold: int = 2) -> dict:
    """
    Domain ko har popular brand se compare karta hai.
    Agar edit distance threshold se kam hai (lekin 0 nahi, matlab exact
    match nahi hai), toh ye typosquatting ho sakta hai.
    """
    domain = domain.lower().strip()
    matches = []

    for brand in POPULAR_DOMAINS:
        distance = levenshtein_distance(domain, brand)

        # Exact match hai toh ye khud wahi legitimate site hai, skip karo
        if distance == 0:
            return {
                "is_typosquat": False,
                "matched_brand": brand,
                "distance": 0,
                "note": "Ye khud legitimate domain hai",
            }

        # Chhoti si distance (1-2 characters different) = suspicious
        if distance <= threshold:
            matches.append({"brand": brand, "distance": distance})

    matches.sort(key=lambda x: x["distance"])

    if matches:
        return {
            "is_typosquat": True,
            "closest_match": matches[0]["brand"],
            "distance": matches[0]["distance"],
            "all_similar_matches": matches,
        }

    return {
        "is_typosquat": False,
        "closest_match": None,
        "distance": None,
        "note": "Koi popular brand se match nahi mila",
    }


if __name__ == "__main__":
    test_domains = [
        "google.com",
        "gooogle.com",
        "paypa1.com",
        "arnazon.com",
        "facebok.com",
        "mycompany.com",
    ]

    for d in test_domains:
        result = check_typosquatting(d)
        print(f"Domain: {d}")
        print(f"  Result: {result}")
        print()
