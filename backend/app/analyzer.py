import ipaddress, re
from urllib.parse import urlsplit

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly"}
BRANDS = {"paypal", "google", "microsoft", "apple", "amazon", "facebook", "instagram", "netflix", "bankofamerica"}
KEYWORDS = {"login", "verify", "secure", "wallet", "free", "update", "account", "password"}

def analyse_url(raw: str):
    value = raw.strip()
    if not re.match(r"^https?://", value, re.I):
        raise ValueError("URL must begin with http:// or https://")
    if any(ch.isspace() for ch in value):
        raise ValueError("URL cannot contain whitespace")
    parsed = urlsplit(value)
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host or "." not in host and host != "localhost":
        raise ValueError("Enter a valid fully-qualified URL")
    factors = []
    try:
        ipaddress.ip_address(host)
        factors.append({"name": "Host is an IP address", "points": 30})
    except ValueError:
        pass
    if "xn--" in host:
        factors.append({"name": "Punycode in host", "points": 25})
    if "@" in value:
        factors.append({"name": "@ character in URL", "points": 20})
    labels = host.split(".")
    if len(labels) - 2 > 3:
        factors.append({"name": "More than 3 subdomains", "points": 10})
    if host in SHORTENERS:
        factors.append({"name": "URL shortener domain", "points": 15})
    keyword_hits = [word for word in KEYWORDS if word in value.lower()]
    keyword_points = min(20, len(keyword_hits) * 10)
    if keyword_points:
        factors.append({"name": "Suspicious keywords: " + ", ".join(sorted(keyword_hits)), "points": keyword_points})
    if parsed.scheme.lower() != "https":
        factors.append({"name": "No HTTPS", "points": 10})
    # Conservative brand-lookalike heuristic for demo: edit distance 1-2 against known brand labels.
    host_label = labels[0]
    def distance(a, b):
        prev = list(range(len(b) + 1))
        for i, ca in enumerate(a, 1):
            cur = [i]
            for j, cb in enumerate(b, 1): cur.append(min(cur[-1] + 1, prev[j] + 1, prev[j-1] + (ca != cb)))
            prev = cur
        return prev[-1]
    lookalikes = [brand for brand in BRANDS if host_label != brand and distance(host_label, brand) in (1, 2)]
    if lookalikes:
        factors.append({"name": "Possible look-alike brand: " + ", ".join(lookalikes[:2]), "points": 35})
    score = min(100, sum(x["points"] for x in factors))
    severity = "Low" if score < 30 else "Medium" if score < 60 else "High" if score < 80 else "Critical"
    recommendation = "No obvious indicators found; still verify the sender before opening." if severity == "Low" else "Be cautious and verify the destination through an official website." if severity == "Medium" else "Do not open this link. Report it to your security team for review."
    return {"score": score, "severity": severity, "factors": factors, "recommendation": recommendation}
