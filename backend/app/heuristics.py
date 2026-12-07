import re
from urllib.parse import urlparse
import tldextract
from app.schemas import HeuristicReport

URL_REGEX = re.compile(r"https?://[^\s<>\"']+|www\.[^\s<>\"']+", re.IGNORECASE)
IP_HOST_REGEX = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")

RISKY_TLDS = {
    "xyz", "top", "club", "work", "click", "link", "gq", "tk", "ml", "cf", "ga", "buzz", "support", "zip"
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rb.gy", "cutt.ly", "shorturl.at"
}

TARGETED_BRANDS = {
    "sbi", "hdfc", "icici", "axis", "paytm", "phonepe", "gpay", "upi",
    "google", "microsoft", "apple", "amazon", "paypal", "netflix", "instagram", "whatsapp"
}

URGENCY_WORDS = [
    "urgent", "immediately", "verify your account", "suspended", "unauthorized",
    "click below", "act now", "24 hours", "password expire", "security alert",
    "kyc update", "kyc has expired", "bank account blocked", "claim your prize", "lottery"
]


def run_heuristics(text: str) -> HeuristicReport:
    urls = list(set(URL_REGEX.findall(text)))
    ip_urls = []
    bad_tlds = []
    tech_flags = []
    points = 0

    for raw_url in urls:
        normalized = raw_url if raw_url.startswith(("http://", "https://")) else f"http://{raw_url}"
        parsed = urlparse(normalized)
        hostname = parsed.hostname or ""
        extracted = tldextract.extract(normalized)
        registered_domain = f"{extracted.domain}.{extracted.suffix}".lower() if extracted.suffix else hostname.lower()

        # 1. Raw IP address host check
        if IP_HOST_REGEX.match(hostname):
            ip_urls.append(raw_url)
            tech_flags.append(f"Raw IP address host used instead of domain: {hostname}")
            points += 35

        # 2. '@' credential/redirect obfuscation check
        if "@" in parsed.netloc:
            tech_flags.append(f"'@' symbol obfuscation in URL authority: {raw_url}")
            points += 35

        # 3. Punycode / Homograph attack check
        if "xn--" in hostname.lower():
            tech_flags.append(f"Punycode/IDN homograph domain detected: {hostname}")
            points += 35

        # 4. URL shortener check
        if registered_domain in URL_SHORTENERS:
            tech_flags.append(f"URL shortener hides true destination: {registered_domain}")
            points += 20

        # 5. Risky TLD check
        if extracted.suffix.lower() in RISKY_TLDS:
            bad_tlds.append(registered_domain)
            tech_flags.append(f"High-risk top-level domain (.{extracted.suffix})")
            points += 20

        # 6. Brand impersonation inside subdomain (e.g., sbi-login.verify-user.com)
        subdomain_lower = extracted.subdomain.lower()
        for brand in TARGETED_BRANDS:
            if brand in subdomain_lower and extracted.domain.lower() != brand:
                tech_flags.append(f"Brand '{brand}' spoofed inside subdomain: {hostname}")
                points += 30
                break

        # 7. Excessive subdomains or hyphen-heavy domain
        if extracted.subdomain and len(extracted.subdomain.split(".")) >= 3:
            tech_flags.append(f"Excessive subdomain depth ({len(extracted.subdomain.split('.'))} levels)")
            points += 15

        if extracted.domain.count("-") >= 2:
            tech_flags.append(f"Multiple hyphens in domain name: {extracted.domain}")
            points += 15

    lower_text = text.lower()
    found_keywords = [kw for kw in URGENCY_WORDS if kw in lower_text]
    points += min(len(found_keywords) * 10, 30)

    return HeuristicReport(
        extracted_urls=urls,
        ip_based_urls=ip_urls,
        suspicious_tlds=bad_tlds,
        technical_flags=list(set(tech_flags)),
        urgency_keywords_found=found_keywords,
        heuristic_risk_points=min(points, 100),
    )