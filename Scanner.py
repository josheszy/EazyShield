
from urllib.parse import urlparse
from urllib.request import Request, urlopen
from datetime import datetime, timezone
import json
import os
import base64
import ipaddress


# Known URL shortener domains
SHORTENERS = [
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "cutt.ly",
    "shorturl.at",
    "ow.ly",
    "rebrand.ly",
    "buff.ly",
    "goo.su"
]


# Suspicious words often found in phishing URLs
SUSPICIOUS_KEYWORDS = [
    "login",
    "signin",
    "verify",
    "account",
    "password",
    "secure",
    "update",
    "confirm",
    "banking",
    "wallet",
    "reset",
    "authenticate"
]


# URL validation and security checks
def validate_url(url):
    try:
        parsed_url = urlparse(url)

        # Allow only HTTP and HTTPS
        if parsed_url.scheme.lower() not in ["http", "https"]:
            return False, "URL must start with http:// or https://"

        # Require a hostname
        hostname = parsed_url.hostname

        if not hostname:
            return False, "URL must contain a valid hostname"

        hostname = hostname.lower().rstrip(".")

        # Reject URLs containing embedded credentials
        if parsed_url.username or parsed_url.password:
            return False, "URLs containing embedded credentials are not allowed"

        # Reject localhost and internal hostnames
        blocked_hostnames = [
            "localhost",
            "localhost.localdomain"
        ]

        if hostname in blocked_hostnames:
            return False, "Localhost URLs are not allowed"

        if hostname.endswith((".localhost", ".local", ".internal")):
            return False, "Internal hostnames are not allowed"

        # Reject private, reserved, and non-public IP addresses
        try:
            ip_address = ipaddress.ip_address(hostname)

            if not ip_address.is_global:
                return False, "Private or reserved IP addresses are not allowed"

        except ValueError:
            # Hostname is not a literal IP address
            pass

        # Check for malformed port values
        parsed_url.port

        return True, "URL is valid"

    except ValueError:
        return False, "URL format is invalid"


# Check whether a URL uses a known shortener
def check_url_shortener(hostname):
    hostname = hostname.lower()

    return any(
        hostname == shortener or hostname.endswith("." + shortener)
        for shortener in SHORTENERS
    )


# Detect suspicious keywords
def check_suspicious_keywords(url):
    url_lower = url.lower()

    found_keywords = [
        keyword
        for keyword in SUSPICIOUS_KEYWORDS
        if keyword in url_lower
    ]

    return found_keywords


# Check domain registration age using RDAP
def check_domain_age(hostname):
    """
    Uses RDAP to estimate domain registration age.
    Returns None if information is unavailable.
    """

    # Skip IP addresses
    try:
        ipaddress.ip_address(hostname)
        return None
    except ValueError:
        pass

    try:
        request = Request(
            f"https://rdap.org/domain/{hostname}",
            headers={"User-Agent": "EazyShield/1.0"}
        )

        with urlopen(request, timeout=5) as response:
            data = json.loads(response.read().decode())

        registration_date = None

        for event in data.get("events", []):
            if event.get("eventAction") == "registration":
                registration_date = event.get("eventDate")
                break

        if not registration_date:
            return None

        registered = datetime.fromisoformat(
            registration_date.replace("Z", "+00:00")
        )

        current_date = datetime.now(timezone.utc)

        age_days = (current_date - registered).days

        return max(age_days, 0)

    except Exception:
        return None


# Optional VirusTotal integration
def check_virustotal(url):
    """
    Uses VirusTotal API if VT_API_KEY is configured.
    """

    api_key = os.environ.get("VT_API_KEY")

    if not api_key:
        return {
            "status": "Not configured",
            "malicious": 0,
            "suspicious": 0
        }

    try:
        url_id = base64.urlsafe_b64encode(
            url.encode()
        ).decode().strip("=")

        request = Request(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers={
                "x-apikey": api_key,
                "User-Agent": "EazyShield/1.0"
            }
        )

        with urlopen(request, timeout=8) as response:
            data = json.loads(response.read().decode())

        stats = data["data"]["attributes"]["last_analysis_stats"]

        return {
            "status": "Available",
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0)
        }

    except Exception:
        return {
            "status": "Unavailable",
            "malicious": 0,
            "suspicious": 0
        }


# Main URL analysis engine
def analyze_url(url):
    score = 0
    reasons = []

    parsed_url = urlparse(url)
    hostname = parsed_url.hostname or ""

    # HTTPS check
    if parsed_url.scheme.lower() != "https":
        score += 1
        reasons.append("URL does not use HTTPS")

    # IP address hostname check
    try:
        ipaddress.ip_address(hostname)

        score += 2
        reasons.append("Hostname is an IP address")

    except ValueError:
        pass

    # URL length check
    if len(url) > 75:
        score += 1
        reasons.append("URL is unusually long")

    # Suspicious keyword detection
    keywords = check_suspicious_keywords(url)

    if keywords:
        score += 1
        reasons.append(
            "Suspicious keywords detected: " + ", ".join(keywords)
        )

    # URL shortener detection
    is_shortened = check_url_shortener(hostname)

    if is_shortened:
        score += 1
        reasons.append("URL uses a known URL shortening service")

    # Domain age check
    domain_age_days = check_domain_age(hostname)

    if domain_age_days is not None and domain_age_days < 30:
        score += 2
        reasons.append("Domain was registered less than 30 days ago")

    # VirusTotal threat intelligence
    threat_intelligence = check_virustotal(url)

    if threat_intelligence["malicious"] > 0:
        score += 4
        reasons.append("VirusTotal reports malicious detections")

    if threat_intelligence["suspicious"] > 0:
        score += 2
        reasons.append("VirusTotal reports suspicious detections")

    # Risk classification
    if score >= 5:
        risk = "High"
    elif score >= 2:
        risk = "Medium"
    else:
        risk = "Low"

    return {
        "url": url,
        "score": score,
        "risk": risk,
        "reasons": reasons,
        "domain_age_days": domain_age_days,
        "is_shortened": is_shortened,
        "keywords": keywords,
        "threat_intelligence": threat_intelligence
    }


# Run scanner directly from terminal
if __name__ == "__main__":
    test_url = input("Enter a URL to analyze: ").strip()

    is_valid, message = validate_url(test_url)

    if is_valid:
        result = analyze_url(test_url)

        print("\n--- Eazy Shield Scan Results ---")
        print("URL:", result["url"])
        print("Risk Level:", result["risk"])
        print("Risk Score:", result["score"])
        print("Domain Age:", result["domain_age_days"])
        print("URL Shortener:", result["is_shortened"])
        print("VirusTotal:", result["threat_intelligence"])

        print("\nReasons:")

        for reason in result["reasons"]:
            print("-", reason)

    else:
        print("\nInvalid URL:", message)
