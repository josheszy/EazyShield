from urllib.parse import urlparse
from urllib.request import Request, urlopen
from datetime import datetime, timezone
import json
import os
import base64
import ipaddress
import re


# Known URL shortener domains
SHORTENERS = [
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly",
    "shorturl.at", "ow.ly", "rebrand.ly", "buff.ly", "goo.su"
]

# Suspicious words often found in phishing URLs
SUSPICIOUS_KEYWORDS = [
    "login", "signin", "verify", "account", "password", "secure",
    "update", "confirm", "banking", "wallet", "reset", "authenticate"
]

MAX_URL_LENGTH = 2048


def validate_url(url):
    """Validate a URL for Eazy Shield's preliminary, non-invasive assessment."""
    if not isinstance(url, str) or not url:
        return False, "Please enter a URL"

    if len(url) > MAX_URL_LENGTH:
        return False, f"URL must be {MAX_URL_LENGTH} characters or fewer"

    # Reject whitespace/control characters rather than silently normalizing them.
    if any(ord(char) <= 32 or ord(char) == 127 for char in url):
        return False, "URL must not contain whitespace or control characters"

    try:
        parsed_url = urlparse(url)

        if parsed_url.scheme.lower() not in ("http", "https"):
            return False, "URL must start with http:// or https://"

        hostname = parsed_url.hostname
        if not hostname:
            return False, "URL must contain a valid hostname"

        hostname = hostname.lower().rstrip(".")

        if parsed_url.username is not None or parsed_url.password is not None:
            return False, "URLs containing embedded credentials are not allowed"

        blocked_hostnames = {"localhost", "localhost.localdomain"}
        if hostname in blocked_hostnames:
            return False, "Localhost URLs are not allowed"

        if hostname.endswith((".localhost", ".local", ".internal")):
            return False, "Internal hostnames are not allowed"

        try:
            ip_address = ipaddress.ip_address(hostname)
            if not ip_address.is_global:
                return False, "Private or reserved IP addresses are not allowed"
        except ValueError:
            # Validate DNS hostname syntax after IDNA normalization.
            try:
                ascii_hostname = hostname.encode("idna").decode("ascii")
            except UnicodeError:
                return False, "Hostname is invalid"

            if len(ascii_hostname) > 253:
                return False, "Hostname is too long"

            labels = ascii_hostname.split(".")
            if len(labels) < 2:
                return False, "A public hostname must contain a domain suffix"

            label_pattern = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")
            if any(not label_pattern.fullmatch(label) for label in labels):
                return False, "Hostname format is invalid"

        # Accessing .port raises ValueError for malformed/out-of-range ports.
        parsed_url.port

        return True, "URL is valid"

    except ValueError:
        return False, "URL format is invalid"


def check_url_shortener(hostname):
    hostname = (hostname or "").lower().rstrip(".")
    return any(
        hostname == shortener or hostname.endswith("." + shortener)
        for shortener in SHORTENERS
    )


def check_suspicious_keywords(url):
    url_lower = url.lower()
    return [
        keyword for keyword in SUSPICIOUS_KEYWORDS
        if keyword in url_lower
    ]


def check_domain_age(hostname):
    """Use RDAP to estimate domain registration age; return None if unavailable."""
    if not hostname:
        return None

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
            data = json.loads(response.read().decode("utf-8"))

        registration_date = next(
            (
                event.get("eventDate")
                for event in data.get("events", [])
                if event.get("eventAction") == "registration"
            ),
            None
        )

        if not registration_date:
            return None

        registered = datetime.fromisoformat(
            registration_date.replace("Z", "+00:00")
        )
        age_days = (datetime.now(timezone.utc) - registered).days
        return max(age_days, 0)

    except Exception:
        # RDAP is optional; unavailable data must not stop the scan.
        return None


def check_virustotal(url):
    """Query VirusTotal only when VT_API_KEY is configured."""
    api_key = os.environ.get("VT_API_KEY")
    if not api_key:
        return {
            "status": "Not configured",
            "malicious": 0,
            "suspicious": 0
        }

    try:
        url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode().strip("=")
        request = Request(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers={
                "x-apikey": api_key,
                "User-Agent": "EazyShield/1.0"
            }
        )

        with urlopen(request, timeout=8) as response:
            data = json.loads(response.read().decode("utf-8"))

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


def analyze_url(url):
    """Calculate heuristic risk indicators for a URL already validated."""
    is_valid, message = validate_url(url)
    if not is_valid:
        raise ValueError(message)

    score = 0
    reasons = []
    parsed_url = urlparse(url)
    hostname = (parsed_url.hostname or "").lower().rstrip(".")

    if parsed_url.scheme.lower() != "https":
        score += 1
        reasons.append("URL does not use HTTPS")

    try:
        ipaddress.ip_address(hostname)
        score += 2
        reasons.append("Hostname is an IP address")
    except ValueError:
        pass

    if len(url) > 75:
        score += 1
        reasons.append("URL is unusually long")

    keywords = check_suspicious_keywords(url)
    if keywords:
        score += 1
        reasons.append("Suspicious keywords detected: " + ", ".join(keywords))

    is_shortened = check_url_shortener(hostname)
    if is_shortened:
        score += 1
        reasons.append("URL uses a known URL shortening service")

    domain_age_days = check_domain_age(hostname)
    if domain_age_days is not None and domain_age_days < 30:
        score += 2
        reasons.append("Domain was registered less than 30 days ago")

    threat_intelligence = check_virustotal(url)
    if threat_intelligence["malicious"] > 0:
        score += 4
        reasons.append("VirusTotal reports malicious detections")
    if threat_intelligence["suspicious"] > 0:
        score += 2
        reasons.append("VirusTotal reports suspicious detections")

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
