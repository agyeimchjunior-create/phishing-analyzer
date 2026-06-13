"""
Analyzer module for Phishing Awareness Analyzer.

Provides a single analyze(text, sender=None) function that returns a result
dictionary describing detected indicators and a risk score. This module is
importable and can be tested without GUI dependencies.
"""
import re
from datetime import datetime
from urllib.parse import urlparse


def analyze(text: str, sender: str = None) -> dict:
    """
    Analyze a message for phishing indicators.

    Args:
        text: The message text to analyze.
        sender: Optional sender email/address for spoofing heuristics.

    Returns:
        dict: structured analysis result with keys similar to the GUI app.
    """
    suspicious_keywords = [
        "urgent", "verify", "login", "suspended", "password",
        "account locked", "otp", "click here",
    ]

    current_flags = []
    lower = (text or "").lower()

    # Keywords
    keywords_found = [kw for kw in suspicious_keywords if kw in lower]
    for kw in keywords_found:
        current_flags.append(f"Suspicious keyword detected: '{kw}'")

    # URLs
    urls = re.findall(r"(https?://\S+|www\.\S+)", text or "")
    url_domains = []
    fake_domains = []
    ip_links = []
    for raw in urls:
        candidate = raw if raw.startswith('http') else 'http://' + raw
        try:
            parsed = urlparse(candidate)
            domain = parsed.netloc.lower()
        except Exception:
            domain = raw.lower()
        url_domains.append(domain)
        if domain.startswith('xn--'):
            fake_domains.append(domain)
            current_flags.append(f"Punycode/IDN domain detected: {domain}")
        if re.match(r"^\d+\.\d+\.\d+\.\d+$", domain) or re.match(r"^\d+\.\d+\.\d+\.\d+:\d+", domain):
            ip_links.append(domain)
            current_flags.append(f"IP address used in link: {domain}")
        label = domain.split('.')[0]
        if any(ch.isdigit() for ch in label) or '-' in label or len(label) > 30:
            fake_domains.append(domain)
            current_flags.append(f"Suspicious-looking domain label: {domain}")

    # Requests for credentials
    creds_patterns = ["password", "passcode", "ssn", "credit card", "account number", "credentials", "pin"]
    creds_found = [p for p in creds_patterns if p in lower]
    if creds_found:
        current_flags.append("Request for credentials or personal information detected")

    # Urgency
    urgency_patterns = ["urgent", "immediately", "asap", "verify", "suspended", "locked", "action required", "deadline"]
    urgency_found = [p for p in urgency_patterns if p in lower]
    if urgency_found:
        current_flags.append("Urgent/pressure language detected")

    # Spoofed sender heuristic
    spoof_likelihood = "Unknown"
    if sender and '@' in sender:
        try:
            s_domain = sender.split('@')[-1].lower()
            if url_domains and all(s_domain not in d for d in url_domains):
                spoof_likelihood = "Possible"
                current_flags.append("Potential spoofed sender (sender domain mismatch with links)")
            else:
                spoof_likelihood = "Low"
        except Exception:
            spoof_likelihood = "Unknown"

    # Risk scoring heuristics
    score = 0
    score += len(keywords_found) * 4
    score += len(urls) * 8
    score += len(fake_domains) * 18
    score += len(ip_links) * 10
    score += len(creds_found) * 22
    score += len(urgency_found) * 8
    if spoof_likelihood == "Possible":
        score += 15
    score = min(100, score)

    if score <= 30:
        level = ("Safe", "#66ff66")
        cat = 'safe'
    elif score <= 70:
        level = ("Suspicious", "#FFD700")
        cat = 'suspicious'
    else:
        level = ("Malicious", "#ff4d4d")
        cat = 'malicious'

    recs = []
    if urls:
        recs.append("Do not click the link(s).")
    recs += ["Verify sender identity.", "Report to your security team.", "Delete the message if confirmed malicious.", "Do not share credentials."]

    result = {
        'score': score,
        'level': level[0],
        'color': level[1],
        'keywords': keywords_found,
        'urls': urls,
        'url_domains': url_domains,
        'fake_domains': fake_domains,
        'ip_links': ip_links,
        'creds_found': creds_found,
        'urgency_found': urgency_found,
        'spoof_likelihood': spoof_likelihood,
        'flags': current_flags,
        'recommendations': recs,
        'timestamp': datetime.now().isoformat(),
        'category': cat,
    }

    return result
