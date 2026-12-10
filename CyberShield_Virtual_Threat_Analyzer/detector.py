
"""Cyber Shield's safe, non-executing threat analysis engine.

Important safety design:
- Never opens or downloads a user-supplied URL.
- Never follows redirects or submits forms.
- QR images are decoded locally in memory.
- Optional reputation checks contact only Google's Web Risk API endpoint.
"""
import os
import re
import ipaddress
import json
import urllib.parse
import urllib.request
import urllib.error
from urllib.parse import urlsplit

URL_PATTERN = re.compile(
    r'(?:hxxps?://|https?://|www\.)[^\s<>"\']+|'
    r'(?:[a-z0-9-]+\.)+[a-z]{2,}(?:/[^\s<>"\']*)?',
    re.IGNORECASE
)

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rb.gy", "goo.su", "ow.ly"}

SCAM_PATTERNS = [
    ("delivery", re.compile(r'\b(parcel|package|shipment|delivery|courier)\b.{0,100}\b(could not be delivered|failed|held|return|returned|address|redeliver|reschedule)\b|\b(update|confirm|verify)\b.{0,60}\b(address|delivery details)\b', re.I), 3,
     "The message uses a parcel-delivery problem to push you to update or confirm personal details."),
    ("otp", re.compile(r'\b(share|send|provide|enter|confirm)\b.{0,35}\b(otp|one[- ]time password|verification code|upi pin|pin)\b', re.I), 5,
     "The message asks for a one-time code, PIN or other authentication secret."),
    ("bank_kyc", re.compile(r'\b(kyc|bank account|account)\b.{0,80}\b(block|blocked|suspend|suspended|expire|update|verify)\b|\b(update|complete|verify)\b.{0,50}\b(kyc|pan|bank details)\b', re.I), 3,
     "The message uses an account or KYC warning to pressure the recipient."),
    ("digital_arrest", re.compile(r'\b(digital arrest|under surveillance|police case|cbi|customs officer|arrest warrant)\b', re.I), 5,
     "The message uses threats or claims of law-enforcement action to frighten the recipient."),
    ("prize_fee", re.compile(r'\b(prize|winner|won|lottery|reward|cashback)\b.{0,100}\b(fee|tax|processing|payment|claim)\b|\b(pay|payment)\b.{0,60}\b(claim|release)\b.{0,30}\b(prize|reward|parcel)\b', re.I), 3,
     "The message combines a reward or delivery claim with a payment request."),
    ("remote_access", re.compile(r'\b(anydesk|teamviewer|remote access|screen sharing app)\b', re.I), 3,
     "The message mentions remote-access software. Do not install it or share access unless you independently trust the support request."),
    ("electricity", re.compile(r'\b(electricity|power)\b.{0,80}\b(disconnect|disconnection|cut off|suspend)\b', re.I), 3,
     "The message threatens an electricity disconnection and may be using urgency to prompt payment."),
    ("job_fee", re.compile(r'\b(job|work from home|part[- ]time|recruitment)\b.{0,100}\b(registration fee|training fee|security deposit|processing fee)\b', re.I), 3,
     "The message appears to combine a job offer with an upfront fee."),
]

URGENT = re.compile(r'\b(urgent|immediately|right now|within \d+ hours?|expires today|avoid.{0,20}(block|return|suspension))\b', re.I)
SENSITIVE = re.compile(r'\b(otp|password|upi pin|card number|cvv|bank details|aadhaar|pan number)\b', re.I)

def normalize_defanged(text):
    """Convert common human-defanged URL forms to parseable URLs."""
    value = text.strip()
    value = re.sub(r'(?i)\bhxxps://', 'https://', value)
    value = re.sub(r'(?i)\bhxxp://', 'http://', value)
    value = re.sub(r'(?i)\[(?:dot|\.|period)\]|\((?:dot|\.|period)\)|\{(?:dot|\.|period)\}', '.', value)
    value = re.sub(r'(?i)\s+\[dot\]\s+', '.', value)
    return value

def extract_urls(text):
    normalized = normalize_defanged(text)
    found = []
    for match in URL_PATTERN.finditer(normalized):
        candidate = match.group(0).rstrip(".,;!?)\\]}'\"")
        if candidate and candidate not in found:
            found.append(candidate)
    return found

def _parse_url(raw):
    candidate = normalize_defanged(raw)
    if candidate.lower().startswith("www."):
        candidate = "https://" + candidate
    if not re.match(r'(?i)^https?://', candidate):
        candidate = "https://" + candidate
    return urlsplit(candidate)

def analyse_url(raw_url):
    reasons, observations = [], []
    score = 0
    try:
        parsed = _parse_url(raw_url)
        host = (parsed.hostname or "").lower().rstrip(".")
        if not host:
            return 0, ["The URL could not be parsed."], []
        if parsed.scheme not in ("http", "https"):
            return 4, ["The address uses an unexpected or unsupported URL scheme."], []
        if host in {"localhost", "127.0.0.1", "::1"}:
            return 0, [], ["This is a local address; no connection was made to it."]
        try:
            ipaddress.ip_address(host)
            score += 2
            reasons.append("The link uses a raw IP address instead of a normal domain name.")
        except ValueError:
            pass
        if "@" in parsed.netloc:
            score += 4
            reasons.append("The URL contains an @ sign that may disguise its actual destination.")
        if "xn--" in host:
            score += 2
            reasons.append("The domain uses encoded characters that can imitate familiar names.")
        if host in SHORTENERS:
            score += 1
            reasons.append("The link uses a URL-shortening service, so its final destination is hidden.")
        if parsed.scheme == "http":
            observations.append("The link uses HTTP rather than encrypted HTTPS. This alone does not prove fraud.")
        suspicious_terms = ("login", "verify", "wallet", "claim", "kyc", "refund", "delivery", "payment", "secure")
        found = [term for term in suspicious_terms if term in (host + parsed.path).lower()]
        if found:
            observations.append("The address contains sensitive-action wording: " + ", ".join(found) + ". This alone does not prove fraud.")
        if len(host.split(".")) > 4:
            observations.append("The domain has several subdomain levels; inspect the registered domain carefully.")
    except Exception:
        observations.append("The URL could not be fully interpreted. Treat it as unverified.")
    return score, reasons, observations

def check_web_risk(url):
    """Optional reputation check. Sends the URL only to Google's Web Risk API."""
    api_key = os.environ.get("GOOGLE_WEBRISK_API_KEY", "").strip()
    if not api_key:
        return {"available": False, "matched": False, "message": "Live reputation lookup is not configured."}
    params = [
        ("threatTypes", "MALWARE"),
        ("threatTypes", "SOCIAL_ENGINEERING"),
        ("threatTypes", "UNWANTED_SOFTWARE"),
        ("uri", url),
        ("key", api_key),
    ]
    endpoint = "https://webrisk.googleapis.com/v1/uris:search?" + urllib.parse.urlencode(params)
    request = urllib.request.Request(endpoint, headers={"Accept": "application/json"}, method="GET")
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            data = json.loads(response.read(65536).decode("utf-8"))
        threat = data.get("threat", {})
        types = threat.get("threatTypes", [])
        return {"available": True, "matched": bool(types), "types": types,
                "message": ("Google Web Risk reported: " + ", ".join(types)) if types else
                "No match was returned by Google Web Risk. This is not proof that the URL is safe."}
    except Exception:
        return {"available": False, "matched": False, "message": "Live reputation lookup could not be completed; result remains unverified."}

def analyse_input(user_input, qr_payload=None):
    text = (user_input or "").strip()
    if qr_payload:
        text = (text + "\n" + qr_payload).strip()
    if not text:
        return {"status":"UNVERIFIED","risk_score":0,"reasons":["No message, link or QR content was provided."],
                "observations":[],"recommendations":["Paste a message or link, or upload a QR image."],"urls":[]}

    normalized = normalize_defanged(text)
    urls = extract_urls(normalized)
    score, reasons, observations = 0, [], []
    for url in urls:
        url_score, url_reasons, url_observations = analyse_url(url)
        score += url_score
        reasons.extend(url_reasons)
        observations.extend(url_observations)

    for _, pattern, weight, explanation in SCAM_PATTERNS:
        if pattern.search(normalized):
            score += weight
            reasons.append(explanation)

    if URGENT.search(normalized) and (urls or SENSITIVE.search(normalized)):
        score += 1
        reasons.append("The message combines urgency with a link or sensitive-information context.")

    reputation = []
    for url in urls[:3]:
        rep = check_web_risk(url)
        reputation.append(rep)
        if rep.get("matched"):
            score += 6
            reasons.append("A threat-intelligence service lists this URL as " + ", ".join(rep.get("types", [])) + ".")

    reasons = list(dict.fromkeys(reasons))
    observations = list(dict.fromkeys(observations))
    if score >= 3:
        status = "SUSPICIOUS"
        recommendations = ["Do not open the link, scan-to-pay or install anything from this message.",
                           "Do not share OTPs, passwords, PINs or banking details.",
                           "Verify the claim using the organisation's official app or website."]
    elif urls and any(not r.get("available") for r in reputation):
        status = "UNVERIFIED"
        recommendations = ["No decisive threat match was available. Do not treat this as safe.",
                           "Open the organisation's official app or type its known website address yourself."]
    elif urls and reputation and all(r.get("available") and not r.get("matched") for r in reputation):
        status = "SAFE"
        recommendations = ["No known threat was returned by the reputation check.",
                           "This is not a guarantee. Check the sender and the requested action before proceeding."]
    elif not urls and not reasons:
        status = "UNVERIFIED"
        observations.append("No URL was included. Message-only checks cannot establish that a sender is genuine.")
        recommendations = ["No clear scam pattern was found, but the sender has not been verified."]
    else:
        status = "UNVERIFIED"
        recommendations = ["Treat this as unverified until you confirm it independently.",
                           "Do not share sensitive information or make payments under pressure."]

    if not reasons:
        reasons.append("No strong scam pattern was identified by the local checks.")
    return {"status":status,"risk_score":score,"reasons":reasons,
            "observations":observations,"recommendations":recommendations,
            "urls":urls,"reputation":reputation}
