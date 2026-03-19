"""
Password Analyser with Breach Check
Flask backend — analyses password strength and checks HaveIBeenPwned.
"""

import hashlib
import math
import re
import string

import requests
from flask import Flask, jsonify, render_template, request

app = Flask(__name__)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

COMMON_PASSWORDS = {
    "password", "123456", "12345678", "qwerty", "abc123", "monkey", "master",
    "dragon", "111111", "baseball", "iloveyou", "trustno1", "sunshine",
    "letmein", "football", "shadow", "123456789", "password1", "password123",
    "welcome", "admin", "login", "princess", "solo", "passw0rd", "starwars",
}

COMMON_PATTERNS = [
    r"(.)\1{2,}",            # repeated chars  aaa
    r"(012|123|234|345|456|567|678|789|890)",  # sequential digits
    r"(abc|bcd|cde|def|efg|fgh|ghi|hij|ijk|jkl|klm|lmn|mno|nop|"
    r"opq|pqr|qrs|rst|stu|tuv|uvw|vwx|wxy|xyz)",  # sequential letters
    r"(qwerty|asdf|zxcv|wasd)",  # keyboard patterns
]


def _charset_size(password: str) -> int:
    """Return the effective character-set size for entropy calculation."""
    size = 0
    if re.search(r"[a-z]", password):
        size += 26
    if re.search(r"[A-Z]", password):
        size += 26
    if re.search(r"\d", password):
        size += 10
    if re.search(r"[^\w\s]", password) or re.search(r"_", password):
        size += 32
    if re.search(r"\s", password):
        size += 1
    return size or 1


def _entropy(password: str) -> float:
    """Shannon entropy in bits."""
    length = len(password)
    if length == 0:
        return 0.0
    return round(length * math.log2(_charset_size(password)), 2)


def _crack_time(entropy_bits: float) -> str:
    """Rough estimate assuming 10 billion guesses / sec (modern GPU cluster)."""
    if entropy_bits <= 0:
        return "Instant"
    seconds = (2 ** entropy_bits) / 10_000_000_000
    if seconds < 1:
        return "Instant"
    if seconds < 60:
        return f"{seconds:.1f} seconds"
    minutes = seconds / 60
    if minutes < 60:
        return f"{minutes:.1f} minutes"
    hours = minutes / 60
    if hours < 24:
        return f"{hours:.1f} hours"
    days = hours / 24
    if days < 365:
        return f"{days:.1f} days"
    years = days / 365.25
    if years < 1_000:
        return f"{years:.1f} years"
    if years < 1_000_000:
        return f"{years/1_000:.1f} thousand years"
    if years < 1_000_000_000:
        return f"{years/1_000_000:.1f} million years"
    return f"{years/1_000_000_000:.1f} billion years"


def _has_patterns(password: str) -> bool:
    lower = password.lower()
    for pat in COMMON_PATTERNS:
        if re.search(pat, lower):
            return True
    return False


def analyse_password(password: str) -> dict:
    """Return a full analysis dict for the given password."""
    length = len(password)

    # Criteria ----------------------------------------------------------------
    has_lower = bool(re.search(r"[a-z]", password))
    has_upper = bool(re.search(r"[A-Z]", password))
    has_digit = bool(re.search(r"\d", password))
    has_symbol = bool(re.search(r"[^\w\s]|_", password))
    is_common = password.lower() in COMMON_PASSWORDS
    has_pattern = _has_patterns(password)

    criteria = [
        {"label": "At least 8 characters",       "met": length >= 8},
        {"label": "At least 12 characters",      "met": length >= 12},
        {"label": "At least 16 characters",      "met": length >= 16},
        {"label": "Contains lowercase letter",   "met": has_lower},
        {"label": "Contains uppercase letter",   "met": has_upper},
        {"label": "Contains digit",              "met": has_digit},
        {"label": "Contains special character",  "met": has_symbol},
        {"label": "Not a common password",       "met": not is_common},
        {"label": "No obvious patterns",         "met": not has_pattern},
    ]

    # Score (0-100) -----------------------------------------------------------
    score = 0
    if length >= 8:
        score += 15
    if length >= 12:
        score += 10
    if length >= 16:
        score += 10
    if has_lower:
        score += 10
    if has_upper:
        score += 10
    if has_digit:
        score += 10
    if has_symbol:
        score += 15
    if not is_common:
        score += 10
    if not has_pattern:
        score += 10

    # Cap at 100
    score = min(score, 100)

    # Penalise very short passwords
    if length < 4:
        score = min(score, 10)
    elif length < 6:
        score = min(score, 25)

    # Label
    if score >= 90:
        label = "Very Strong"
    elif score >= 70:
        label = "Strong"
    elif score >= 50:
        label = "Good"
    elif score >= 30:
        label = "Fair"
    else:
        label = "Weak"

    # Entropy
    ent = _entropy(password)

    # Suggestions -------------------------------------------------------------
    suggestions = []
    if length < 12:
        suggestions.append("Use at least 12 characters for better security.")
    if not has_upper:
        suggestions.append("Add uppercase letters (A-Z).")
    if not has_lower:
        suggestions.append("Add lowercase letters (a-z).")
    if not has_digit:
        suggestions.append("Add numbers (0-9).")
    if not has_symbol:
        suggestions.append("Add special characters (!@#$%^&*).")
    if is_common:
        suggestions.append("Avoid commonly used passwords.")
    if has_pattern:
        suggestions.append("Avoid sequential or repeated characters and keyboard patterns.")
    if not suggestions:
        suggestions.append("Great password! Consider using a password manager to store it safely.")

    return {
        "score": score,
        "label": label,
        "entropy": ent,
        "crack_time": _crack_time(ent),
        "criteria": criteria,
        "suggestions": suggestions,
    }


# ---------------------------------------------------------------------------
# HaveIBeenPwned — k-Anonymity check
# ---------------------------------------------------------------------------

def check_breach(password: str) -> int:
    """
    Check if *password* appears in known data breaches via the
    HaveIBeenPwned Passwords API using the k-anonymity model.
    Returns the number of times the password has been seen (0 = safe).
    """
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]

    try:
        resp = requests.get(
            f"https://api.pwnedpasswords.com/range/{prefix}",
            headers={"User-Agent": "PasswordAnalyser-Flask-App"},
            timeout=5,
        )
        resp.raise_for_status()
    except requests.RequestException:
        return -1  # API unreachable — we'll handle this in the response

    for line in resp.text.splitlines():
        h, count = line.split(":")
        if h == suffix:
            return int(count)
    return 0


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/analyze", methods=["POST"])
def analyze():
    data = request.get_json(silent=True) or {}
    password = data.get("password", "")

    if not password:
        return jsonify({"error": "Password is required."}), 400

    result = analyse_password(password)
    breach_count = check_breach(password)

    result["breach_count"] = breach_count
    if breach_count < 0:
        result["breach_status"] = "Could not reach breach database. Try again later."
    elif breach_count == 0:
        result["breach_status"] = "Not found in any known data breaches! ✅"
    else:
        result["breach_status"] = (
            f"⚠️ Found {breach_count:,} time(s) in data breaches! Change it immediately."
        )
        # Penalise score for breached passwords
        result["score"] = max(0, result["score"] - 30)
        if result["score"] < 30:
            result["label"] = "Weak"
        elif result["score"] < 50:
            result["label"] = "Fair"

    return jsonify(result)


# ---------------------------------------------------------------------------
if __name__ == "__main__":
    app.run(debug=True, port=5000)
