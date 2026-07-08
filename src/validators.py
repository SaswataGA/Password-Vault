"""
validators.py
-------------
Input validation and password-strength scoring.
"""

STRENGTH_LABELS = {0: "Very Weak", 1: "Weak", 2: "Fair", 3: "Good", 4: "Strong"}
SYMBOL_CHARS = "!@#$%^&*()-_=+[]{};:,.<>?/\\|~`\"'"


def password_strength_score(password: str) -> tuple[int, list[str]]:
    """
    Heuristic password-strength scorer (0-4), similar to what most
    signup forms use. This is NOT a formal entropy calculation - it's
    a practical checklist to nudge users toward stronger passwords.

    Returns (score, list_of_improvement_suggestions).
    """
    suggestions = []
    score = 0

    if len(password) >= 12:
        score += 1
    else:
        suggestions.append("Use at least 12 characters.")

    if any(c.islower() for c in password) and any(c.isupper() for c in password):
        score += 1
    else:
        suggestions.append("Mix uppercase and lowercase letters.")

    if any(c.isdigit() for c in password):
        score += 1
    else:
        suggestions.append("Include at least one number.")

    if any(c in SYMBOL_CHARS for c in password):
        score += 1
    else:
        suggestions.append("Include at least one symbol.")

    return score, suggestions


def strength_label(score: int) -> str:
    return STRENGTH_LABELS.get(score, "Unknown")


def is_non_empty(value: str) -> bool:
    return bool(value.strip())
