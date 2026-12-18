"""Password analysis: characteristics, entropy, score, advice.

Only aggregate numbers leave this module: the plaintext password is
never returned inside an Analysis object, so callers that persist
results (the history module) cannot accidentally store it.
"""

import math
from dataclasses import dataclass

from common import is_common

# Approximate size of each character pool used for entropy.
LOWER_POOL = 26
UPPER_POOL = 26
DIGIT_POOL = 10
SYMBOL_POOL = 33  # 32 ASCII punctuation marks + space
UNICODE_EXTRA = 100  # rough allowance for non-ASCII letters/symbols


@dataclass(frozen=True)
class Characteristics:
    """Simple yes/no facts about a password."""

    length: int
    has_lower: bool
    has_upper: bool
    has_digit: bool
    has_symbol: bool
    unique_chars: int
    has_repeats: bool
    has_sequence: bool

    @property
    def variety(self) -> int:
        """How many of the four character classes are present."""
        return sum(
            (self.has_lower, self.has_upper, self.has_digit, self.has_symbol)
        )


@dataclass(frozen=True)
class Analysis:
    """The complete result of analyzing one password (no plaintext)."""

    characteristics: Characteristics
    entropy_bits: float
    score: int
    label: str
    is_common: bool
    recommendations: tuple[str, ...]


def _has_repeated_run(password: str) -> bool:
    """True if the same character appears 3+ times in a row."""
    run = 1
    for previous, current in zip(password, password[1:]):
        run = run + 1 if current == previous else 1
        if run >= 3:
            return True
    return False


def _has_sequential_run(password: str, size: int = 3) -> bool:
    """True for ascending/descending runs like 'abc', '321' (case-blind)."""
    lowered = password.lower()
    for start in range(len(lowered) - size + 1):
        chunk = lowered[start : start + size]
        steps = [ord(b) - ord(a) for a, b in zip(chunk, chunk[1:])]
        if all(step == 1 for step in steps) or all(step == -1 for step in steps):
            return True
    return False


def detect_characteristics(password: str) -> Characteristics:
    """Inspect which character classes and patterns are present."""
    return Characteristics(
        length=len(password),
        has_lower=any(char.islower() for char in password),
        has_upper=any(char.isupper() for char in password),
        has_digit=any(char.isdigit() for char in password),
        has_symbol=any(not char.isalnum() for char in password),
        unique_chars=len(set(password)),
        has_repeats=_has_repeated_run(password),
        has_sequence=_has_sequential_run(password),
    )


def estimate_charset_size(password: str) -> int:
    """Approximate how many characters an attacker must consider."""
    size = 0
    if any(char.islower() for char in password):
        size += LOWER_POOL
    if any(char.isupper() for char in password):
        size += UPPER_POOL
    if any(char.isdigit() for char in password):
        size += DIGIT_POOL
    if any(not char.isalnum() for char in password):
        size += SYMBOL_POOL
    if any(ord(char) > 126 for char in password):
        size += UNICODE_EXTRA
    return size


def estimate_entropy(password: str) -> float:
    """Classic entropy estimate: length * log2(pool size).

    It assumes the password is random. A dictionary word scores high
    even though it is weak, which is why the common-password check
    (phase 8) exists as a separate signal.
    """
    pool = estimate_charset_size(password)
    if pool <= 1 or not password:
        return 0.0
    return len(password) * math.log2(pool)


def _score(characteristics: Characteristics, common: bool = False) -> int:
    """Heuristic 0-100 score from length, variety and patterns."""
    length = characteristics.length
    if length < 8:
        score = 10
    elif length < 12:
        score = 25
    elif length < 16:
        score = 40
    else:
        score = 50

    score += 10 * characteristics.variety

    if length:
        score += round(10 * characteristics.unique_chars / length)

    if characteristics.has_repeats:
        score -= 10
    if characteristics.has_sequence:
        score -= 10
    if characteristics.variety == 1:
        score -= 10
    if common:
        # A common password is guessable no matter how long it looks.
        score = min(score, 15)
    return max(0, min(100, score))


def _label(score: int) -> str:
    if score < 30:
        return "Very weak"
    if score < 50:
        return "Weak"
    if score < 70:
        return "Moderate"
    if score < 85:
        return "Strong"
    return "Very strong"


def _recommendations(
    characteristics: Characteristics, entropy: float, common: bool = False
) -> tuple[str, ...]:
    tips: list[str] = []
    length = characteristics.length

    if common:
        tips.append("This password is in common lists: choose something unique.")

    if length < 8:
        tips.append("Use at least 12 characters: length matters most.")
    elif length < 12:
        tips.append("Consider 12+ characters for serious resistance.")

    if not characteristics.has_lower:
        tips.append("Mix in lowercase letters.")
    if not characteristics.has_upper:
        tips.append("Mix in uppercase letters.")
    if not characteristics.has_digit:
        tips.append("Mix in digits.")
    if not characteristics.has_symbol:
        tips.append("Mix in symbols (e.g. ! ? # %).")
    if characteristics.has_repeats:
        tips.append("Avoid repeating one character (e.g. 'aaa').")
    if characteristics.has_sequence:
        tips.append("Avoid sequences like 'abc' or '123'.")
    if entropy < 50:
        tips.append("Entropy is low: a longer, more varied password helps.")

    tips.append("Use a unique password per account, ideally via a password manager.")
    return tuple(tips)


def analyze(password: str) -> Analysis:
    """Run every available check on `password` and bundle the result."""
    characteristics = detect_characteristics(password)
    entropy = estimate_entropy(password)
    common = is_common(password)
    score = _score(characteristics, common)
    return Analysis(
        characteristics=characteristics,
        entropy_bits=entropy,
        score=score,
        label=_label(score),
        is_common=common,
        recommendations=_recommendations(characteristics, entropy, common),
    )
