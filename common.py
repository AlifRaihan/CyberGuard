"""Detection of common / weak passwords."""

COMMON_PASSWORDS = frozenset({
    "123456", "123456789", "12345678", "1234567", "1234567890",
    "password", "qwerty", "abc123", "111111", "123123", "admin",
    "letmein", "welcome", "monkey", "dragon", "football", "iloveyou",
    "master", "sunshine", "princess", "shadow", "superman", "michael",
    "trustno1", "batman", "passw0rd", "password1", "password123",
    "qwerty123", "qwertyuiop", "1q2w3e4r", "zaq12wsx", "asdfgh",
    "asdfghjkl", "121212", "000000", "654321", "666666",
    "jinwoo", "sunjinwoo", "komeng", "bismillah", "sayang",
})

_LEET = {"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "@": "a", "$": "s", "!": "i"}


def _normalize(password: str) -> str:
    text = password.lower()
    return "".join(_LEET.get(c, c) for c in text)


_TRAILING_JUNK = "0123456789!@#$%^&*._-"


def is_common(password: str) -> bool:
    lowered = password.lower()
    normalized = _normalize(password)
    # Strip padding *before* normalizing too: in 'P@ssw0rd123!' the
    # digits would otherwise become letters and hide the suffix.
    candidates = (
        lowered,
        normalized,
        _normalize(lowered.rstrip(_TRAILING_JUNK)),
    )
    for candidate in candidates:
        if candidate in COMMON_PASSWORDS:
            return True
        stripped = candidate.rstrip(_TRAILING_JUNK)
        if len(stripped) >= 4 and stripped in COMMON_PASSWORDS:
            return True
    return False
