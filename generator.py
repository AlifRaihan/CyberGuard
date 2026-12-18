import secrets
import string

LOWER = string.ascii_lowercase
UPPER = string.ascii_uppercase
DIGITS = string.digits
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?/"

MIN_LENGTH = 4
MAX_LENGTH = 128


def generate_password(
    length: int = 16,
    use_upper: bool = True,
    use_lower: bool = True,
    use_digits: bool = True,
    use_symbols: bool = True,
) -> str:
    if not MIN_LENGTH <= length <= MAX_LENGTH:
        raise ValueError(f"Length must be {MIN_LENGTH}-{MAX_LENGTH}.")

    groups = [
        group
        for group, enabled in (
            (LOWER, use_lower),
            (UPPER, use_upper),
            (DIGITS, use_digits),
            (SYMBOLS, use_symbols),
        )
        if enabled
    ]
    if not groups:
        raise ValueError("Enable at least one character group.")
    if length < len(groups):
        raise ValueError("Length is too short for the chosen groups.")

    alphabet = "".join(groups)

    chars = [secrets.choice(group) for group in groups]
    chars += [secrets.choice(alphabet) for _ in range(length - len(chars))]

    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)
