"""Secure password generation using the `secrets` module.

`random` is predictable (its state can be reconstructed from
enough output), so it must never be used for passwords. `secrets`
pulls from the OS cryptographic random source instead.
"""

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
    """Generate a random password of `length` characters.

    At least one character from every enabled group is guaranteed,
    so the result always satisfies the options the caller asked for.
    """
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
    # One guaranteed character per enabled group, then fill up...
    chars = [secrets.choice(group) for group in groups]
    chars += [secrets.choice(alphabet) for _ in range(length - len(chars))]
    # ...and shuffle so the guaranteed ones are not always first.
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)
