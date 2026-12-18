"""Structural validation of password input.

Validation here is about *safety of processing*, not strength:
it only rejects input that is empty, absurdly large, or that a
terminal cannot represent reliably. Strength is judged later by
the analysis module.
"""

from typing import Final

MIN_LENGTH: Final = 1
# Cap the input so a hostile or accidental megabyte password cannot
# make the analysis slow or exhaust memory (a denial-of-service guard).
MAX_LENGTH: Final = 1024


class ValidationError(ValueError):
    """Raised when password input cannot be processed safely."""


def validate_password(password: str) -> str:
    """Return `password` unchanged if valid, otherwise raise.

    Leading/trailing spaces are NOT stripped: spaces are legitimate
    password characters, so silently removing them would change the
    password being analyzed.
    """
    if not isinstance(password, str):
        raise ValidationError("Password must be text.")
    if len(password) < MIN_LENGTH:
        raise ValidationError("Password must not be empty.")
    if len(password) > MAX_LENGTH:
        raise ValidationError(
            f"Password is too long (maximum {MAX_LENGTH} characters)."
        )
    # Control characters (newline, NUL, ESC, ...) can corrupt terminal
    # output and cannot be reproduced reliably when typing.
    if any(ord(char) < 32 or ord(char) == 127 for char in password):
        raise ValidationError(
            "Password must not contain control characters."
        )
    return password
