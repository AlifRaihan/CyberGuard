from typing import Final

MIN_LENGTH: Final = 1


MAX_LENGTH: Final = 1024


class ValidationError(ValueError):
    pass


def validate_password(password: str) -> str:
    if not isinstance(password, str):
        raise ValidationError("Password must be text.")
    if len(password) < MIN_LENGTH:
        raise ValidationError("Password must not be empty.")
    if len(password) > MAX_LENGTH:
        raise ValidationError(
            f"Password is too long (maximum {MAX_LENGTH} characters)."
        )


    if any(ord(char) < 32 or ord(char) == 127 for char in password):
        raise ValidationError(
            "Password must not contain control characters."
        )
    return password
