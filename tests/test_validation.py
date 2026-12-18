"""Tests for password input validation."""

import unittest

import validation
from validation import MAX_LENGTH, ValidationError, validate_password


class ValidatePasswordTests(unittest.TestCase):
    def test_normal_password_is_returned_unchanged(self):
        password = "  Tr0ub4dor&3  "
        self.assertEqual(validate_password(password), password)

    def test_empty_password_is_rejected(self):
        with self.assertRaises(ValidationError):
            validate_password("")

    def test_overlong_password_is_rejected(self):
        with self.assertRaises(ValidationError):
            validate_password("a" * (MAX_LENGTH + 1))

    def test_max_length_is_accepted(self):
        password = "a" * MAX_LENGTH
        self.assertEqual(validate_password(password), password)

    def test_control_characters_are_rejected(self):
        for bad in ("abc\n", "abc\x00def", "abc\tdef", "abc\x7f"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError):
                    validate_password(bad)

    def test_non_text_is_rejected(self):
        with self.assertRaises(ValidationError):
            validate_password(12345)  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
