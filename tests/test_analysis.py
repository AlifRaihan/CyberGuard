"""Tests for characteristics, entropy, scoring and recommendations."""

import unittest

import analysis


class CharacteristicsTests(unittest.TestCase):
    def test_all_classes_detected(self):
        chars = analysis.detect_characteristics("Abc1!")
        self.assertEqual(chars.length, 5)
        self.assertTrue(chars.has_lower)
        self.assertTrue(chars.has_upper)
        self.assertTrue(chars.has_digit)
        self.assertTrue(chars.has_symbol)
        self.assertEqual(chars.unique_chars, 5)
        self.assertEqual(chars.variety, 4)

    def test_lowercase_only(self):
        chars = analysis.detect_characteristics("abcdef")
        self.assertEqual(chars.variety, 1)
        self.assertFalse(chars.has_digit)

    def test_repeated_run_detected(self):
        self.assertTrue(analysis.detect_characteristics("Xaaa9").has_repeats)
        self.assertFalse(analysis.detect_characteristics("Xaa9").has_repeats)

    def test_sequence_detected_both_directions(self):
        self.assertTrue(analysis.detect_characteristics("xabcx").has_sequence)
        self.assertTrue(analysis.detect_characteristics("x321x").has_sequence)
        self.assertFalse(analysis.detect_characteristics("x1a9x").has_sequence)


class EntropyTests(unittest.TestCase):
    def test_empty_password_has_zero_entropy(self):
        self.assertEqual(analysis.estimate_entropy(""), 0.0)

    def test_longer_password_has_more_entropy(self):
        short = analysis.estimate_entropy("Ab1!ab")
        long = analysis.estimate_entropy("Ab1!abAb1!ab")
        self.assertGreater(long, short)

    def test_more_variety_increases_entropy(self):
        plain = analysis.estimate_entropy("aaaaaaaa")
        mixed = analysis.estimate_entropy("aA1!aA1!")
        self.assertGreater(mixed, plain)


class ScoringTests(unittest.TestCase):
    def test_long_mixed_password_scores_high(self):
        result = analysis.analyze("Kx9!pQ2#mZ7@wL4$")
        self.assertGreaterEqual(result.score, 85)
        self.assertEqual(result.label, "Very strong")

    def test_short_weak_password_scores_low(self):
        result = analysis.analyze("abc")
        self.assertLess(result.score, 30)
        self.assertEqual(result.label, "Very weak")

    def test_score_is_clamped(self):
        for password in ("a", "A1!aA1!aA1!aA1!aA1!aA1!aA1!", "aaa111"):
            score = analysis.analyze(password).score
            self.assertGreaterEqual(score, 0)
            self.assertLessEqual(score, 100)

    def test_recommendations_are_always_present(self):
        result = analysis.analyze("Kx9!pQ2#mZ7@wL4$")
        self.assertTrue(result.recommendations)

    def test_weak_password_gets_more_advice(self):
        weak = analysis.analyze("abc")
        strong = analysis.analyze("Kx9!pQ2#mZ7@wL4$")
        self.assertGreater(
            len(weak.recommendations), len(strong.recommendations)
        )


if __name__ == "__main__":
    unittest.main()
