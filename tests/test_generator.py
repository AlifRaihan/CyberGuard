import unittest
import generator

class GenTests(unittest.TestCase):
    def test_default(self):
        p = generator.generate_password(16)
        self.assertEqual(len(p), 16)
        self.assertTrue(any(c.islower() for c in p))
        self.assertTrue(any(c.isupper() for c in p))
        self.assertTrue(any(c.isdigit() for c in p))
        self.assertTrue(any(c in generator.SYMBOLS for c in p))

    def test_length_bounds(self):
        with self.assertRaises(ValueError):
            generator.generate_password(3)
        with self.assertRaises(ValueError):
            generator.generate_password(generator.MAX_LENGTH + 1)

    def test_all_disabled_raises(self):
        with self.assertRaises(ValueError):
            generator.generate_password(12, use_upper=False, use_lower=False,
                                       use_digits=False, use_symbols=False)

    def test_only_enabled_groups(self):
        p = generator.generate_password(20, use_upper=False, use_symbols=False)
        self.assertFalse(any(c.isupper() for c in p))
        self.assertFalse(any(c in generator.SYMBOLS for c in p))

    def test_unique(self):
        seen = {generator.generate_password(16) for _ in range(20)}
        self.assertEqual(len(seen), 20)

if __name__ == "__main__":
    unittest.main()
