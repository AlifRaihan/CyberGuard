import unittest
import common

class CommonTests(unittest.TestCase):
    def test_known(self):
        for p in ("password", "PASSWORD", "123456", "qwerty"):
            with self.subTest(p=p):
                self.assertTrue(common.is_common(p))

    def test_leet(self):
        for p in ("P@ssw0rd", "passw0rd", "p4ssword"):
            with self.subTest(p=p):
                self.assertTrue(common.is_common(p))

    def test_padded(self):
        self.assertTrue(common.is_common("password123"))
        self.assertTrue(common.is_common("Qwerty2024!"))

    def test_leet_with_digit_suffix(self):
        self.assertTrue(common.is_common("P@ssw0rd123!"))

    def test_strong_not_common(self):
        self.assertFalse(common.is_common("Kx9!pQ2#mZ7@wL4$"))

if __name__ == "__main__":
    unittest.main()
