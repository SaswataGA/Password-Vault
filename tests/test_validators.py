"""
Unit tests for src/validators.py

Expected scores below were verified by actually running
password_strength_score() before writing these assertions -
see project build notes for the verification output.
"""

import unittest
from src.validators import password_strength_score, strength_label, is_non_empty


class TestPasswordStrengthScore(unittest.TestCase):

    def test_very_weak_short_lowercase_only(self):
        score, suggestions = password_strength_score("abc")
        self.assertEqual(score, 0)
        self.assertEqual(len(suggestions), 4)

    def test_common_word_still_weak(self):
        score, _ = password_strength_score("password")
        self.assertEqual(score, 0)

    def test_mixed_case_with_digit_but_short_and_no_symbol(self):
        score, suggestions = password_strength_score("Password1")
        self.assertEqual(score, 2)
        self.assertIn("Use at least 12 characters.", suggestions)
        self.assertIn("Include at least one symbol.", suggestions)

    def test_longer_mixed_case_with_digit_no_symbol(self):
        score, _ = password_strength_score("Password123")
        self.assertEqual(score, 2)

    def test_strong_password_all_criteria_met(self):
        score, suggestions = password_strength_score("MyStr0ng!Pass")
        self.assertEqual(score, 4)
        self.assertEqual(suggestions, [])

    def test_generated_style_password_scores_strong(self):
        score, _ = password_strength_score("Xx8nptADzT3LC!lT")
        self.assertEqual(score, 4)


class TestStrengthLabel(unittest.TestCase):

    def test_known_labels(self):
        self.assertEqual(strength_label(0), "Very Weak")
        self.assertEqual(strength_label(4), "Strong")

    def test_unknown_score_returns_unknown(self):
        self.assertEqual(strength_label(99), "Unknown")


class TestIsNonEmpty(unittest.TestCase):

    def test_non_empty_string(self):
        self.assertTrue(is_non_empty("hello"))

    def test_whitespace_only_is_empty(self):
        self.assertFalse(is_non_empty("   "))

    def test_empty_string(self):
        self.assertFalse(is_non_empty(""))


if __name__ == "__main__":
    unittest.main()
