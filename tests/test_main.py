"""Tests for Phase 1: the menu dispatch table and its behavior."""

import io
import unittest
from contextlib import redirect_stdout

import main as cyberguard


class HandleChoiceTests(unittest.TestCase):
    """handle_choice decides what happens for every menu key."""

    def run_choice(self, choice: str) -> tuple[bool, str]:
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            keep_running = cyberguard.handle_choice(choice)
        return keep_running, buffer.getvalue()

    def test_invalid_choice_keeps_running(self):
        keep_running, output = self.run_choice("9")
        self.assertTrue(keep_running)
        self.assertIn("Invalid choice", output)

    def test_exit_choice_stops_the_loop(self):
        keep_running, output = self.run_choice("5")
        self.assertFalse(keep_running)
        self.assertIn("Goodbye", output)

    def test_every_menu_entry_is_handled(self):
        for choice in cyberguard.ACTIONS:
            keep_running, _ = self.run_choice(choice)
            self.assertEqual(keep_running, choice != "5")


class MenuTests(unittest.TestCase):
    """The printed menu must always match the ACTIONS table."""

    def test_menu_lists_every_action(self):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            cyberguard.show_menu()
        output = buffer.getvalue()
        for label, _ in cyberguard.ACTIONS.values():
            self.assertIn(label, output)


if __name__ == "__main__":
    unittest.main()
