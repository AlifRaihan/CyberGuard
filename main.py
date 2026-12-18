#!/usr/bin/env python3
"""CyberGuard - password security analysis tool.

Phase 1: project skeleton and main menu.

Design rule: the menu only knows *what* the app can do. Every
security feature lives in its own module added in later phases,
so each phase stays small, readable and testable on its own.
"""

import getpass
from typing import Callable, Optional

from analysis import Analysis, analyze
from generator import MAX_LENGTH as GEN_MAX, MIN_LENGTH as GEN_MIN
from generator import generate_password as make_password
from history import add_entry, clear_history, load_history
from validation import ValidationError, validate_password

APP_NAME = "CyberGuard"
VERSION = "0.1.0"

# An action is a function with no arguments and no return value.
# None means "exit the application".
Action = Optional[Callable[[], None]]


def clear_screen() -> None:
    """Clear the terminal with an ANSI escape code (works in Termux)."""
    print("\033[2J\033[H", end="")


def read_password() -> Optional[str]:
    """Prompt for a password (hidden input) and validate it.

    Returns the password, or None when the user cancels or the
    input is invalid. getpass keeps the password off the screen.
    """
    try:
        raw = getpass.getpass("\nEnter the password to analyze: ")
    except (KeyboardInterrupt, EOFError):
        print("\nCancelled.")
        return None
    try:
        return validate_password(raw)
    except ValidationError as error:
        print(f"\nInvalid password: {error}")
        return None


def analyze_password() -> None:
    """Read a password, analyze it, print a report."""
    password = read_password()
    if password is None:
        return
    report = analyze(password)
    add_entry(report)
    show_report(report)


def show_report(report: Analysis) -> None:
    """Print an Analysis result as a readable terminal report."""
    chars = report.characteristics
    print("\n" + "=" * 36)
    print("   ANALYSIS RESULT")
    print("=" * 36)
    print(f"  Length        : {chars.length}")
    print(f"  Unique chars  : {chars.unique_chars}")
    print(f"  Lowercase     : {'yes' if chars.has_lower else 'no'}")
    print(f"  Uppercase     : {'yes' if chars.has_upper else 'no'}")
    print(f"  Digits        : {'yes' if chars.has_digit else 'no'}")
    print(f"  Symbols       : {'yes' if chars.has_symbol else 'no'}")
    print(f"  Repeats (aaa) : {'yes' if chars.has_repeats else 'no'}")
    print(f"  Sequences     : {'yes' if chars.has_sequence else 'no'}")
    print("-" * 36)
    print(f"  Entropy       : {report.entropy_bits:.1f} bits")
    print(f"  Score         : {report.score}/100 ({report.label})")
    print(f"  Common list   : {'yes' if report.is_common else 'no'}")
    print("-" * 36)
    print("  Recommendations:")
    for tip in report.recommendations:
        print(f"   - {tip}")
    print("=" * 36)


def generate_password() -> None:
    """Ask for options, then generate one secure password."""
    try:
        try:
            raw = input(
                f"\nLength [{GEN_MIN}-{GEN_MAX}, default 16]: "
            ).strip() or "16"
            length = int(raw)
        except (KeyboardInterrupt, EOFError):
            print("\nCancelled.")
            return
    except ValueError:
        print("Length must be a number.")
        return
    try:
        flags = {
            "use_upper": _ask_yes("Include uppercase letters? [Y/n]: "),
            "use_lower": _ask_yes("Include lowercase letters? [Y/n]: "),
            "use_digits": _ask_yes("Include digits? [Y/n]: "),
            "use_symbols": _ask_yes("Include symbols? [Y/n]: "),
        }
    except (KeyboardInterrupt, EOFError):
        print("\nCancelled.")
        return
    try:
        password = make_password(length, **flags)
    except ValueError as error:
        print(f"Cannot generate: {error}")
        return
    print(f"\nGenerated password: {password}")


def _ask_yes(prompt: str) -> bool:
    """Read a yes/no answer; empty means yes."""
    return input(prompt).strip().lower() not in ("n", "no")


def show_history() -> None:
    """Display stored analysis records (metadata only)."""
    entries = load_history()
    if not entries:
        print("\nNo history yet. Analyze a password first.")
        return
    print("\n" + "=" * 36)
    print("   ANALYSIS HISTORY")
    print("=" * 36)
    for entry in reversed(entries):
        print(
            f"  {entry['timestamp']}  {entry['score']:>3}/100"
            f"  {entry['label']:<11}  len {entry['length']}"
        )
    print("=" * 36)
    try:
        answer = input("\nClear history? [y/N]: ")
    except (KeyboardInterrupt, EOFError):
        print()
        return
    if answer.strip().lower() == "y":
        clear_history()
        print("History cleared.")


def show_about() -> None:
    """Print short information about the application."""
    print(f"\n{APP_NAME} v{VERSION}")
    print("A terminal password security tool.")
    print("Built with Python and the standard library.")
    print("\nPrivacy: passwords are NEVER written to disk.")
    print("History stores analysis metadata only.")


# Single source of truth for the menu: key -> (label, action).
# The menu display and the dispatch logic both read this table,
# so they can never drift out of sync.
ACTIONS: dict[str, tuple[str, Action]] = {
    "1": ("Analyze a password", analyze_password),
    "2": ("Generate a password", generate_password),
    "3": ("View analysis history", show_history),
    "4": ("About CyberGuard", show_about),
    "5": ("Exit", None),
}


def show_menu() -> None:
    """Print the main menu (order follows the ACTIONS table)."""
    print("=" * 36)
    print(f"   {APP_NAME}  v{VERSION}")
    print("=" * 36)
    for key, (label, _) in ACTIONS.items():
        print(f"  {key}. {label}")
    print("-" * 36)


def handle_choice(choice: str) -> bool:
    """Run the action for `choice`.

    Returns False when the application should exit, True otherwise.
    Keeping this decision in one place makes the loop trivial and
    the behavior easy to unit-test without a real terminal.
    """
    entry = ACTIONS.get(choice)
    if entry is None:
        print("\nInvalid choice. Enter a number from 1 to 5.")
        return True

    _, action = entry
    if action is None:
        print("\nThanks for using CyberGuard. Goodbye!")
        return False

    action()
    return True


def main() -> None:
    """Main loop: show the menu, read a choice, run the action."""
    try:
        while True:
            clear_screen()
            show_menu()
            choice = input("Choose an option [1-5]: ").strip()
            if not handle_choice(choice):
                break
            input("\nPress Enter to return to the menu...")
    except (KeyboardInterrupt, EOFError):
        # Ctrl+C or Ctrl+D: exit cleanly instead of a traceback.
        print("\n\nCancelled. Leaving CyberGuard.")


if __name__ == "__main__":
    main()
