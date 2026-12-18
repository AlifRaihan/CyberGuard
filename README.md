# CyberGuard

A secure, extensible terminal password security tool in Python.

## Features

- Password strength analysis (length, character classes, repeats, sequences)
- Entropy estimation and a heuristic 0-100 score with recommendations
- Common-password detection (case-insensitive, leetspeak-aware)
- JSON analysis history (metadata only: plaintext passwords are never stored)
- Secure password generator built on `secrets`
- Input validation with DoS and control-character guards
- 39 automated tests

## Usage

```sh
cd cyberguard
python3 main.py
```

## Tests

```sh
cd cyberguard
PYTHONPATH=. python3 -m unittest discover -s tests
```

## Structure

| File | Responsibility |
|------|----------------|
| `main.py` | CLI, menu, report display |
| `analysis.py` | Characteristics, entropy, score, recommendations |
| `validation.py` | Input validation |
| `history.py` | JSON history (atomic writes, 0600 permissions) |
| `generator.py` | Secure password generation |
| `common.py` | Common-password detection |
| `tests/` | Unit tests for every module |

## Security notes

- Passwords are processed in memory only and never written to disk.
- History stores aggregate metadata (score, label, length, entropy).
- Generated passwords use the OS cryptographic random source via `secrets`.

## Requirements

Python 3.10+ (standard library only). Works in Termux on Android.
