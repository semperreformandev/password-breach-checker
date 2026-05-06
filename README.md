# Password Breach Checker

A beginner-friendly Python project that checks whether a password appears in the Have I Been Pwned Pwned Passwords dataset without sending the raw password over the network.

## Why This Project Exists

This project is designed as educational material for people learning Python, APIs, hashing, privacy-aware design, and basic security concepts. It shows how a small CLI tool can check whether a password appears in known breach data while keeping the exact password private from the API.

## What This Project Demonstrates

- Python command-line scripting
- Working with the `requests` library
- Using `hashlib` for SHA-1 hashing
- Privacy-aware API usage with k-anonymity
- Error handling for real-world API calls
- Unit testing with mocked network requests
- Clear beginner documentation and explanations

## Features

- Accepts one or more passwords from the command line
- Hashes each password locally with SHA-1
- Sends only the first 5 characters of the hash to the API
- Compares returned hash suffixes locally
- Reports whether the password was found and how many times
- Handles missing input, network failures, bad status codes, and malformed API data
- Includes a clean main script, an explained script, a glossary, and a local HTML explainer page

## Project Files

```text
password-breach-checker/
  password_checker.py
  password_checker_explained.py
  explainer.html
  GLOSSARY.md
  README.md
  requirements.txt
  .gitignore
  tests/
    test_password_checker.py
```

## Scripts

### `password_checker.py`

The main public CLI script. It keeps the code clean and readable for developers and learners.

### `password_checker_explained.py`

A second runnable version of the same idea with more comments and plain-English explanations of Python terms and program flow. This file is meant for learners who want more help reading the code line by line.

## Security Explanation

This project uses SHA-1 only because the Have I Been Pwned Pwned Passwords API expects SHA-1 for its range-search protocol.

This does **not** mean SHA-1 is safe for password storage.

If a real application needs to store passwords, it should use dedicated password-hashing algorithms such as:

- Argon2
- bcrypt
- PBKDF2

These should be used with proper salts and secure configuration.

This project also avoids sending the raw password to the API. Only the first 5 characters of the SHA-1 hash are sent.

`Not found` does **not** mean a password is strong. It only means the password was not found in this specific breach dataset.

## How K-Anonymity Works

This project uses the Pwned Passwords range API, which supports a privacy technique called k-anonymity.

In plain English:

> Your exact password is hidden inside a crowd because only the first 5 characters of the hash are sent.

The script:

1. Hashes the password locally with SHA-1
2. Splits the hash into a 5-character prefix and a 35-character suffix
3. Sends only the prefix to the API
4. Receives many possible suffix matches
5. Compares the suffix locally on your machine

That means the API never receives the raw password and never receives the full SHA-1 hash.

## Installation

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Usage

Check one password:

```bash
python password_checker.py mypassword123
```

Check multiple passwords:

```bash
python password_checker.py mypassword123 anotherpassword
```

Use the more heavily commented teaching version:

```bash
python password_checker_explained.py mypassword123
```

## Example Output

```text
"password" was found in known breach data 26230667 time(s).
"correcthorsebatterystaple" was not found in the breach dataset returned by this API.
```

If the API is unavailable:

```text
Could not check "password": Network error while contacting the Pwned Passwords API. Your raw password was not sent.
```

## Testing

This project uses Python’s built-in `unittest` module so the setup stays beginner-friendly.

Run the tests with:

```bash
python -m unittest discover -s tests -v
```

The tests cover:

- SHA-1 prefix and suffix splitting
- local suffix matching logic
- malformed API line handling
- API response error handling
- main flow without real network calls
- parity checks between the clean script and the explained script

## Learning Aids

- `password_checker_explained.py` for line-by-line code reading
- `GLOSSARY.md` for technical words used in the project
- `explainer.html` for a local visual walkthrough

## Where This Idea Can Be Useful

This general pattern can be useful during:

- signup password checks
- password reset flows
- internal security tools
- security awareness demos
- checks for commonly breached passwords

Important production caveats:

- raw passwords should never be sent to third parties
- password storage should use dedicated password-hashing algorithms
- real deployments may prefer server-side checks, client-side checks, offline breach corpora, rate limiting, privacy review, and security review depending on the use case

## Limitations

- The tool depends on the external API being reachable
- `Not found` does not prove that a password is strong
- Passing passwords on the command line can expose them in shell history or process listings in some environments
- This project is educational, not production-ready authentication infrastructure

## Future Improvements

- safer password input mode using `getpass`
- retry and backoff logic for transient API failures
- richer output formatting
- optional JSON output for automation
- offline breach-dataset support
- packaging as an installable CLI tool

## Disclaimer

This project uses SHA-1 only because the Pwned Passwords API requires it for its privacy-preserving range lookup. Do not use SHA-1 to store passwords in real applications.
