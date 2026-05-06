"""A heavily explained version of the password checker script.

This file keeps the same behavior as password_checker.py, but it explains
the Python ideas and security ideas in much more detail.
"""

import argparse
import hashlib

import requests

# A constant is a value we plan to reuse without changing it.
API_RANGE_URL = "https://api.pwnedpasswords.com/range/{}"
REQUEST_TIMEOUT_SECONDS = 10


class PasswordCheckError(Exception):
    """A custom error type for password-checking problems.

    A class is a way to define a new kind of object in Python.
    Here, we inherit from Exception so we can raise a clear, project-specific
    error when the password check cannot finish normally.
    """


def build_hash_prefix_and_suffix(password: str) -> tuple[str, str]:
    """Hash the password locally and split the SHA-1 text into two parts.

    Important security note:
    SHA-1 is not recommended for password storage. We use it here only because
    the Have I Been Pwned Passwords API expects SHA-1 for its range
    search protocol.
    """

    # encode("utf-8") turns normal text into bytes, because hashing functions
    # work with bytes instead of plain text strings.
    password_as_bytes = password.encode("utf-8")

    # hashlib is a Python library module. sha1(...) builds a SHA-1 hash object.
    sha1_object = hashlib.sha1(password_as_bytes)

    # hexdigest() returns the hash as letters and numbers.
    # upper() makes it uppercase to match the format used by the API examples.
    full_sha1_hash = sha1_object.hexdigest().upper()

    # The API only wants the first 5 characters of the hash.
    hash_prefix = full_sha1_hash[:5]

    # The rest of the hash stays on the local machine for the final comparison.
    hash_suffix = full_sha1_hash[5:]

    return hash_prefix, hash_suffix


def fetch_breach_suffixes(hash_prefix: str) -> str:
    """Send only the short hash prefix to the API and return the text response.

    An API is a service that another program can talk to over the network.
    In this project, we never send the raw password. We send only the first
    5 characters of the SHA-1 hash, which helps protect privacy.
    """

    request_url = API_RANGE_URL.format(hash_prefix)

    try:
        # requests is a third-party library that makes HTTP requests easier.
        response = requests.get(request_url, timeout=REQUEST_TIMEOUT_SECONDS)
    except requests.RequestException as error:
        raise PasswordCheckError(
            "Network error while contacting the Pwned Passwords API. "
            "Your raw password was not sent."
        ) from error

    # status_code tells us whether the HTTP request worked.
    if response.status_code != 200:
        raise PasswordCheckError(
            "The Pwned Passwords API returned an unexpected status code: "
            f"{response.status_code}."
        )

    response_text = response.text.strip()

    if response_text == "":
        raise PasswordCheckError("The Pwned Passwords API returned an empty response.")

    return response_text


def count_matching_hash_suffix(api_response_text: str, hash_suffix: str) -> int:
    """Look for the local hash suffix in the API response text.

    The API returns many lines that look like:
    HASH_SUFFIX:COUNT

    We only compare the suffix locally. This is part of the privacy-preserving
    design, because the full hash is never sent across the network.
    """

    found_at_least_one_valid_line = False

    # splitlines() breaks a big block of text into one line per item.
    for line in api_response_text.splitlines():
        if ":" not in line:
            continue

        # split(":", 1) gives us exactly two parts at most:
        # the suffix on the left and the count on the right.
        candidate_suffix, breach_count_text = line.split(":", 1)

        candidate_suffix = candidate_suffix.strip().upper()
        breach_count_text = breach_count_text.strip()

        if len(candidate_suffix) != 35:
            continue

        try:
            breach_count = int(breach_count_text)
        except ValueError:
            continue

        found_at_least_one_valid_line = True

        if candidate_suffix == hash_suffix:
            return breach_count

    if not found_at_least_one_valid_line:
        raise PasswordCheckError(
            "The Pwned Passwords API response format was not recognized."
        )

    return 0


def check_password_exposure(password: str) -> int:
    """Run the full password-check process for one password."""

    hash_prefix, hash_suffix = build_hash_prefix_and_suffix(password)
    api_response_text = fetch_breach_suffixes(hash_prefix)
    breach_count = count_matching_hash_suffix(api_response_text, hash_suffix)
    return breach_count


def display_result(password: str, breach_count: int) -> None:
    """Print the final result in plain language."""

    if breach_count > 0:
        print(
            f'"{password}" was found in known breach data {breach_count} time(s).'
        )
        return

    print(f'"{password}" was not found in the breach dataset returned by this API.')


def parse_arguments(argument_list: list[str] | None = None) -> argparse.Namespace:
    """Read command-line passwords with argparse.

    argparse is a standard Python module that helps a script understand
    command-line input such as:
    python password_checker_explained.py mypassword anotherpassword
    """

    parser = argparse.ArgumentParser(
        description=(
            "Check whether one or more passwords appear in the Have I Been "
            "Pwned Pwned Passwords dataset using a privacy-aware range lookup."
        )
    )
    parser.add_argument(
        "passwords",
        nargs="+",
        help="One or more passwords to check.",
    )
    return parser.parse_args(argument_list)


def main(passwords: list[str]) -> int:
    """Check every provided password and return an exit code.

    Returning 0 usually means success.
    Returning 1 means at least one error happened.
    """

    if len(passwords) == 0:
        print("Please provide at least one password to check.")
        return 1

    had_any_error = False

    for password in passwords:
        try:
            breach_count = check_password_exposure(password)
            display_result(password, breach_count)
        except PasswordCheckError as error:
            print(f'Could not check "{password}": {error}')
            had_any_error = True

    if had_any_error:
        return 1

    return 0


if __name__ == "__main__":
    parsed_arguments = parse_arguments()
    raise SystemExit(main(parsed_arguments.passwords))
