"""Check whether passwords appear in the Have I Been Pwned breach dataset.

The script uses the Pwned Passwords range API:
1. Hash the password locally with SHA-1.
2. Send only the first 5 characters of the hash.
3. Compare the rest of the hash locally.

SHA-1 is used here only because this API requires it for range lookups.
It is not safe for storing passwords in a real application.
"""

import argparse
import hashlib

import requests

API_RANGE_URL = "https://api.pwnedpasswords.com/range/{}"
REQUEST_TIMEOUT_SECONDS = 10


class PasswordCheckError(Exception):
    """Show that a password check could not be completed."""


def build_hash_prefix_and_suffix(password: str) -> tuple[str, str]:
    """Turn a password into an uppercase SHA-1 hash, then split it in two."""

    full_sha1_hash = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    hash_prefix = full_sha1_hash[:5]
    hash_suffix = full_sha1_hash[5:]
    return hash_prefix, hash_suffix


def fetch_breach_suffixes(hash_prefix: str) -> str:
    """Ask the API for every suffix that matches a 5-character hash prefix."""

    request_url = API_RANGE_URL.format(hash_prefix)

    try:
        response = requests.get(request_url, timeout=REQUEST_TIMEOUT_SECONDS)
    except requests.RequestException as error:
        raise PasswordCheckError(
            "Network error while contacting the Pwned Passwords API. "
            "Your raw password was not sent."
        ) from error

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
    """Find a local hash suffix in the API response and return its breach count."""

    found_at_least_one_valid_line = False

    for line in api_response_text.splitlines():
        if ":" not in line:
            continue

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
    """Return how many times one password appears in known breach data."""

    hash_prefix, hash_suffix = build_hash_prefix_and_suffix(password)
    api_response_text = fetch_breach_suffixes(hash_prefix)
    breach_count = count_matching_hash_suffix(api_response_text, hash_suffix)
    return breach_count


def display_result(password: str, breach_count: int) -> None:
    """Print a simple result message for one password."""

    if breach_count > 0:
        print(
            f'"{password}" was found in known breach data {breach_count} time(s).'
        )
        return

    print(f'"{password}" was not found in the breach dataset returned by this API.')


def parse_arguments(argument_list: list[str] | None = None) -> argparse.Namespace:
    """Read passwords from the command line."""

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
    """Check each password and return 0 for success or 1 if any check fails."""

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
