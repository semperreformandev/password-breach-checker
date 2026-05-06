"""Tests for the password breach checker CLI."""

from __future__ import annotations

import unittest
from unittest.mock import Mock, patch

import requests

import password_checker
import password_checker_explained


class BuildHashPrefixAndSuffixTests(unittest.TestCase):
    def test_returns_uppercase_sha1_prefix_and_suffix(self) -> None:
        hash_prefix, hash_suffix = password_checker.build_hash_prefix_and_suffix(
            "password"
        )

        self.assertEqual(hash_prefix, "5BAA6")
        self.assertEqual(len(hash_prefix), 5)
        self.assertEqual(len(hash_suffix), 35)
        self.assertEqual(
            hash_suffix, "1E4C9B93F3F0682250B6CF8331B7EE68FD8"
        )

    def test_explained_script_returns_same_prefix_and_suffix(self) -> None:
        main_result = password_checker.build_hash_prefix_and_suffix("password")
        explained_result = password_checker_explained.build_hash_prefix_and_suffix(
            "password"
        )

        self.assertEqual(main_result, explained_result)


class CountMatchingHashSuffixTests(unittest.TestCase):
    def test_returns_breach_count_when_suffix_matches(self) -> None:
        api_response_text = (
            "ABCDEF1234567890ABCDEF1234567890ABC:12\n"
            "1E4C9B93F3F0682250B6CF8331B7EE68FD8:26230667\n"
        )

        breach_count = password_checker.count_matching_hash_suffix(
            api_response_text, "1E4C9B93F3F0682250B6CF8331B7EE68FD8"
        )

        self.assertEqual(breach_count, 26230667)

    def test_returns_zero_when_suffix_does_not_match(self) -> None:
        api_response_text = "ABCDEF1234567890ABCDEF1234567890ABC:12\n"

        breach_count = password_checker.count_matching_hash_suffix(
            api_response_text, "1E4C9B93F3F0682250B6CF8331B7EE68FD8"
        )

        self.assertEqual(breach_count, 0)

    def test_ignores_malformed_lines_when_valid_lines_exist(self) -> None:
        api_response_text = (
            "MALFORMED_LINE\n"
            "TOO:MANY:PARTS\n"
            "ABCDEF1234567890ABCDEF1234567890ABC:12\n"
        )

        breach_count = password_checker.count_matching_hash_suffix(
            api_response_text, "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
        )

        self.assertEqual(breach_count, 0)

    def test_raises_error_when_response_contains_no_valid_lines(self) -> None:
        with self.assertRaises(password_checker.PasswordCheckError):
            password_checker.count_matching_hash_suffix(
                "MALFORMED_LINE\nALSO_BAD", "ABC"
            )

    def test_explained_script_uses_same_suffix_matching_logic(self) -> None:
        api_response_text = (
            "ABCDEF1234567890ABCDEF1234567890ABC:12\n"
            "1E4C9B93F3F0682250B6CF8331B7EE68FD8:26230667\n"
        )

        main_count = password_checker.count_matching_hash_suffix(
            api_response_text, "1E4C9B93F3F0682250B6CF8331B7EE68FD8"
        )
        explained_count = password_checker_explained.count_matching_hash_suffix(
            api_response_text, "1E4C9B93F3F0682250B6CF8331B7EE68FD8"
        )

        self.assertEqual(main_count, explained_count)


class FetchBreachSuffixesTests(unittest.TestCase):
    @patch("password_checker.requests.get")
    def test_returns_response_text_on_success(self, mock_get: Mock) -> None:
        mock_get.return_value = Mock(status_code=200, text="ABC:1\n")

        response_text = password_checker.fetch_breach_suffixes("ABCDE")

        self.assertEqual(response_text, "ABC:1")

    @patch("password_checker.requests.get")
    def test_raises_error_for_non_200_response(self, mock_get: Mock) -> None:
        mock_get.return_value = Mock(status_code=503, text="Service Unavailable")

        with self.assertRaises(password_checker.PasswordCheckError):
            password_checker.fetch_breach_suffixes("ABCDE")

    @patch("password_checker.requests.get")
    def test_raises_error_for_network_failure(self, mock_get: Mock) -> None:
        mock_get.side_effect = requests.RequestException("network down")

        with self.assertRaises(password_checker.PasswordCheckError):
            password_checker.fetch_breach_suffixes("ABCDE")


class CheckPasswordExposureTests(unittest.TestCase):
    @patch("password_checker.fetch_breach_suffixes")
    def test_checks_password_without_real_network_calls(
        self, mock_fetch_breach_suffixes: Mock
    ) -> None:
        mock_fetch_breach_suffixes.return_value = (
            "1E4C9B93F3F0682250B6CF8331B7EE68FD8:26230667\n"
        )

        breach_count = password_checker.check_password_exposure("password")

        self.assertEqual(breach_count, 26230667)


class MainTests(unittest.TestCase):
    @patch("password_checker.display_result")
    @patch("password_checker.check_password_exposure")
    def test_main_checks_multiple_passwords(
        self, mock_check_password_exposure: Mock, mock_display_result: Mock
    ) -> None:
        mock_check_password_exposure.side_effect = [3, 0]

        exit_code = password_checker.main(["alpha", "beta"])

        self.assertEqual(exit_code, 0)
        self.assertEqual(mock_check_password_exposure.call_count, 2)
        mock_display_result.assert_any_call("alpha", 3)
        mock_display_result.assert_any_call("beta", 0)

    @patch("builtins.print")
    def test_main_returns_error_for_missing_passwords(self, mock_print: Mock) -> None:
        exit_code = password_checker.main([])

        self.assertEqual(exit_code, 1)
        mock_print.assert_called_once()

    @patch("builtins.print")
    @patch("password_checker.check_password_exposure")
    def test_main_reports_individual_password_errors_and_continues(
        self, mock_check_password_exposure: Mock, mock_print: Mock
    ) -> None:
        mock_check_password_exposure.side_effect = [
            password_checker.PasswordCheckError("API unavailable"),
            0,
        ]

        exit_code = password_checker.main(["alpha", "beta"])

        self.assertEqual(exit_code, 1)
        self.assertTrue(mock_print.called)

    @patch("builtins.print")
    @patch("password_checker_explained.check_password_exposure")
    def test_explained_main_returns_same_success_code_pattern(
        self, mock_check_password_exposure: Mock, mock_print: Mock
    ) -> None:
        mock_check_password_exposure.side_effect = [5, 0]

        exit_code = password_checker_explained.main(["alpha", "beta"])

        self.assertEqual(exit_code, 0)
        self.assertGreaterEqual(mock_print.call_count, 2)


if __name__ == "__main__":
    unittest.main()
