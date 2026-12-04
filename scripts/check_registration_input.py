"""Offline checks for pasted registration preparation records."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from registration_input import parse_lines


class RegistrationInputTests(unittest.TestCase):
    def test_multiple_rows_keep_original_line_number_and_url(self):
        first_url = "https://mail.example.com/inbox?ref=a----b&sig=%2B%2F"
        second_url = "https://mail.example.org/inbox#messages"
        entries, issues = parse_lines(
            f"\r\nFirst----Shop@example.com----{first_url}\r\n"
            f" \r\nperson+work@example.org----{second_url}\r\n"
        )
        self.assertEqual(issues, [])
        self.assertEqual(entries, [
            {"email": "First----Shop@example.com", "inbox_url": first_url, "line_number": 2},
            {"email": "person+work@example.org", "inbox_url": second_url, "line_number": 4},
        ])

    def test_malformed_row_and_case_insensitive_duplicate_keep_valid_rows(self):
        entries, issues = parse_lines(
            "a@example.com----https://mail.example.com\n"
            "\n"
            "wrong example.com----https://mail.example.com\n"
            "A@EXAMPLE.COM----https://mail.example.org\n"
            "second@example.org----http://mail.example.org:8080"
        )
        self.assertEqual([entry["line_number"] for entry in entries], [1, 5])
        self.assertEqual([issue["line_number"] for issue in issues], [3, 4])
        self.assertEqual(issues[1]["message"], "邮箱与第 1 行重复。")

    def test_unsafe_or_malformed_urls_are_rejected(self):
        for url in (
            "ftp://mail.example.com",
            "https:///inbox",
            "https://name:password@mail.example.com/inbox",
            "https://@mail.example.com",
            "https://mail.example.com\\inbox",
            "https://mail.example.com/\x1finbox",
            "https://mail.example.com/\x7f",
            "https://mail.example.com/\t",
            "https://mail.example.com:bad/inbox",
            "https://mail.example.com/" + "a" * 4096,
        ):
            with self.subTest(url_length=len(url), scheme=url.partition(":")[0]):
                entries, issues = parse_lines("person@example.com----" + url)
                self.assertEqual(entries, [])
                self.assertEqual([issue["line_number"] for issue in issues], [1])

    def test_batch_limits_use_nonblank_rows_and_utf8_bytes(self):
        rows = [f"user{number}@example.com----https://mail.example.com" for number in range(101)]
        at_limit = "\n\n".join(rows[:100])
        entries, issues = parse_lines(at_limit)
        self.assertEqual(len(entries), 100)
        self.assertEqual(issues, [])
        entries, issues = parse_lines("\n\n".join(rows))
        self.assertEqual(entries, [])
        self.assertEqual([issue["line_number"] for issue in issues], [201])

        entries, issues = parse_lines("\u6d4b" * 90000)
        self.assertEqual(entries, [])
        self.assertEqual([issue["line_number"] for issue in issues], [0])
        self.assertIn("256 KiB", issues[0]["message"])


if __name__ == "__main__":
    unittest.main()
