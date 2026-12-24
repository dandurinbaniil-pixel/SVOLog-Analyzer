import tempfile
import unittest
from pathlib import Path

from main import (
    Analyzer,
    extract_identifiers,
    hash_password,
    normalize_error,
    parse_timestamp,
    verify_password,
)


SAMPLE_BER = "0555837092100000010000I000001N2N"


class ParserContractTests(unittest.TestCase):

    def test_extracts_ten_digit_baggage_number_after_prefix(self):
        identifiers = extract_identifiers(SAMPLE_BER)
        self.assertIn("barcode:5558370921", identifiers)
        self.assertIn("alias:5558370921", identifiers)
        self.assertNotIn("alias:0555837092", identifiers)

    def test_analyzer_links_ber_status_to_baggage(self):
        line = (
            "2025-05-15 14:20:00 "
            "Send ber ber_str='1N2N' "
            + SAMPLE_BER
        )

        with tempfile.TemporaryDirectory() as directory:
            log_path = Path(directory) / "sample.log"
            log_path.write_text(line + "\n", encoding="utf-8")

            analyzer = Analyzer()
            stats = analyzer.analyze([log_path])

        self.assertEqual(stats["files"], 1)
        self.assertEqual(stats["bags"], 1)
        self.assertEqual(stats["bad"], 1)
        self.assertIn("5558370921", analyzer.bags)
        self.assertEqual(analyzer.bags["5558370921"]["status"], "1N2N")

    def test_timestamp_parser_accepts_supported_formats(self):
        self.assertIsNotNone(parse_timestamp("2025-05-15 14:20:00,123 INFO"))
        self.assertIsNotNone(parse_timestamp("2025/05/15 14:20:00 INFO"))
        self.assertIsNone(parse_timestamp("timestamp unavailable"))

    def test_important_error_normalization_is_stable(self):
        self.assertEqual(
            normalize_error("ERROR: CIL_ERROR_VIEW_NOT_CONSISTENT at 14:20:00"),
            "CIL_ERROR_VIEW_NOT_CONSISTENT",
        )

    def test_password_hash_verification(self):
        salt, password_hash = hash_password("test-password")
        self.assertTrue(verify_password("test-password", salt, password_hash))
        self.assertFalse(verify_password("wrong-password", salt, password_hash))


if __name__ == "__main__":
    unittest.main()
