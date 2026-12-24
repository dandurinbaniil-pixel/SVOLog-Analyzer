import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from PySide6.QtGui import QPixmap
from PySide6.QtWidgets import QApplication, QLineEdit

from main import (
    Analyzer,
    MACHINES,
    MachineIconWidget,
    MainWindow,
    LoginDialog,
    STATUS_COLORS,
    authenticate_user,
    create_initial_admin,
    database_has_users,
    init_database,
    extract_identifiers,
    extract_status,
    hash_password,
    normalize_error,
    parse_timestamp,
    verify_password,
)


SAMPLE_BER = "0555837092100000010000I000001N2N"


class ParserContractTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def test_login_password_visibility_toggle(self):
        dialog = LoginDialog()
        self.assertEqual(
            dialog.password_input.echoMode(),
            QLineEdit.EchoMode.Password,
        )

        dialog.toggle_password_visibility()
        self.assertEqual(
            dialog.password_input.echoMode(),
            QLineEdit.EchoMode.Normal,
        )

        dialog.toggle_password_visibility()
        self.assertEqual(
            dialog.password_input.echoMode(),
            QLineEdit.EchoMode.Password,
        )
        dialog.close()

    def test_baggage_status_color_legend(self):
        expected = {
            "1A2A": "#22c55e",
            "1N2N": "#ef4444",
            "1T2T": "#f97316",
            "1T2N": "#a855f7",
            "1A2T": "#a855f7",
            "1A2R": "#f97316",
        }
        for status, color in expected.items():
            self.assertEqual(STATUS_COLORS[status].name(), color)

    def test_equipment_vector_icons_render(self):
        for machine in MACHINES:
            widget = MachineIconWidget(machine)
            pixmap = QPixmap(widget.size())
            widget.render(pixmap)
            self.assertFalse(pixmap.isNull(), machine)

    def test_main_window_builds_all_primary_pages(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch("main.DB_PATH", Path(directory) / "ui-smoke.db"):
                init_database()
                window = MainWindow(
                    {
                        "id": 1,
                        "username": "SmokeTest",
                        "is_admin": True,
                        "active": 1,
                    },
                    None,
                )
                window.resize(1280, 800)
                window.show()
                self.app.processEvents()

                self.assertEqual(len(window.machine_buttons), len(MACHINES))
                self.assertEqual(window.pages.count(), 7)

                pixmap = QPixmap(window.machine_menu.size())
                window.machine_menu.render(pixmap)
                self.assertFalse(pixmap.isNull())

                window.close()
                window.deleteLater()
                self.app.processEvents()

    def test_extracts_ten_digit_baggage_number_after_prefix(self):
        identifiers = extract_identifiers(SAMPLE_BER)
        self.assertIn("barcode:5558370921", identifiers)
        self.assertIn("alias:5558370921", identifiers)
        self.assertNotIn("alias:0555837092", identifiers)

    def test_extracts_status_from_full_ber_payload(self):
        self.assertEqual(extract_status(SAMPLE_BER), "1N2N")
        self.assertEqual(
            extract_status("Send ber ber_str='1A2A'"),
            "1A2A",
        )

    def test_analyzer_links_ber_status_to_baggage(self):
        line = (
            "2025-05-15 14:20:00 "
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

    def test_linked_error_is_used_when_no_set_ber_reason_exists(self):
        lines = [
            "2025-05-15 14:20:00 " + SAMPLE_BER,
            "2025-05-15 14:20:01 ERROR bad image quality " + SAMPLE_BER,
        ]

        with tempfile.TemporaryDirectory() as directory:
            log_path = Path(directory) / "cause.log"
            log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

            analyzer = Analyzer()
            analyzer.analyze([log_path])

        bag = analyzer.bags["5558370921"]
        self.assertEqual(bag["final_error"], "bad image quality")
        self.assertEqual(
            bag["final_error_source"],
            "Связанная ERROR-строка",
        )

    def test_timestamp_parser_accepts_supported_formats(self):
        self.assertIsNotNone(parse_timestamp("2025-05-15 14:20:00,123 INFO"))
        self.assertIsNotNone(parse_timestamp("2025/05/15 14:20:00 INFO"))
        self.assertIsNone(parse_timestamp("timestamp unavailable"))

    def test_important_error_normalization_is_stable(self):
        self.assertEqual(
            normalize_error("ERROR: CIL_ERROR_VIEW_NOT_CONSISTENT at 14:20:00"),
            "CIL_ERROR_VIEW_NOT_CONSISTENT",
        )

    def test_first_run_requires_a_personal_admin_password(self):
        with tempfile.TemporaryDirectory() as directory:
            database_path = Path(directory) / "first-run.db"
            with patch("main.DB_PATH", database_path):
                init_database()
                self.assertFalse(database_has_users())

                create_initial_admin(
                    "LocalAdmin",
                    "A-Long-Unique-Password-2026",
                )

                self.assertTrue(database_has_users())
                user, error = authenticate_user(
                    "LocalAdmin",
                    "A-Long-Unique-Password-2026",
                )
                self.assertIsNone(error)
                self.assertIsNotNone(user)
                self.assertEqual(user["is_admin"], 1)

    def test_password_hash_verification(self):
        salt, password_hash = hash_password("test-password")
        self.assertTrue(verify_password("test-password", salt, password_hash))
        self.assertFalse(verify_password("wrong-password", salt, password_hash))


if __name__ == "__main__":
    unittest.main()
