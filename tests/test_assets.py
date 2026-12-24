import unittest

from PySide6.QtSvg import QSvgRenderer

from main import BACKGROUND_PATH, ICON_PATH


class VisualAssetTests(unittest.TestCase):

    def test_bundled_svg_assets_exist_and_are_valid(self):
        for path in (BACKGROUND_PATH, ICON_PATH):
            with self.subTest(path=path.name):
                self.assertTrue(path.is_file(), str(path))
                renderer = QSvgRenderer(str(path))
                self.assertTrue(renderer.isValid(), str(path))


if __name__ == "__main__":
    unittest.main()
