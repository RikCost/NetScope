import ast
from pathlib import Path
import string
import unittest

import i18n
from locale_en import EN

ROOT = Path(__file__).resolve().parent.parent
SOURCES = ("NetScope.pyw", "netdata.py", "dissect.py", "tools.py", "browser.py")


def fields(text):
    return sorted((name, spec, conversion) for _, name, spec, conversion in string.Formatter().parse(text)
                  if name is not None)


def source_texts():
    for name in SOURCES:
        tree = ast.parse((ROOT / name).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or not node.args:
                continue
            function = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
            argument = node.args[0] if function == "tr" else node.args[1] if function == "tr_in" and len(node.args) > 1 else None
            if isinstance(argument, ast.Constant) and isinstance(argument.value, str):
                yield name, node.lineno, argument.value


class CatalogTest(unittest.TestCase):
    def test_every_source_text_has_an_english_translation(self):
        missing = [f"{name}:{line} {text!r}" for name, line, text in source_texts() if text not in EN]
        self.assertEqual(missing, [])

    def test_placeholders_match(self):
        for key, value in EN.items():
            with self.subTest(key=key):
                self.assertEqual(fields(key), fields(value))

    def test_no_unused_entries(self):
        used = {text for _, _, text in source_texts()}
        self.assertEqual(sorted(set(EN) - used), [])

    def test_translations_are_english(self):
        cyrillic = [value for value in EN.values() if any("а" <= char.lower() <= "я" or char in "ёЁ" for char in value)]
        self.assertEqual(cyrillic, [])

    def test_tr_formats_in_both_languages(self):
        self.assertEqual(i18n.tr_in("ru", "Скопировано строк: {0:,}", 1200), "Скопировано строк: 1,200")
        self.assertEqual(i18n.tr_in("en", "Скопировано строк: {0:,}", 1200), "Rows copied: 1,200")
        self.assertEqual(i18n.tr_in("en", "Text without translation"), "Text without translation")
        self.assertEqual(i18n.tr_in("en", "{a} {b}"), "{a} {b}", "text without arguments is not formatted")

    def test_language_detection(self):
        self.assertIn(i18n.system_language(), i18n.LANGUAGES)
        self.assertIsNone(i18n.saved_language(ROOT / "missing-settings.json"))


class EnglishDissectTest(unittest.TestCase):
    def setUp(self):
        self.saved, i18n.LANG = i18n.LANG, "en"

    def tearDown(self):
        i18n.LANG = self.saved

    def test_packet_fields_in_english(self):
        import dissect
        from tests import frames
        data = next(data for title, data, _ in frames.sample_frames() if title == "tcp-syn")
        texts = []
        stack = dissect.dissect(1, data)
        while stack:
            node = stack.pop()
            texts.append(node["text"])
            stack.extend(node["children"])
        self.assertIn("Destination port: 443 (HTTPS)", texts)
        self.assertIn("Time to live (TTL): 64", texts)
        with self.assertRaisesRegex(dissect.FilterError, "Missing closing parenthesis"):
            dissect.compile_filter("(tcp")


if __name__ == "__main__":
    unittest.main()
