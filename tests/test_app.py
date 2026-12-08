"""Вспомогательные функции из NetScope.pyw (без запуска окна)."""

import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
DATA = Path(__file__).resolve().parent / "data"
spec = importlib.util.spec_from_file_location("netscope_app", ROOT / "NetScope.pyw")
app = importlib.util.module_from_spec(spec)
spec.loader.exec_module(app)


class PingTest(unittest.TestCase):
    def test_parse_lines(self):
        self.assertEqual(app.parse_ping_line("Ответ от 8.8.8.8: число байт=32 время=12мс TTL=117"), 12.0)
        self.assertEqual(app.parse_ping_line("Reply from 1.1.1.1: bytes=32 time=7ms TTL=58"), 7.0)
        self.assertEqual(app.parse_ping_line("Reply from 1.1.1.1: bytes=32 time<1ms TTL=58"), 0.5)
        self.assertIsNone(app.parse_ping_line("Превышен интервал ожидания для запроса."))
        self.assertIsNone(app.parse_ping_line("Request timed out."))
        self.assertIsNone(app.parse_ping_line("Ответ от 192.168.1.1: Заданный узел недоступен."))
        self.assertIs(app.parse_ping_line("Обмен пакетами с 8.8.8.8 по с 32 байтами данных:"), False)
        self.assertIs(app.parse_ping_line(""), False)

    def test_stats(self):
        stats = app.ping_stats([10, None, 20, 30, None])
        self.assertEqual((stats["sent"], stats["lost"]), (5, 2))
        self.assertAlmostEqual(stats["loss"], 40.0)
        self.assertEqual((stats["min"], stats["avg"], stats["max"]), (10, 20, 30))
        self.assertAlmostEqual(stats["jitter"], 10.0)
        self.assertNotIn("avg", app.ping_stats([None]))
        self.assertEqual(app.format_ms(0.5), "<1 мс")
        self.assertEqual(app.format_ms(12.345, 1), "12.3 мс")


class FormattingTest(unittest.TestCase):
    def test_endpoint_and_bytes(self):
        self.assertEqual(app.endpoint("10.0.0.1", 80), "10.0.0.1:80")
        self.assertEqual(app.endpoint("::1", 80), "[::1]:80")
        self.assertEqual(app.endpoint("", 80), "—")
        self.assertEqual(app.format_bytes(512), "512 Б")
        self.assertEqual(app.format_bytes(1536), "1.5 КиБ")
        self.assertEqual(app.format_duration(3725), "1:02:05")

    def test_hex_dump_layout(self):
        line = app.hex_dump(bytes(range(16))).splitlines()[0]
        self.assertTrue(line.startswith("0000   00 01 02 03 04 05 06 07  08 09"))
        self.assertEqual(line[58:], "················")

    def test_sort_key_orders_numbers_before_text(self):
        values = ["—", 10, "9", "abc", 2.5]
        self.assertEqual(sorted(values, key=app.sort_key), [2.5, "9", 10, "abc", "—"])


class CsvAndSettingsTest(unittest.TestCase):
    def test_csv_protects_formulas(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "out.csv"
            app.write_csv(path, ["a", "b"], [("=SUM(A1)", 5), ("@x", "-1"), ("ok", None)])
            lines = path.read_text(encoding="utf-8-sig").splitlines()
        self.assertEqual(lines, ["a;b", "'=SUM(A1);5", "'@x;'-1", "ok;"])

    def test_settings_round_trip_and_damage(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "NetScope" / "settings.json"
            app.save_settings({"tab": 3, "name": "сеть"}, path)
            self.assertEqual(app.load_settings(path), {"tab": 3, "name": "сеть"})
            path.write_text("{broken", encoding="utf-8")
            self.assertEqual(app.load_settings(path), {})
            path.write_text("[1, 2]", encoding="utf-8")
            self.assertEqual(app.load_settings(path), {})
        self.assertEqual(app.load_settings(Path(folder) / "missing.json"), {})

    def test_fit_geometry(self):
        left, top, width, height = app.virtual_screen()
        self.assertEqual(app.fit_geometry(f"1000x700+{left + 10}+{top + 10}"), f"1000x700+{left + 10}+{top + 10}")
        self.assertEqual(app.fit_geometry(f"1000x700+{left + width + 500}+{top + 10}"), "1000x700")
        self.assertIsNone(app.fit_geometry("garbage"))
        self.assertIsNone(app.fit_geometry("50x50+0+0"))


class HttpTest(unittest.TestCase):
    def test_har_rows_and_timing(self):
        rows = app.decode_har(DATA / "sample.har")
        self.assertEqual([row[1] for row in rows], [200, 200, 404, 500])
        timings = [app.App.http_timing(row[4]) for row in rows]
        self.assertAlmostEqual(timings[1][0] - timings[0][0], 0.19, places=3)
        self.assertEqual(timings[3][1], 310.0)
        self.assertEqual(app.App.http_size(rows[0][4]), 1200)

    def test_describe_http(self):
        rows = app.decode_har(DATA / "sample.har")
        text = app.describe_http(rows[0][4])
        self.assertTrue(text.startswith("GET https://example.com/"))
        self.assertIn("── Заголовки ответа (1) ──", text)
        self.assertIn("<html></html>", text)
        self.assertIn("Ошибка: net::ERR", app.describe_http({"request": {"method": "GET", "url": "x"},
                                                             "error": "net::ERR_NAME_NOT_RESOLVED"}))

    def test_har_without_entries_list(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "bad.har"
            path.write_text(json.dumps({"log": {"entries": {}}}), encoding="utf-8")
            with self.assertRaises(ValueError):
                app.decode_har(path)


if __name__ == "__main__":
    unittest.main()
