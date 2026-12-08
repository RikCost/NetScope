"""Пересоздаёт эталонные файлы в tests/data. Запуск: py -3 tests/make_fixtures.py"""

import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import frames  # noqa: E402

DATA = Path(__file__).resolve().parent / "data"


def har():
    entries = []
    for number, (url, status, start, duration) in enumerate((
        ("https://example.com/", 200, 0, 180), ("https://example.com/app.js", 200, 190, 240),
        ("https://example.com/missing.css", 404, 200, 30), ("https://api.example.com/data", 500, 460, 310),
    )):
        entries.append({
            "startedDateTime": f"2026-12-08T12:00:00.{start:03d}Z", "time": duration,
            "request": {"method": "GET", "url": url, "headers": [{"name": "Accept", "value": "*/*"}]},
            "response": {"status": status, "statusText": "", "headers": [{"name": "Content-Type", "value": "text/html"}],
                         "bodySize": 1000 * (number + 1), "headersSize": 200, "content": {"text": "<html></html>"}},
        })
    return json.dumps({"log": {"version": "1.2", "entries": entries}}, indent=1)


def main():
    DATA.mkdir(exist_ok=True)
    sample = frames.sample_frames()
    (DATA / "sample.pcap").write_bytes(frames.pcap(sample))
    (DATA / "sample-be-ns.pcap").write_bytes(frames.pcap(sample[:3], endian=">", nanoseconds=True))
    (DATA / "sample.pcapng").write_bytes(frames.pcapng(sample))
    (DATA / "sample.har").write_text(har(), encoding="utf-8")
    for path in sorted(DATA.iterdir()):
        print(f"{path.name}: {path.stat().st_size} байт")


if __name__ == "__main__":
    main()
