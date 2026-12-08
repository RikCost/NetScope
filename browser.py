import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
from urllib.parse import urlsplit
from urllib.request import build_opener, ProxyHandler

import websocket

from i18n import tr


def validate_url(url):
    parsed = urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError(tr("Введите адрес http:// или https://."))


def edge_path():
    for location in ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"):
        if folder := os.environ.get(location):
            candidate = Path(folder) / "Microsoft" / "Edge" / "Application" / "msedge.exe"
            if candidate.is_file():
                return candidate
    raise FileNotFoundError(tr("Не найден установленный Microsoft Edge."))


def inspect_page(url, cancelled=None):
    validate_url(url)
    with tempfile.TemporaryDirectory(prefix="NetScope-Edge-", ignore_cleanup_errors=True) as location:
        profile = Path(location)
        edge = subprocess.Popen(
            [str(edge_path()), "--headless=new", "--remote-debugging-address=127.0.0.1",
             "--remote-debugging-port=0", f"--user-data-dir={profile}", "--no-first-run",
             "--disable-background-networking", "about:blank"],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            return page_requests(edge, profile, url, cancelled)
        finally:
            if edge.poll() is None:
                edge.terminate()
                try:
                    edge.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    edge.kill()
                    edge.wait(timeout=5)


def page_requests(edge, profile, url, cancelled):
    port_file = profile / "DevToolsActivePort"
    opener = build_opener(ProxyHandler({}))
    timeout = time.monotonic() + 10
    while True:
        if cancelled is not None and cancelled.is_set():
            return []
        if edge.poll() is not None or time.monotonic() > timeout:
            raise RuntimeError(tr("Не удалось запустить изолированный сеанс Edge."))
        if port_file.exists():
            lines = port_file.read_text(encoding="ascii").splitlines()
            if lines and lines[0].isdigit():
                port = int(lines[0])
                try:
                    with opener.open(f"http://127.0.0.1:{port}/json/list", timeout=1) as response:
                        targets = json.load(response)
                except (OSError, ValueError):
                    targets = []
                target = next((item for item in targets if item.get("type") == "page"), None)
                if target:
                    break
        time.sleep(0.1)
    connection = websocket.create_connection(
        f"ws://127.0.0.1:{port}/devtools/page/{target['id']}", timeout=0.25, suppress_origin=True,
        http_no_proxy=["127.0.0.1"],
    )
    try:
        connection.send(json.dumps({"id": 1, "method": "Network.enable"}))
        connection.send(json.dumps({"id": 2, "method": "Page.enable"}))
        connection.send(json.dumps({"id": 3, "method": "Page.navigate", "params": {"url": url}}))
        rows = []
        requests = {}
        loaded = False
        last_event = time.monotonic()
        timeout = last_event + 18
        while time.monotonic() < timeout:
            if cancelled is not None and cancelled.is_set():
                return []
            try:
                event = json.loads(connection.recv())
            except websocket.WebSocketTimeoutException:
                if loaded and time.monotonic() - last_event > 1.5:
                    break
                continue
            method, details = event.get("method"), event.get("params", {})
            if event.get("id") in (1, 2, 3) and "error" in event:
                raise RuntimeError(event["error"].get("message", tr("Ошибка Edge DevTools")))
            if event.get("id") == 3 and (error := event.get("result", {}).get("errorText")):
                raise RuntimeError(tr("Edge не загрузил страницу. {error}", error=error))
            if method == "Page.loadEventFired":
                loaded = True
            if method not in ("Network.requestWillBeSent", "Network.responseReceived",
                              "Network.loadingFinished", "Network.loadingFailed"):
                continue
            last_event = time.monotonic()
            request_id = details["requestId"]
            stamp = details.get("timestamp")
            row = requests.get(request_id)
            if method == "Network.requestWillBeSent":
                if row and "redirectResponse" in details:
                    merge_response(row, details["redirectResponse"], stamp)
                request = details["request"]
                if request["url"].startswith(("https://", "http://")):
                    row = {"request": request, "start": stamp, "type": details.get("type")}
                    requests[request_id] = row
                    rows.append(row)
            elif row and method == "Network.responseReceived":
                merge_response(row, details["response"], stamp)
            elif row and method == "Network.loadingFinished":
                row["transferredBytes"] = details.get("encodedDataLength")
                row["time"] = round((stamp - row["start"]) * 1000, 1)
            elif row and method == "Network.loadingFailed":
                row["error"] = details.get("errorText")
                row["time"] = round((stamp - row["start"]) * 1000, 1)
        return [
            (row["request"]["method"], row.get("response", {}).get("status", "—"),
             row.get("time", "—"), row["request"]["url"], row)
            for row in mark_incomplete(rows)
        ]
    finally:
        connection.close(timeout=1)


def merge_response(row, response, stamp):
    row["response"] = response
    row["time"] = round((stamp - row["start"]) * 1000, 1)


def mark_incomplete(rows):
    for row in rows:
        if "response" not in row and "error" not in row:
            row["error"] = tr("Ответ не получен за время наблюдения.")
        yield row
