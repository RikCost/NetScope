import collections
import concurrent.futures
import csv
from contextlib import suppress
import ctypes
import datetime
import ipaddress
import json
import os
from pathlib import Path
import queue
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import tkinter as tk
from tkinter import filedialog, font as tkfont, messagebox, ttk
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

import psutil

import i18n
from i18n import tr

from browser import inspect_page, validate_url
from dissect import FilterError, compile_filter, dissect, looks_like_filter
import tools
from netdata import NO_WINDOW, SYSTEM, ProcessMap, connections, inspect_capture, ip, route_host, system_command


BG = "#0F1722"
PANEL = "#172333"
PANEL_ALT = "#1B2A3D"
LINE = "#2A3D53"
HOVER = "#33506F"
SELECT = "#2E5A8A"
FG = "#E8F0FB"
MUTED = "#8FA5BC"
BLUE = "#80BCFF"
TEAL = "#65E4CB"
AMBER = "#F5C26B"
RED = "#FF7A7A"
ACCENT = "#2F6FB3"
ACCENT_HOVER = "#3B82CC"
DANGER = "#A8424A"
DANGER_HOVER = "#C24F58"
NEW_BG = "#174033"
GONE_BG = "#3F2028"
HIGHLIGHT_SECONDS = 4
FONT = "Segoe UI"

TCP_STATES = {
    "ESTABLISHED": "good", "LISTEN": "info", "SYN_SENT": "warn", "SYN_RECV": "warn",
    "TIME_WAIT": "dim", "CLOSE_WAIT": "dim", "FIN_WAIT1": "dim", "FIN_WAIT2": "dim",
    "LAST_ACK": "dim", "CLOSING": "dim", "CLOSE": "dim",
}


def endpoint(address, port):
    if not address:
        return "—"
    if not port:
        return address
    return f"[{address}]:{port}" if ":" in address else f"{address}:{port}"


def format_bytes(size):
    for unit in (tr("Б"), tr("КиБ"), tr("МиБ"), tr("ГиБ")):
        if abs(size) < 1024 or unit == tr("ГиБ"):
            return f"{size:,.0f} {unit}" if unit == tr("Б") else f"{size:,.1f} {unit}"
        size /= 1024


PING_REPLY = re.compile(r"(?:time|время)\s*([=<])\s*(\d+(?:[.,]\d+)?)\s*(?:ms|мс)", re.IGNORECASE)
PING_LOSS = re.compile(r"timed out|интервал ожидания|unreachable|недоступ|general failure|сбой|transmit failed|"
                       r"ошибка передачи|expired in transit|истек", re.IGNORECASE)


def parse_ping_line(line):
    """Задержка в мс для ответа, None для потери, False если строка не о пакете."""
    if "TTL=" in line.upper():
        match = PING_REPLY.search(line)
        if match:
            value = float(match.group(2).replace(",", "."))
            return value / 2 if match.group(1) == "<" else value
    if PING_LOSS.search(line):
        return None
    return False


def format_ms(value, digits=None):
    if value < 1:
        return tr("<1 мс")
    return tr("{value:.{0}f} мс", digits, value=value) if digits is not None else tr("{value:g} мс", value=value)


def ping_stats(samples):
    values = [value for value in samples if value is not None]
    lost = len(samples) - len(values)
    stats = {"sent": len(samples), "lost": lost, "loss": lost / len(samples) * 100 if samples else 0.0}
    if values:
        stats.update(min=min(values), avg=sum(values) / len(values), max=max(values), last=samples[-1])
        diffs = [abs(b - a) for a, b in zip(values, values[1:])]
        stats["jitter"] = sum(diffs) / len(diffs) if diffs else 0.0
    return stats


def format_duration(seconds):
    seconds = int(seconds)
    hours, rest = divmod(seconds, 3600)
    return f"{hours}:{rest // 60:02}:{rest % 60:02}" if hours else f"{rest // 60:02}:{rest % 60:02}"


def hex_dump(data):
    lines = []
    for offset in range(0, len(data), 16):
        chunk = data[offset:offset + 16]
        hexed = " ".join(f"{byte:02x}" for byte in chunk)
        hexed = hexed[:23] + " " + hexed[23:] if len(chunk) > 8 else hexed
        text = "".join(chr(byte) if 32 <= byte < 127 else "·" for byte in chunk)
        lines.append(f"{offset:04x}   {hexed:<48}   {text}")
    return "\n".join(lines)


def header_items(headers):
    if isinstance(headers, dict):
        return list(headers.items())
    if isinstance(headers, list):
        return [(item.get("name", ""), item.get("value", "")) for item in headers if isinstance(item, dict)]
    return []


def describe_http(detail):
    request = detail.get("request") or {}
    response = detail.get("response") or {}
    lines = [f"{request.get('method', '?')} {request.get('url', '')}"]
    status = response.get("status")
    if status not in (None, ""):
        text = response.get("statusText") or ""
        lines.append(tr("Статус: {status} {0}", text, status=status).rstrip())
    if response.get("url") and response.get("url") != request.get("url"):
        lines.append(tr("Итоговый адрес: {0}", response['url']))
    for label, key in ((tr("Тип"), "type"), (tr("Время, мс"), "time"), (tr("Передано, байт"), "transferredBytes")):
        if detail.get(key) not in (None, ""):
            lines.append(f"{label}: {detail[key]}")
    if response.get("remoteIPAddress"):
        lines.append(tr("Сервер: {0}", endpoint(response['remoteIPAddress'], response.get('remotePort'))))
    if detail.get("error"):
        lines.append(tr("Ошибка: {0}", detail['error']))
    for title, headers in ((tr("Заголовки запроса"), request.get("headers")),
                           (tr("Заголовки ответа"), response.get("headers"))):
        items = header_items(headers)
        if items:
            width = min(32, max(len(str(name)) for name, _ in items))
            lines.append(f"\n── {title} ({len(items)}) ──")
            lines.extend(f"{str(name):<{width}}  {value}" for name, value in items)
    content = response.get("content")
    if isinstance(content, dict):
        content = content.get("text")
    if content:
        suffix = tr(" · показаны первые 64 КиБ") if response.get("truncated") else ""
        lines.append(tr("\n── Тело ответа{suffix} ──", suffix=suffix))
        lines.append(str(content))
    return "\n".join(lines)


def decode_har(path):
    with open(path, encoding="utf-8-sig") as file:
        entries = json.load(file)["log"]["entries"]
    if not isinstance(entries, list):
        raise ValueError(tr("В HAR отсутствует список запросов."))
    rows = []
    for entry in entries:
        request, response = entry["request"], entry["response"]
        rows.append((request["method"], response["status"], entry.get("time", "?"), request["url"], entry))
    return rows


class HttpRedirects(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, new_url):
        validate_url(new_url)
        redirected = super().redirect_request(request, fp, code, message, headers, new_url)
        if redirected is not None and request.get_method() == "HEAD":
            redirected.method = "HEAD"
        return redirected


def get_http(url, method):
    validate_url(url)
    start = time.monotonic()
    request = Request(url, method=method, headers={"User-Agent": "NetScope/1.0"})
    try:
        response = build_opener(HttpRedirects()).open(request, timeout=12)
    except HTTPError as error:
        response = error
    with response:
        headers = [{"name": key, "value": value} for key, value in response.headers.items()]
        data = response.read(65_537) if method == "GET" else b""
        charset = response.headers.get_content_charset() or "utf-8"
        try:
            content = data[:65_536].decode(charset, errors="replace")
        except (LookupError, UnicodeError):
            content = data[:65_536].decode("utf-8", errors="replace")
        detail = {
            "request": {"method": method, "url": url, "headers": dict(request.header_items())},
            "response": {
                "status": response.status, "url": response.geturl(), "headers": headers,
                "content": content,
                "truncated": len(data) > 65_536,
            },
        }
        return method, response.status, round((time.monotonic() - start) * 1000, 1), url, detail


def csv_safe(value):
    """Защищает от выполнения формул при открытии CSV в Excel."""
    if isinstance(value, str) and (value.lstrip().startswith(("=", "+", "-", "@"))
                                   or value.startswith(("\r", "\n", "\t"))):
        return "'" + value
    return value


def write_csv(path, headers, rows):
    with open(path, "w", encoding="utf-8-sig", newline="") as file:
        writer = csv.writer(file, delimiter=";")
        writer.writerow(headers)
        writer.writerows([csv_safe(value) for value in row] for row in rows)


def write_usage(path, usage):
    write_csv(path, [tr("Процесс"), "PID", tr("Получено (байт)"), tr("Отправлено (байт)")],
              ((name, pid, rx, tx) for (pid, name), (rx, tx) in usage))


FROZEN = getattr(sys, "frozen", False)


def resource_path(name):
    """Путь к файлу рядом с программой — и в исходниках, и внутри сборки PyInstaller."""
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    return base / name


SETTINGS_PATH = Path(os.environ.get("APPDATA") or Path.home()) / "NetScope" / "settings.json"


def load_settings(path=SETTINGS_PATH):
    try:
        with open(path, encoding="utf-8") as file:
            data = json.load(file)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_settings(data, path=SETTINGS_PATH):
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(".tmp")
    with open(temp, "w", encoding="utf-8") as file:
        json.dump(data, file, ensure_ascii=False, indent=2)
    temp.replace(path)


def virtual_screen():
    metrics = ctypes.windll.user32.GetSystemMetrics
    return metrics(76), metrics(77), metrics(78), metrics(79)


def fit_geometry(geometry):
    """Возвращает сохранённую геометрию окна, если окно хотя бы частично видно на экранах."""
    try:
        size, x, y = geometry.replace("+-", "+ -").replace("+", " ").split()
        width, height = map(int, size.split("x"))
        x, y = int(x.replace(" ", "")), int(y.replace(" ", ""))
    except (AttributeError, ValueError):
        return None
    left, top, screen_w, screen_h = virtual_screen()
    if width < 200 or height < 150:
        return None
    if x + width < left + 120 or x > left + screen_w - 120 or y < top - 10 or y > top + screen_h - 80:
        return f"{width}x{height}"
    return f"{width}x{height}+{x}+{y}"


def save_capture_file(etl, dest, owners, addresses):
    staged = etl.with_suffix(".pcapng")
    staged.unlink(missing_ok=True)
    system_command("pktmon", "etl2pcap", etl, "--out", staged, timeout=90)
    result = inspect_capture(staged, owners, addresses)
    fd, temp_name = tempfile.mkstemp(prefix=".netscope-", dir=dest.parent)
    os.close(fd)
    temp_path = Path(temp_name)
    try:
        shutil.copyfile(staged, temp_path)
        temp_path.replace(dest)
    finally:
        with suppress(OSError):
            temp_path.unlink(missing_ok=True)
    with suppress(OSError):
        staged.unlink()
        etl.unlink()
        etl.parent.rmdir()
    return result


def sort_key(value):
    if isinstance(value, (int, float)):
        return 0, value, ""
    try:
        return 0, float(str(value).replace(",", "")), ""
    except ValueError:
        return 1, 0, str(value).casefold()


TRANSLATED_LABELS = ("Все протоколы", "Основные", "Системный", "Сравнить все")


def source_label(value):
    """Settings keep fixed combobox entries in their source form, independent of the interface language."""
    return next((label for label in TRANSLATED_LABELS if value == tr(label)), value)


def local_label(value):
    for label in TRANSLATED_LABELS:
        if value in (label, i18n.tr_in("en", label)):
            return tr(label)
    return value


class Tooltip:
    def __init__(self, widget, text):
        self.widget, self.text, self.window, self.pending = widget, text, None, None
        widget.bind("<Enter>", self.schedule, add="+")
        widget.bind("<Leave>", self.hide, add="+")
        widget.bind("<ButtonPress>", self.hide, add="+")

    def schedule(self, _):
        self.pending = self.widget.after(550, self.show)

    def show(self):
        self.pending = None
        x = self.widget.winfo_rootx() + 8
        y = self.widget.winfo_rooty() + self.widget.winfo_height() + 6
        self.window = tk.Toplevel(self.widget)
        self.window.wm_overrideredirect(True)
        self.window.wm_geometry(f"+{x}+{y}")
        tk.Label(self.window, text=self.text, justify="left", bg=LINE, fg=FG, padx=9, pady=5,
                 font=(FONT, 9), wraplength=420).pack()

    def hide(self, _=None):
        if self.pending:
            self.widget.after_cancel(self.pending)
            self.pending = None
        if self.window:
            self.window.destroy()
            self.window = None


class Table:
    """Treeview с сортировкой, полосами, цветными строками, копированием и пустым состоянием."""

    HIGHLIGHT = ("new", "gone")

    def __init__(self, app, parent, columns, empty=tr("Нет данных"), sortable=True, actions=(), name="table",
                 exporter=None, side=None, painter=None):
        self.app, self.sortable, self.actions, self.name, self.exporter = app, sortable, actions, name, exporter
        self.side, self.painter, self.side_pending = None, painter, False
        frame = ttk.Frame(parent, style="Card.TFrame")
        frame.pack(fill="both", expand=True)
        self.columns = [column[0] for column in columns]
        self.view = ttk.Treeview(frame, columns=tuple(range(len(columns))), show="headings", selectmode="browse")
        for index, column in enumerate(columns):
            name, width = column[0], column[1]
            anchor = column[2] if len(column) > 2 else "w"
            self.view.heading(index, text=name, anchor=anchor,
                              command=(lambda c=index: self.sort_by(c)) if sortable else "")
            self.view.column(index, width=app.px(width), minwidth=app.px(min(width, 60)),
                             stretch=width >= 150, anchor=anchor)
        scroll = ttk.Scrollbar(frame, orient="vertical", command=self.view.yview)
        scroll.pack(side="right", fill="y")
        if side:
            self.side = tk.Canvas(frame, width=app.px(side), bg=PANEL, highlightthickness=0, bd=0)
            self.side.pack(side="right", fill="y")
            self.side.bind("<Configure>", lambda _: self.paint_side())
            self.side.bind("<Button-1>", self.side_click)
            self.side.bind("<MouseWheel>", lambda event: self.view.yview_scroll(-1 if event.delta > 0 else 1, "units"))
            self.view.configure(yscrollcommand=lambda *args: (scroll.set(*args), self.paint_side()))
        else:
            self.view.configure(yscrollcommand=scroll.set)
        self.view.pack(side="left", fill="both", expand=True)
        self.view.tag_configure("odd", background=PANEL_ALT)
        for tag, color in (("good", TEAL), ("info", BLUE), ("warn", AMBER), ("bad", RED), ("dim", MUTED)):
            self.view.tag_configure(tag, foreground=color)
        self.view.tag_configure("new", background=NEW_BG)
        self.view.tag_configure("gone", background=GONE_BG, foreground=RED)
        self.empty = ttk.Label(self.view, text=empty, style="Empty.TLabel", justify="center")
        self.rows, self.sort = [], None
        self.visible = list(range(len(columns)))
        self.menu = tk.Menu(self.view, tearoff=False, bg=PANEL, fg=FG, activebackground=SELECT,
                            activeforeground=FG, bd=0, font=(FONT, 10))
        self.view.bind("<Button-3>", self.popup)
        for sequence in ("<Control-c>", "<Control-Cyrillic_es>"):
            self.view.bind(sequence, lambda _: self.copy())
        for sequence in ("<Control-C>", "<Control-Cyrillic_ES>", "<Control-Shift-c>", "<Control-Shift-C>",
                         "<Control-Shift-Cyrillic_es>", "<Control-Shift-Cyrillic_ES>"):
            self.view.bind(sequence, lambda _: (self.copy_all(), "break")[1])
        self.render()

    def set_rows(self, rows, empty=None):
        """rows: (iid, значения, ключи сортировки или None, тег цвета или "")."""
        self.rows = list(rows)
        if empty is not None:
            self.empty.configure(text=empty)
        self.render()

    def render(self):
        view = self.view
        selected = view.selection()
        top = view.yview()[0]
        rows = self.rows
        if self.sort:
            column, reverse = self.sort
            rows = sorted(rows, key=lambda row: sort_key((row[2] or row[1])[column]), reverse=reverse)
        view.delete(*view.get_children())
        for number, (iid, values, _, tag) in enumerate(rows):
            tags = tuple(tag) if isinstance(tag, (tuple, list)) else ((tag,) if tag else ())
            if number % 2 and not any(item in self.HIGHLIGHT for item in tags):
                tags = ("odd",) + tags
            view.insert("", "end", iid=iid, values=values, tags=tags)
        if selected and view.exists(selected[0]):
            view.selection_set(selected[0])
            view.focus(selected[0])
        view.yview_moveto(top)
        if rows:
            self.empty.place_forget()
        else:
            self.empty.place(relx=0.5, rely=0.5, anchor="center")
        self.paint_side()

    def paint_side(self):
        if self.side is None or self.side_pending:
            return
        self.side_pending = True
        self.side.after_idle(self.paint_side_now)

    def visible_rows(self):
        rows = []
        for iid in self.view.get_children():
            box = self.view.bbox(iid)
            if box:
                rows.append((iid, box[1], box[1] + box[3]))
        return rows

    def paint_side_now(self):
        self.side_pending = False
        if self.side is not None and self.painter:
            self.painter(self, self.side, self.visible_rows())

    def side_click(self, event):
        for iid, top, bottom in self.visible_rows():
            if top <= event.y < bottom:
                self.view.selection_set(iid)
                self.view.focus(iid)
                self.view.focus_set()
                break

    def sort_by(self, column):
        if self.sort and self.sort[0] == column:
            sort = None if self.sort[1] else (column, True)
        else:
            sort = (column, False)
        self.set_sort(sort)

    def set_sort(self, sort):
        if sort is not None:
            column, reverse = sort
            if not self.sortable or not isinstance(column, int) or not 0 <= column < len(self.columns):
                return
            sort = (column, bool(reverse))
        self.sort = sort
        for index, name in enumerate(self.columns):
            arrow = ""
            if self.sort and self.sort[0] == index:
                arrow = "  ▼" if self.sort[1] else "  ▲"
            self.view.heading(index, text=name + arrow)
        self.render()

    def set_visible(self, columns):
        self.visible = list(columns)
        self.view.configure(displaycolumns=tuple(self.visible))

    def selected(self):
        selection = self.view.selection()
        return selection[0] if selection else None

    def visible_values(self, iid):
        values = self.view.item(iid, "values")
        return [values[index] for index in self.visible]

    def headers(self):
        return [self.columns[index] for index in self.visible]

    def table_rows(self):
        """Все строки в текущем порядке и фильтре — для копирования и экспорта."""
        if self.exporter:
            return self.exporter()
        return self.headers(), [self.visible_values(iid) for iid in self.view.get_children()]

    def clip(self, text, message):
        self.app.root.clipboard_clear()
        self.app.root.clipboard_append(text)
        self.app.say(message, "ok")

    def copy(self, column=None):
        iid = self.selected()
        if iid is None:
            return
        values = self.view.item(iid, "values")
        text = str(values[column]) if column is not None else "\t".join(map(str, self.visible_values(iid)))
        self.clip(text, tr("Скопировано в буфер обмена"))

    def copy_all(self):
        headers, rows = self.table_rows()
        if not rows:
            self.app.say(tr("Таблица пуста — копировать нечего"), "warn")
            return
        lines = ["\t".join(headers)] + ["\t".join(map(str, row)) for row in rows]
        self.clip("\n".join(lines), tr("Скопировано строк: {0:,}", len(rows)))

    def export(self):
        headers, rows = self.table_rows()
        if not rows:
            self.app.say(tr("Таблица пуста — сохранять нечего"), "warn")
            return
        path = filedialog.asksaveasfilename(
            parent=self.app.root, defaultextension=".csv", filetypes=[("CSV (Excel)", "*.csv")],
            initialfile=f"{self.name}-{time.strftime('%Y%m%d-%H%M%S')}.csv")
        if not path:
            return
        try:
            write_csv(path, headers, rows)
            self.app.say(tr("Сохранено строк: {0:,} · {path}", len(rows), path=path), "ok")
        except OSError as error:
            self.app.error(error)

    def popup(self, event):
        iid = self.view.identify_row(event.y)
        self.menu.delete(0, "end")
        if iid:
            self.view.selection_set(iid)
            self.view.focus(iid)
            column = self.view.identify_column(event.x)
            position = int(column[1:]) - 1 if column.startswith("#") and column[1:].isdigit() else -1
            self.menu.add_command(label=tr("Копировать строку"), accelerator="Ctrl+C", command=self.copy)
            if 0 <= position < len(self.visible):
                index = self.visible[position]
                self.menu.add_command(label=tr("Копировать «{0}»", self.columns[index]), command=lambda: self.copy(index))
        self.menu.add_command(label=tr("Копировать все строки"), accelerator="Ctrl+Shift+C", command=self.copy_all)
        self.menu.add_command(label=tr("Сохранить таблицу в CSV…"), command=self.export)
        enabled = [(label, action) for label, action, available in self.actions if iid and available(iid)]
        if enabled:
            self.menu.add_separator()
            for label, action in enabled:
                self.menu.add_command(label=label, command=lambda a=action: a(iid))
        self.menu.tk_popup(event.x_root, event.y_root)


class App:
    def __init__(self, root):
        self.root = root
        self.jobs = queue.Queue()
        self.capture = None
        self.capture_started = None
        self.pending_capture = None
        self.capture_busy = False
        self.closed = False
        self.shutdown_event = threading.Event()
        self.packets = []
        self.packet_page = 0
        self.usage = []
        self.http_rows = []
        self.conn_rows = []
        self.conn_remote = {}
        self.conn_pid = {}
        self.route_last = None
        self.conn_busy = False
        self.conn_prev = {}
        self.conn_new = {}
        self.conn_gone = {}
        self.conn_seen_at = None
        self.conn_events = collections.deque()
        self.dns_cache = {}
        self.dns_pending = set()
        self.dns_queue = None
        self.settings = load_settings()
        self.language = self.settings.get("language") if self.settings.get("language") in i18n.LANGUAGES else None
        self.normal_geometry = None
        self.preferred_adapter = ""
        self.history = {}
        self.previous = None
        self.route_proc = None
        self.route_stopped = False
        self.busy_count = 0
        self.timers = {}
        self.chart_hover = None
        self.admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
        self.scale = max(1.0, root.winfo_fpixels("1i") / 96)
        families = set(tkfont.families(root))
        self.mono = next((name for name in ("Cascadia Mono", "Consolas") if name in families), "Courier New")
        root.title(tr("NetScope · Сетевой анализатор") + (tr(" · Администратор") if self.admin else ""))
        root.geometry(f"{self.px(1200)}x{self.px(780)}")
        root.minsize(self.px(940), self.px(620))
        root.configure(background=BG)
        with suppress(tk.TclError):
            root.iconbitmap(default=str(resource_path("netscope.ico")))
        self.style()
        self.build_header()
        self.build_statusbar()
        self.tabs = ttk.Notebook(root)
        self.tabs.pack(fill="both", expand=True, padx=self.px(18))
        self.search_fields = {}
        self.build_connections()
        self.build_usage()
        self.build_capture()
        self.build_route()
        self.build_http()
        self.build_network()
        self.build_dns()
        self.build_ports()
        self.apply_settings()
        self.tabs.bind("<<NotebookTabChanged>>", lambda _: self.refresh_if_needed())
        self.bind_shortcuts()
        root.bind("<Configure>", self.track_geometry, add="+")
        root.protocol("WM_DELETE_WINDOW", self.close)
        root.after(100, self.dispatch)
        root.after(100, self.tick)

    def px(self, value):
        return int(round(value * self.scale))

    # ── настройки ───────────────────────────────────────────────────────────

    def tables(self):
        return (self.conn_table, self.activity_table, self.usage_table, self.packet_table, self.http_table,
                self.net_table, self.dns_table, self.port_table)

    def apply_settings(self):
        data = self.settings

        def get(key, kind, default):
            value = data.get(key, default)
            return value if isinstance(value, kind) else default

        geometry = fit_geometry(get("geometry", str, ""))
        if geometry:
            self.root.geometry(geometry)
        if get("zoomed", bool, False):
            self.root.after(50, lambda: self.root.state("zoomed"))
        tab = get("tab", int, 0)
        if 0 <= tab < len(self.tabs.tabs()):
            self.tabs.select(tab)
        for var, key in ((self.conn_hide_local, "hide_loopback"), (self.conn_established, "only_established"),
                         (self.conn_live, "auto_refresh"), (self.conn_resolve, "resolve_names"),
                         (self.full_capture, "full_capture"), (self.http_raw, "http_raw_json"),
                         (self.net_only_up, "only_connected_adapters"), (self.port_tls, "check_tls")):
            var.set(get(key, bool, var.get()))
        if get("usage_mode", str, "") in ("live", "capture"):
            self.usage_mode.set(data["usage_mode"])
            self.switch_usage()
        proto = local_label(get("protocol", str, ""))
        if proto in self.conn_proto.cget("values"):
            self.conn_proto.set(proto)
        if get("http_method", str, "") in ("GET", "HEAD"):
            self.http_method.set(data["http_method"])
        self.preferred_adapter = get("adapter", str, "")
        if local_label(get("dns_type", str, "")) in self.dns_type.cget("values"):
            self.dns_type.set(local_label(data["dns_type"]))
        if get("dns_server", str, ""):
            self.dns_server.set(local_label(data["dns_server"]))
        if get("port_timeout", str, "") in self.port_timeout.cget("values"):
            self.port_timeout.set(data["port_timeout"])
        if get("ports", str, ""):
            self.port_list.set(data["ports"])
        for combo, key in ((self.host_entry, "route_history"), (self.url_entry, "url_history"),
                           (self.dns_name, "dns_history"), (self.port_host, "port_history")):
            items = [item for item in get(key, list, []) if isinstance(item, str) and item.strip()][:15]
            combo.configure(values=items)
        sorts = get("sort", dict, {})
        for table in self.tables():
            sort = sorts.get(table.name)
            if isinstance(sort, list) and len(sort) == 2:
                table.set_sort(tuple(sort))
        self.update_name_column()

    def track_geometry(self, event):
        if event.widget is self.root and self.root.state() == "normal":
            self.normal_geometry = self.root.geometry()

    def collect_settings(self):
        zoomed = self.root.state() == "zoomed"
        return {
            "geometry": self.normal_geometry or (self.settings.get("geometry") if zoomed else self.root.geometry()),
            "zoomed": zoomed,
            "tab": self.current_tab(),
            "adapter": self.adapter.get(),
            "protocol": source_label(self.conn_proto.get()),
            "hide_loopback": self.conn_hide_local.get(),
            "only_established": self.conn_established.get(),
            "auto_refresh": self.conn_live.get(),
            "resolve_names": self.conn_resolve.get(),
            "full_capture": self.full_capture.get(),
            "usage_mode": self.usage_mode.get(),
            "http_method": self.http_method.get(),
            "http_raw_json": self.http_raw.get(),
            "route_history": list(self.host_entry.cget("values")),
            "url_history": list(self.url_entry.cget("values")),
            "dns_history": list(self.dns_name.cget("values")),
            "port_history": list(self.port_host.cget("values")),
            "dns_type": source_label(self.dns_type.get()),
            "dns_server": source_label(self.dns_server.get()),
            "ports": self.port_list.get(),
            "port_timeout": self.port_timeout.get(),
            "check_tls": self.port_tls.get(),
            "only_connected_adapters": self.net_only_up.get(),
            "language": self.language,
            "sort": {table.name: list(table.sort) for table in self.tables() if table.sort},
        }

    def store_settings(self):
        with suppress(OSError, tk.TclError):
            save_settings(self.collect_settings())

    # ── оформление ──────────────────────────────────────────────────────────

    def style(self):
        style = ttk.Style(self.root)
        style.theme_use("clam")
        style.configure(".", font=(FONT, 10), background=BG, foreground=FG, bordercolor=LINE,
                        lightcolor=PANEL, darkcolor=PANEL, troughcolor=PANEL, focuscolor=BLUE,
                        selectbackground=SELECT, selectforeground=FG, arrowcolor=MUTED,
                        insertcolor=FG, fieldbackground=PANEL)
        style.configure("TFrame", background=BG)
        style.configure("Card.TFrame", background=PANEL)
        style.configure("Header.TFrame", background=BG)
        style.configure("Status.TFrame", background=PANEL)
        style.configure("Title.TLabel", font=(FONT, 20, "bold"), foreground=FG)
        style.configure("Muted.TLabel", foreground=MUTED)
        style.configure("Hint.TLabel", foreground=MUTED, font=(FONT, 9))
        style.configure("Status.TLabel", background=PANEL, foreground=MUTED, font=(FONT, 9))
        style.configure("Empty.TLabel", background=PANEL, foreground=MUTED, font=(FONT, 10))
        style.configure("Badge.TLabel", background=PANEL, foreground=MUTED, padding=(10, 4), font=(FONT, 9))
        style.configure("Admin.TLabel", background="#163B3A", foreground=TEAL, padding=(10, 4), font=(FONT, 9, "bold"))
        style.configure("Rec.TLabel", background="#4A1F27", foreground=RED, padding=(10, 4), font=(FONT, 9, "bold"))
        style.configure("Value.TLabel", font=(FONT, 11, "bold"))
        style.configure("Rx.TLabel", foreground=TEAL, font=(FONT, 11, "bold"))
        style.configure("Tx.TLabel", foreground=BLUE, font=(FONT, 11, "bold"))

        style.configure("TNotebook", background=BG, borderwidth=0, tabmargins=(0, 0, 0, 0),
                        lightcolor=BG, darkcolor=BG, bordercolor=BG)
        style.configure("TNotebook.Tab", padding=(18, 8), background=BG, foreground=MUTED,
                        borderwidth=0, lightcolor=BG, darkcolor=BG, bordercolor=BG, font=(FONT, 10))
        style.map("TNotebook.Tab",
                  background=[("selected", PANEL), ("active", PANEL_ALT)],
                  foreground=[("selected", FG), ("active", FG)],
                  lightcolor=[("selected", BLUE)],
                  padding=[("selected", (18, 8))],
                  expand=[("selected", (0, 0, 0, 0))])

        for name, base, hover in (("TButton", PANEL_ALT, HOVER), ("Accent.TButton", ACCENT, ACCENT_HOVER),
                                  ("Danger.TButton", DANGER, DANGER_HOVER)):
            style.configure(name, padding=(12, 6), background=base, foreground=FG, borderwidth=1,
                            bordercolor=LINE if name == "TButton" else base, lightcolor=base, darkcolor=base,
                            focusthickness=0, focuscolor=base)
            style.map(name,
                      background=[("disabled", PANEL), ("pressed", hover), ("active", hover)],
                      lightcolor=[("disabled", PANEL), ("active", hover)],
                      darkcolor=[("disabled", PANEL), ("active", hover)],
                      bordercolor=[("disabled", LINE)],
                      foreground=[("disabled", "#5E7389")])
        style.configure("Tool.TButton", padding=(8, 6))
        style.configure("Segment.Toolbutton", padding=(12, 5), background=PANEL, foreground=MUTED,
                        bordercolor=LINE, lightcolor=PANEL, darkcolor=PANEL, relief="flat", font=(FONT, 9))
        style.map("Segment.Toolbutton",
                  background=[("selected", ACCENT), ("active", HOVER)],
                  foreground=[("selected", FG), ("active", FG)],
                  lightcolor=[("selected", ACCENT)], darkcolor=[("selected", ACCENT)],
                  bordercolor=[("selected", ACCENT)])
        style.configure("Small.TButton", padding=(9, 2), font=(FONT, 9))
        style.configure("Small.TCheckbutton", font=(FONT, 9), foreground=MUTED, padding=(2, 0))
        style.configure("New.TLabel", background=NEW_BG, foreground=TEAL, padding=(8, 1), font=(FONT, 9))
        style.configure("Gone.TLabel", background=GONE_BG, foreground=RED, padding=(8, 1), font=(FONT, 9))

        style.configure("TCheckbutton", padding=(4, 4), background=BG, foreground=FG,
                        indicatorbackground=PANEL, indicatorforeground=TEAL, indicatormargin=(0, 0, 6, 0))
        style.map("TCheckbutton", background=[("active", BG)],
                  indicatorbackground=[("pressed", LINE), ("selected", PANEL)])

        style.configure("TEntry", padding=(8, 6), fieldbackground=PANEL, foreground=FG, bordercolor=LINE,
                        lightcolor=PANEL, darkcolor=PANEL)
        style.map("TEntry", bordercolor=[("focus", BLUE)], lightcolor=[("focus", BLUE)])
        style.configure("TCombobox", padding=(8, 5), fieldbackground=PANEL, foreground=FG, background=PANEL_ALT,
                        bordercolor=LINE, lightcolor=PANEL, darkcolor=PANEL, arrowsize=self.px(13))
        style.map("TCombobox",
                  fieldbackground=[("readonly", PANEL)], foreground=[("readonly", FG)],
                  selectbackground=[("readonly", PANEL), ("focus", SELECT)],
                  selectforeground=[("readonly", FG)],
                  bordercolor=[("focus", BLUE)], background=[("active", HOVER)])
        self.root.option_add("*TCombobox*Listbox.background", PANEL)
        self.root.option_add("*TCombobox*Listbox.foreground", FG)
        self.root.option_add("*TCombobox*Listbox.selectBackground", SELECT)
        self.root.option_add("*TCombobox*Listbox.selectForeground", FG)
        self.root.option_add("*TCombobox*Listbox.font", (FONT, 10))

        style.configure("Treeview", background=PANEL, fieldbackground=PANEL, foreground=FG,
                        rowheight=self.px(26), borderwidth=0, lightcolor=PANEL, darkcolor=PANEL, bordercolor=PANEL)
        style.map("Treeview", background=[("selected", SELECT)], foreground=[("selected", FG)])
        style.configure("Treeview.Heading", font=(FONT, 9, "bold"), background=LINE, foreground=MUTED,
                        padding=(8, 6), relief="flat", borderwidth=0, lightcolor=LINE, darkcolor=LINE, bordercolor=PANEL)
        style.map("Treeview.Heading", background=[("active", HOVER)], foreground=[("active", FG)])
        style.layout("Treeview", [("Treeview.treearea", {"sticky": "nswe"})])
        style.configure("Fields.Treeview", rowheight=self.px(22), font=(FONT, 9), indent=self.px(16))
        style.layout("Fields.Treeview", [("Treeview.treearea", {"sticky": "nswe"})])
        style.configure("TPanedwindow", background=BG)
        style.configure("Sash", sashthickness=self.px(6), gripcount=0, background=BG, lightcolor=BG,
                        darkcolor=BG, bordercolor=BG)

        for orient in ("Vertical", "Horizontal"):
            style.configure(f"{orient}.TScrollbar", background=LINE, troughcolor=PANEL, bordercolor=PANEL,
                            lightcolor=LINE, darkcolor=LINE, arrowcolor=MUTED, gripcount=0,
                            arrowsize=self.px(12), relief="flat")
            style.map(f"{orient}.TScrollbar", background=[("active", HOVER), ("pressed", HOVER)])
        style.configure("Horizontal.TProgressbar", background=BLUE, troughcolor=PANEL, bordercolor=PANEL,
                        lightcolor=BLUE, darkcolor=BLUE, thickness=self.px(4))

    def build_header(self):
        header = ttk.Frame(self.root, padding=(self.px(22), self.px(14), self.px(22), self.px(10)), style="Header.TFrame")
        header.pack(fill="x")
        ttk.Label(header, text="◉ NetScope", style="Title.TLabel").pack(side="left")
        ttk.Label(header, text=tr("Сетевой анализатор Windows"), style="Muted.TLabel").pack(side="left", padx=14, pady=(8, 0))
        self.admin_badge = ttk.Label(header, text=tr("Администратор") if self.admin else tr("Обычные права"),
                                     style="Admin.TLabel" if self.admin else "Badge.TLabel")
        self.admin_badge.pack(side="right")
        self.language_box = ttk.Combobox(header, values=tuple(i18n.LANGUAGES.values()), state="readonly", width=9)
        self.language_box.set(i18n.LANGUAGES[i18n.LANG])
        self.language_box.pack(side="right", padx=(0, 10))
        self.language_box.bind("<<ComboboxSelected>>", lambda _: self.change_language())
        Tooltip(self.language_box, tr("Язык интерфейса. Изменение вступит в силу после перезапуска."))
        Tooltip(self.admin_badge, tr("Программа запущена с правами администратора: захват пакетов доступен.")
                if self.admin else tr("Для захвата пакетов NetScope предложит перезапуск с правами администратора."))
        self.rec_badge = ttk.Label(header, text="", style="Rec.TLabel")
        self.rec_badge.bind("<Button-1>", lambda _: self.tabs.select(2))
        Tooltip(self.rec_badge, tr("Идёт захват пакетов. Нажмите, чтобы открыть вкладку «Пакеты»."))

    def build_statusbar(self):
        bar = ttk.Frame(self.root, style="Status.TFrame", padding=(self.px(22), self.px(6)))
        bar.pack(side="bottom", fill="x")
        self.status = tk.StringVar(value=tr("Готово"))
        self.status_label = ttk.Label(bar, textvariable=self.status, style="Status.TLabel")
        self.status_label.pack(side="left")
        ttk.Label(bar, text=tr("Ctrl+1…8 — вкладки · Ctrl+F — поиск · F5 — обновить"),
                  style="Status.TLabel").pack(side="right")
        self.progress = ttk.Progressbar(bar, mode="indeterminate", length=self.px(120))

    def say(self, text, kind="info"):
        color = {"info": MUTED, "ok": TEAL, "warn": AMBER, "error": RED}.get(kind, MUTED)
        self.status_label.configure(foreground=color)
        self.status.set(f"{time.strftime('%H:%M:%S')}  ·  {text}")

    def busy(self, delta):
        self.busy_count = max(0, self.busy_count + delta)
        if self.busy_count and not self.progress.winfo_ismapped():
            self.progress.pack(side="left", padx=(self.px(14), 0))
            self.progress.start(12)
        elif not self.busy_count and self.progress.winfo_ismapped():
            self.progress.stop()
            self.progress.pack_forget()

    def debounce(self, name, delay, action):
        if name in self.timers:
            self.root.after_cancel(self.timers[name])
        self.timers[name] = self.root.after(delay, lambda: (self.timers.pop(name, None), action()))

    # ── общие элементы ──────────────────────────────────────────────────────

    def page(self, name):
        page = ttk.Frame(self.tabs, padding=(self.px(12), self.px(12)), style="TFrame")
        self.tabs.add(page, text=f"  {name}  ")
        return page

    def bar(self, page, bottom=8):
        frame = ttk.Frame(page, padding=(0, 0, 0, self.px(bottom)))
        frame.pack(fill="x")
        return frame

    @staticmethod
    def button(bar, label, action, style="TButton", side="left", tip=None):
        button = ttk.Button(bar, text=label, command=action, style=style)
        button.pack(side=side, padx=(0, 7) if side == "left" else (7, 0))
        if tip:
            Tooltip(button, tip)
        return button

    def search(self, bar, var, name, width=30, tip=tr("Фильтр по всем столбцам. Esc — очистить.")):
        ttk.Label(bar, text="🔍", style="Muted.TLabel").pack(side="left", padx=(0, 6))
        entry = ttk.Entry(bar, textvariable=var, width=width)
        entry.pack(side="left", padx=(0, 10))
        entry.bind("<Escape>", lambda _: var.set(""))
        Tooltip(entry, tip)
        self.search_fields[name] = entry
        return entry

    def text_area(self, page, height, expand=False, pad_top=8):
        frame = ttk.Frame(page, padding=(0, self.px(pad_top), 0, 0))
        frame.pack(fill="both", expand=expand)
        area = tk.Text(frame, height=height, wrap="word", bg=PANEL, fg=FG, padx=12, pady=10,
                       relief="flat", font=(self.mono, 10), state="disabled", selectbackground=SELECT,
                       insertbackground=FG, highlightthickness=0, borderwidth=0)
        area.tag_configure("head", foreground=BLUE, font=(self.mono, 10, "bold"))
        area.tag_configure("muted", foreground=MUTED)
        area.tag_configure("error", foreground=RED)
        area.tag_configure("ok", foreground=TEAL)
        scroll = ttk.Scrollbar(frame, orient="vertical", command=area.yview)
        area.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        area.pack(side="left", fill="both", expand=True)
        area.bind("<1>", lambda _: area.focus_set())
        return area

    @staticmethod
    def show_text(area, text, tag=None):
        area.configure(state="normal")
        area.delete("1.0", "end")
        area.insert("1.0", text, tag or ())
        area.configure(state="disabled")

    @staticmethod
    def append_text(area, text, tag=None):
        follow = area.yview()[1] >= 0.999
        area.configure(state="normal")
        area.insert("end", text, tag or ())
        area.configure(state="disabled")
        if follow:
            area.see("end")

    def work(self, job, on_success, on_error=None, *, finish_on_close=False, quiet=False):
        if not quiet:
            self.busy(1)

        def wrap(callback):
            def call(value):
                if not quiet:
                    self.busy(-1)
                callback(value)
            return call

        def execute():
            try:
                self.jobs.put((wrap(on_success), job()))
            except Exception as error:
                self.jobs.put((wrap(on_error or self.error), error))
        threading.Thread(target=execute, daemon=not finish_on_close).start()

    def dispatch(self):
        while not self.closed:
            try:
                callback, value = self.jobs.get_nowait()
            except queue.Empty:
                break
            try:
                callback(value)
            except Exception as error:
                self.error(error)
        if not self.closed:
            self.root.after(70, self.dispatch)

    def error(self, error):
        self.say(tr("Операция завершилась с ошибкой"), "error")
        messagebox.showerror("NetScope", str(error), parent=self.root)

    def bind_shortcuts(self):
        for number in range(1, 9):
            self.root.bind_all(f"<Control-Key-{number}>", lambda _, n=number - 1: self.tabs.select(n))
        for sequence in ("<Control-f>", "<Control-F>", "<Control-Cyrillic_a>", "<Control-Cyrillic_A>"):
            self.root.bind_all(sequence, self.focus_search)
        self.root.bind_all("<F5>", lambda _: self.refresh_current())

    def current_tab(self):
        return self.tabs.index(self.tabs.select())

    def focus_search(self, _=None):
        names = ("connections", None, "packets", "route", "http", None, "dns", "port")
        entry = self.search_fields.get(names[self.current_tab()])
        if entry:
            entry.focus_set()
            entry.select_range(0, "end")
        return "break"

    def refresh_current(self):
        tab = self.current_tab()
        if tab == 0:
            self.request_connections(manual=True)
        elif tab == 3 and self.route_last and not self.route_proc:
            self.run_route(*self.route_last)
        elif tab == 4:
            self.request_http()
        elif tab == 5:
            self.refresh_network(manual=True)
        elif tab == 6:
            self.run_dns()
        elif tab == 7:
            self.run_ports()

    # ── соединения ──────────────────────────────────────────────────────────

    def build_connections(self):
        page = self.page(tr("Соединения"))
        self.connections_page = page
        bar = self.bar(page)
        self.conn_search = tk.StringVar()
        self.search(bar, self.conn_search, "connections")
        self.conn_search.trace_add("write", lambda *_: self.debounce("conn", 150, self.draw_connections))
        self.conn_proto = ttk.Combobox(bar, values=(tr("Все протоколы"), "TCP", "UDP"), state="readonly", width=14)
        self.conn_proto.set(tr("Все протоколы"))
        self.conn_proto.pack(side="left", padx=(0, 10))
        self.conn_proto.bind("<<ComboboxSelected>>", lambda _: self.draw_connections())
        self.conn_hide_local = tk.BooleanVar(value=False)
        self.conn_established = tk.BooleanVar(value=False)
        for text, var, tip in (
            (tr("Без loopback"), self.conn_hide_local, tr("Скрыть соединения внутри компьютера (127.0.0.1, ::1).")),
            (tr("Только установленные"), self.conn_established, tr("Показывать только TCP в состоянии ESTABLISHED.")),
        ):
            box = ttk.Checkbutton(bar, text=text, variable=var, command=self.draw_connections)
            box.pack(side="left", padx=(0, 8))
            Tooltip(box, tip)
        self.conn_live = tk.BooleanVar(value=True)
        live = ttk.Checkbutton(bar, text=tr("Автообновление"), variable=self.conn_live)
        live.pack(side="right")
        Tooltip(live, tr("Обновлять список каждую секунду, пока открыта вкладка."))
        self.button(bar, tr("⟳  Обновить"), lambda: self.request_connections(manual=True), side="right", tip="F5")
        self.conn_summary = tk.StringVar(value=tr("Загрузка…"))
        info = self.bar(page, bottom=6)
        ttk.Label(info, textvariable=self.conn_summary, style="Hint.TLabel").pack(side="left")
        for text, style, tip in ((tr("закрытые"), "Gone.TLabel", tr("Соединение исчезло за последние секунды.")),
                                 (tr("новые"), "New.TLabel", tr("Соединение появилось за последние секунды."))):
            label = ttk.Label(info, text=text, style=style)
            label.pack(side="right", padx=(6, 0))
            Tooltip(label, tip)
        self.conn_export = self.button(info, tr("Экспорт CSV…"), lambda: self.conn_table.export(), style="Small.TButton",
                                       side="right", tip=tr("Сохранить показанные строки в CSV. Ctrl+Shift+C — скопировать все строки."))
        self.conn_resolve = tk.BooleanVar(value=False)
        resolve = ttk.Checkbutton(info, text=tr("Имена узлов"), variable=self.conn_resolve,
                                  command=self.update_name_column, style="Small.TCheckbutton")
        resolve.pack(side="right", padx=(0, 6))
        Tooltip(resolve, tr("Показывать имя удалённого узла (обратный DNS-запрос). Имена определяются в фоне и запоминаются до закрытия программы."))
        self.conn_table = Table(
            self, page,
            ((tr("Процесс"), 160), ("PID", 70, "e"), (tr("Протокол"), 80), (tr("Локальный адрес"), 170),
             (tr("Удалённый адрес"), 190), (tr("Удалённый узел"), 200), (tr("Состояние"), 125)),
            empty=tr("Загружаю список соединений…"), name="connections",
            actions=((tr("Ping удалённого адреса"), self.ping_remote, lambda iid: bool(self.conn_remote.get(iid))),
                     (tr("Открыть папку процесса"), self.open_process_folder, lambda iid: True)),
        )

    def update_name_column(self):
        columns = range(len(self.conn_table.columns))
        self.conn_table.set_visible([c for c in columns if c != 5 or self.conn_resolve.get()])
        self.draw_connections()

    # ── обратный DNS ────────────────────────────────────────────────────────

    def remote_name(self, address):
        """Имя узла из кэша; при первом обращении ставит адрес в очередь и возвращает None."""
        if address in self.dns_cache:
            return self.dns_cache[address]
        if address not in self.dns_pending:
            if self.dns_queue is None:
                self.dns_queue = queue.Queue()
                for _ in range(8):
                    threading.Thread(target=self.dns_worker, daemon=True).start()
            self.dns_pending.add(address)
            self.dns_queue.put(address)
        return None

    def dns_worker(self):
        while not self.shutdown_event.is_set():
            address = self.dns_queue.get()
            try:
                name = socket.gethostbyaddr(address)[0]
            except (OSError, UnicodeError):
                name = ""
            self.jobs.put((self.name_resolved, (address, name)))

    def name_resolved(self, item):
        address, name = item
        self.dns_cache[address] = name
        self.dns_pending.discard(address)
        if self.conn_resolve.get() and self.tabs.select() == str(self.connections_page):
            self.debounce("dns", 400, self.draw_connections)

    # ── новые и закрытые соединения ─────────────────────────────────────────

    @staticmethod
    def conn_key(row):
        proto, local, remote, _, pid, _ = row
        return f"{proto}|{endpoint(*local)}|{endpoint(*remote) if remote else '—'}|{pid}"

    def track_connections(self, rows):
        now = time.monotonic()
        current = {self.conn_key(row): row for row in rows}
        if self.conn_seen_at is None or now - self.conn_seen_at > 3.5:
            self.conn_new, self.conn_gone = {}, {}
        else:
            for key in current.keys() - self.conn_prev.keys():
                self.conn_new[key] = now
                self.conn_gone.pop(key, None)
                row = current[key]
                self.conn_events.append((now, row[4], row[5]))
            for key in self.conn_prev.keys() - current.keys():
                self.conn_gone[key] = (self.conn_prev[key], now)
                self.conn_new.pop(key, None)
        self.conn_prev, self.conn_seen_at = current, now
        self.expire_highlights(redraw=False)

    def expire_highlights(self, redraw=True):
        limit = time.monotonic() - HIGHLIGHT_SECONDS
        old_new = [key for key, seen in self.conn_new.items() if seen < limit]
        old_gone = [key for key, (_, seen) in self.conn_gone.items() if seen < limit]
        for key in old_new:
            del self.conn_new[key]
        for key in old_gone:
            del self.conn_gone[key]
        if redraw and (old_new or old_gone) and self.tabs.select() == str(self.connections_page):
            self.draw_connections()

    def refresh_if_needed(self):
        if self.tabs.select() == str(self.connections_page):
            self.request_connections()
        elif self.tabs.select() == str(self.network_page):
            self.refresh_network()

    def request_connections(self, manual=False):
        if self.conn_busy:
            return
        self.conn_busy = True

        def finish(rows):
            self.conn_busy = False
            self.conn_rows = rows
            self.track_connections(rows)
            if self.capture:
                self.capture[2].update(rows)
                self.capture[3].update(self.local_ips())
            if self.tabs.select() == str(self.connections_page):
                self.draw_connections()
            if self.current_tab() == 1 and self.usage_mode.get() == "live":
                self.draw_activity()
            if manual:
                self.say(tr("Список соединений обновлён · {0:,}", len(rows)), "ok")

        def failed(error):
            self.conn_busy = False
            self.say(tr("Соединения: {error}", error=error), "error")
        self.work(connections, finish, failed, quiet=not manual)

    @staticmethod
    def is_loopback(address):
        return address.startswith("127.") or address in ("::1", "::ffff:127.0.0.1")

    def draw_connections(self):
        term = self.conn_search.get().casefold().strip()
        proto_filter = self.conn_proto.get()
        hide_local, established = self.conn_hide_local.get(), self.conn_established.get()
        resolve = self.conn_resolve.get()
        rows, used, counts = [], set(), {"TCP": 0, "UDP": 0}
        self.conn_remote, self.conn_pid = {}, {}
        combined = [(row, "new" if self.conn_key(row) in self.conn_new else "") for row in self.conn_rows]
        combined += [(row, "gone") for row, _ in self.conn_gone.values()]
        for (proto, local, remote, state, pid, name), mark in sorted(
                combined, key=lambda item: (item[0][-1].casefold(), item[0][4] or 0, item[0][1].port)):
            if mark != "gone":
                counts[proto] = counts.get(proto, 0) + 1
            if proto_filter in ("TCP", "UDP") and proto != proto_filter:
                continue
            if hide_local and self.is_loopback(local.ip) and (not remote or self.is_loopback(remote.ip)):
                continue
            if established and (proto != "TCP" or state != "ESTABLISHED"):
                continue
            public = bool(remote) and not self.is_loopback(remote.ip) and remote.ip not in ("0.0.0.0", "::")
            host = "—"
            if resolve and public:
                host = self.remote_name(remote.ip)
                host = "…" if host is None else host or "—"
            status = tr("закрыто") if mark == "gone" else state if proto == "TCP" else "—"
            values = (name, pid if pid is not None else "—", proto, endpoint(*local),
                      endpoint(*remote) if remote else "—", host, status)
            haystack = values if resolve else values[:5] + values[6:]
            if term and term not in " ".join(map(str, haystack)).casefold():
                continue
            iid = f"{proto}|{values[3]}|{values[4]}|{pid}"
            while iid in used:
                iid += "+"
            used.add(iid)
            if public:
                self.conn_remote[iid] = remote.ip
            self.conn_pid[iid] = pid
            color = TCP_STATES.get(state, "") if proto == "TCP" and mark != "gone" else ""
            rows.append((iid, values, None, tuple(tag for tag in (color, mark) if tag)))
        total = len(self.conn_rows) + len(self.conn_gone)
        summary = tr("Показано {0:,} из {total:,}  ·  TCP {1:,}  ·  UDP {2:,}", len(rows), counts.get('TCP', 0), counts.get('UDP', 0), total=total)
        if self.conn_new:
            summary += tr("  ·  новых {0:,}", len(self.conn_new))
        if self.conn_gone:
            summary += tr("  ·  закрыто {0:,}", len(self.conn_gone))
        self.conn_summary.set(summary)
        self.conn_table.set_rows(rows, empty=tr("Ничего не найдено — измените фильтр") if total else tr("Загружаю список соединений…"))

    def ping_remote(self, iid):
        address = self.conn_remote.get(iid)
        if address:
            self.host.set(address)
            self.tabs.select(3)
            self.run_route(*self.route_programs[0][1:3])

    def open_process_folder(self, iid):
        pid = self.conn_pid.get(iid)
        try:
            exe = psutil.Process(pid).exe() if pid else ""
        except (psutil.Error, OSError) as error:
            self.say(tr("Не удалось определить путь процесса: {error}", error=error), "warn")
            return
        if not exe:
            self.say(tr("Путь к файлу процесса недоступен"), "warn")
            return
        subprocess.Popen(["explorer.exe", "/select,", exe])

    # ── расход трафика ──────────────────────────────────────────────────────

    def build_usage(self):
        page = self.page(tr("Расход трафика"))
        bar = self.bar(page)
        ttk.Label(bar, text=tr("Адаптер"), style="Muted.TLabel").pack(side="left", padx=(0, 8))
        self.adapter = ttk.Combobox(bar, state="readonly", width=34)
        self.adapter.pack(side="left", padx=(0, 18))
        self.adapter.bind("<<ComboboxSelected>>", lambda _: self.draw_chart())
        self.rx_rate = tk.StringVar(value="—")
        self.tx_rate = tk.StringVar(value="—")
        for title, var, style in ((tr("▼ Приём"), self.rx_rate, "Rx.TLabel"), (tr("▲ Передача"), self.tx_rate, "Tx.TLabel")):
            ttk.Label(bar, text=title, style=style).pack(side="left", padx=(0, 6))
            ttk.Label(bar, textvariable=var, style="Value.TLabel", width=13).pack(side="left", padx=(0, 12))
        card = ttk.Frame(page, style="Card.TFrame")
        card.pack(fill="x")
        self.chart = tk.Canvas(card, height=self.px(170), bg=PANEL, highlightthickness=0)
        self.chart.pack(fill="x", padx=2, pady=2)
        self.chart.bind("<Configure>", lambda _: self.draw_chart())
        self.chart.bind("<Motion>", self.hover_chart)
        self.chart.bind("<Leave>", self.hover_chart)
        bar = self.bar(page)
        bar.configure(padding=(0, self.px(12), 0, self.px(8)))
        ttk.Label(bar, text=tr("По процессам"), style="Value.TLabel").pack(side="left", padx=(0, 12))
        self.usage_mode = tk.StringVar(value="live")
        for text, value, tip in (
            (tr("Активность сейчас"), "live", tr("Соединения каждого процесса в реальном времени. Работает без захвата и без прав администратора, но не показывает объём трафика.")),
            (tr("Трафик за захват"), "capture", tr("Принятые и переданные байты по процессам — оценка по пакетам, записанным на вкладке «Пакеты».")),
        ):
            radio = ttk.Radiobutton(bar, text=text, value=value, variable=self.usage_mode,
                                    style="Segment.Toolbutton", command=self.switch_usage)
            radio.pack(side="left")
            Tooltip(radio, tip)
        self.usage_hint = tk.StringVar(value="")
        ttk.Label(bar, textvariable=self.usage_hint, style="Muted.TLabel").pack(side="left", padx=(14, 0))
        self.export_button = self.button(bar, tr("Сохранить CSV"), self.export_current_usage, side="right")
        holder = ttk.Frame(page)
        holder.pack(fill="both", expand=True)
        self.activity_frame = ttk.Frame(holder)
        self.activity_table = Table(
            self, self.activity_frame,
            ((tr("Процесс"), 220), ("PID", 70, "e"), (tr("Соединений"), 110, "e"), (tr("Установлено"), 110, "e"),
             (tr("Ожидают"), 100, "e"), (tr("Удалённых адресов"), 150, "e"), (tr("Новых за минуту"), 140, "e")),
            empty=tr("Собираю сведения о соединениях…"), name="activity",
            actions=((tr("Показать соединения процесса"), self.show_process_connections, lambda iid: True),),
        )
        self.capture_frame = ttk.Frame(holder)
        self.usage_table = Table(
            self, self.capture_frame,
            ((tr("Процесс"), 280), ("PID", 80, "e"), (tr("Получено"), 140, "e"), (tr("Отправлено"), 140, "e"), (tr("Всего"), 140, "e")),
            empty=tr("Нет данных по процессам.\nЗапустите и остановите захват на вкладке «Пакеты»."),
            name="traffic",
        )
        self.activity_names = {}
        self.switch_usage()

    def switch_usage(self):
        live = self.usage_mode.get() == "live"
        (self.capture_frame if live else self.activity_frame).pack_forget()
        (self.activity_frame if live else self.capture_frame).pack(fill="both", expand=True)
        if live:
            self.usage_hint.set(tr("Обновляется каждую секунду, пока открыта вкладка."))
            self.draw_activity()
            self.request_connections()
            self.export_button.configure(state="normal")
        else:
            self.show_usage_hint()
            self.export_button.configure(state="normal" if self.usage else "disabled")

    def export_current_usage(self):
        if self.usage_mode.get() == "live":
            self.activity_table.export()
        else:
            self.export_usage()

    def draw_activity(self):
        now = time.monotonic()
        while self.conn_events and self.conn_events[0][0] < now - 60:
            self.conn_events.popleft()
        recent = collections.Counter((pid, name) for _, pid, name in self.conn_events)
        fresh = {(pid, name) for seen, pid, name in self.conn_events if seen > now - 10}
        groups = {}
        for proto, local, remote, state, pid, name in self.conn_rows:
            item = groups.setdefault((pid, name), [0, 0, 0, set()])
            item[0] += 1
            if proto == "TCP" and state == "ESTABLISHED":
                item[1] += 1
            if (proto == "TCP" and state == "LISTEN") or (proto == "UDP" and not remote):
                item[2] += 1
            if remote and not self.is_loopback(remote.ip) and remote.ip not in ("0.0.0.0", "::"):
                item[3].add(remote.ip)
        rows = []
        self.activity_names = {}
        for (pid, name), (total, established, waiting, hosts) in sorted(
                groups.items(), key=lambda pair: (-pair[1][1], -pair[1][0], pair[0][1].casefold())):
            iid = f"{pid}|{name}"
            self.activity_names[iid] = name
            tag = "good" if (pid, name) in fresh else "dim" if not established and not hosts else ""
            rows.append((iid, (name, pid if pid is not None else "—", total, established, waiting, len(hosts),
                               recent.get((pid, name), 0) or "—"), None, tag))
        self.activity_table.set_rows(rows)
        if self.usage_mode.get() == "live" and groups:
            busy = sum(1 for item in groups.values() if item[1])
            self.usage_hint.set(tr("Процессов: {0:,} · с установленными соединениями: {busy:,} · новых соединений за минуту: {1:,}", len(groups), len(self.conn_events), busy=busy))

    def show_process_connections(self, iid):
        name = self.activity_names.get(iid)
        if name:
            self.conn_search.set(name)
            self.tabs.select(0)

    def tick(self):
        try:
            current = psutil.net_io_counters(pernic=True)
            now = time.monotonic()
            if self.previous:
                before, then = self.previous
                elapsed = now - then
                for name, item in current.items():
                    if name in before and elapsed:
                        previous = before[name]
                        rx = max(0, item.bytes_recv - previous.bytes_recv) / elapsed
                        tx = max(0, item.bytes_sent - previous.bytes_sent) / elapsed
                        self.history.setdefault(name, []).append((rx, tx))
                        self.history[name] = self.history[name][-60:]
            self.previous = current, now
            names = sorted(current)
            self.adapter.configure(values=names)
            if names and self.adapter.get() not in names and self.preferred_adapter in names:
                self.adapter.set(self.preferred_adapter)
            self.preferred_adapter = ""
            if names and self.adapter.get() not in names:
                active = psutil.net_if_stats()
                self.adapter.set(next((name for name in names if name in active and active[name].isup
                                       and "loopback" not in name.casefold()), names[0]))
            if self.current_tab() == 1:
                self.draw_chart()
        except (OSError, RuntimeError) as error:
            self.rx_rate.set(str(error))
        if self.capture and self.capture_started:
            self.rec_badge.configure(text=tr("●  Захват  {0}", format_duration(time.monotonic() - self.capture_started)))
        self.expire_highlights()
        if (self.capture or (self.conn_live.get() and self.tabs.select() == str(self.connections_page))
                or (self.current_tab() == 1 and self.usage_mode.get() == "live")):
            self.request_connections()
        self.root.after(1000, self.tick)

    def chart_geometry(self):
        width, height = self.chart.winfo_width(), self.chart.winfo_height()
        left, right, top, bottom = self.px(88), self.px(16), self.px(30), self.px(24)
        return width, height, left, right, top, bottom

    def hover_chart(self, event):
        self.chart_hover = event.x if str(event.type) == "Motion" else None
        self.draw_chart()

    def draw_chart(self):
        history = self.history.get(self.adapter.get(), [])
        if history:
            rx, tx = history[-1]
            self.rx_rate.set(tr("{0}/с", format_bytes(rx)))
            self.tx_rate.set(tr("{0}/с", format_bytes(tx)))
        else:
            self.rx_rate.set("—")
            self.tx_rate.set("—")
        canvas = self.chart
        canvas.delete("all")
        width, height, left, right, top, bottom = self.chart_geometry()
        if width < 50:
            return
        plot_w, plot_h = width - left - right, height - top - bottom
        small = (FONT, 9)
        canvas.create_text(left, self.px(14), text=tr("Последние 60 секунд"), fill=MUTED, anchor="w", font=small)
        x = width - right
        for label, color in ((tr("Передача"), BLUE), (tr("Приём"), TEAL)):
            item = canvas.create_text(x, self.px(14), text=label, fill=FG, anchor="e", font=small)
            x = canvas.bbox(item)[0] - self.px(6)
            canvas.create_rectangle(x - self.px(10), self.px(10), x, self.px(18), fill=color, outline="")
            x -= self.px(22)
        peak = max(1, max((max(sample) for sample in history), default=0)) * 1.1
        for fraction in (0, 0.25, 0.5, 0.75, 1):
            y = top + plot_h * (1 - fraction)
            canvas.create_line(left, y, width - right, y, fill=LINE, dash=() if fraction == 0 else (2, 4))
            if fraction in (0, 0.5, 1):
                canvas.create_text(left - self.px(8), y, text=tr("{0}/с", format_bytes(peak * fraction)),
                                   fill=MUTED, anchor="e", font=small)
        for seconds in (60, 45, 30, 15, 0):
            x = left + plot_w * (60 - seconds) / 60
            canvas.create_text(x, height - self.px(10), text=tr("сейчас") if not seconds else tr("−{seconds} с", seconds=seconds),
                               fill=MUTED, anchor="e" if not seconds else "center", font=small)

        def point(n, value):
            return left + plot_w * (60 - len(history) + n + 1) / 60, top + plot_h * (1 - value / peak)

        if not history:
            canvas.create_text(left + plot_w / 2, top + plot_h / 2, text=tr("Ожидание данных…"), fill=MUTED, font=(FONT, 10))
            return
        if len(history) >= 2:
            for index, color in enumerate((TEAL, BLUE)):
                points = [coord for n, pair in enumerate(history) for coord in point(n, pair[index])]
                canvas.create_line(*points, fill=color, width=self.px(2), joinstyle="round", capstyle="round")
        if self.chart_hover is not None and left <= self.chart_hover <= width - right:
            n = round((self.chart_hover - left) / plot_w * 60) - 1 - (60 - len(history))
            if 0 <= n < len(history):
                rx, tx = history[n]
                x = point(n, 0)[0]
                canvas.create_line(x, top, x, top + plot_h, fill=MUTED, dash=(3, 3))
                for value, color in ((rx, TEAL), (tx, BLUE)):
                    _, y = point(n, value)
                    r = self.px(4)
                    canvas.create_oval(x - r, y - r, x + r, y + r, fill=color, outline=PANEL, width=2)
                ago = len(history) - 1 - n
                text = tr("{0}\n▼ {1}/с\n▲ {2}/с", tr("сейчас") if not ago else tr("{ago} с назад", ago=ago), format_bytes(rx), format_bytes(tx))
                anchor = "nw" if x < left + plot_w * 0.7 else "ne"
                offset = self.px(10) if anchor == "nw" else -self.px(10)
                label = canvas.create_text(x + offset, top + self.px(4), text=text, fill=FG, anchor=anchor,
                                           font=small, justify="left")
                x1, y1, x2, y2 = canvas.bbox(label)
                box = canvas.create_rectangle(x1 - 6, y1 - 4, x2 + 6, y2 + 4, fill=BG, outline=LINE)
                canvas.tag_lower(box, label)

    def export_usage(self):
        if not self.usage:
            self.say(tr("Нет статистики для выгрузки"), "warn")
            return
        path = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV", "*.csv")],
                                            initialfile=f"traffic-{time.strftime('%Y%m%d-%H%M%S')}.csv")
        if path:
            try:
                write_usage(path, self.usage)
                self.say(tr("CSV сохранён · {path}", path=path), "ok")
            except OSError as error:
                self.error(error)

    def show_usage(self):
        rows = []
        for i, ((pid, name), (rx, tx)) in enumerate(self.usage):
            rows.append((i, (name, pid or "—", format_bytes(rx), format_bytes(tx), format_bytes(rx + tx)),
                         (name.casefold(), pid or -1, rx, tx, rx + tx), "dim" if pid is None else ""))
        self.usage_table.set_rows(rows)
        self.usage_mode.set("capture")
        self.switch_usage()

    def show_usage_hint(self):
        if not self.usage:
            self.usage_hint.set(tr("Появится после завершения захвата на вкладке «Пакеты»."))
            return
        rx = sum(item[1][0] for item in self.usage)
        tx = sum(item[1][1] for item in self.usage)
        self.usage_hint.set(tr("Оценка за сеанс захвата · получено {0} · отправлено {1}", format_bytes(rx), format_bytes(tx)))

    # ── пакеты ──────────────────────────────────────────────────────────────

    def build_capture(self):
        page = self.page(tr("Пакеты"))
        bar = self.bar(page)
        self.start_button = self.button(bar, tr("●  Начать захват"), self.start_capture, style="Accent.TButton",
                                        tip=tr("Запись пакетов на всех сетевых адаптерах через Pktmon. Нужны права администратора."))
        self.stop_button = self.button(bar, tr("■  Остановить и сохранить"), self.stop_capture, style="Danger.TButton")
        self.stop_button.configure(state="disabled")
        self.open_capture_button = self.button(bar, tr("Открыть PCAP…"), self.open_capture,
                                               tip=tr("Открыть файл .pcap или .pcapng для просмотра."))
        self.full_capture = tk.BooleanVar(value=False)
        box = ttk.Checkbutton(bar, text=tr("Сохранять пакет целиком"), variable=self.full_capture)
        box.pack(side="left", padx=(6, 0))
        Tooltip(box, tr("По умолчанию сохраняются первые 128 байт каждого пакета — этого хватает для заголовков. Целиком — больше данных, но файл быстрее достигает предела 128 МиБ."))
        bar = self.bar(page)
        self.packet_search = tk.StringVar()
        self.search(bar, self.packet_search, "packets", 38,
                    tip=tr("Текст для поиска или фильтр-выражение. Примеры:\n  tcp port 443\n  host 8.8.8.8 and not dns\n  src net 192.168.0.0/16\n  syn or rst\n  udp and len > 500\n  portrange 8000-9000\nОператоры: and/&&, or/||, not/!, скобки. Esc — очистить."))
        self.packet_search.trace_add("write", lambda *_: self.debounce("packets", 300,
                                                                      lambda: self.move_packet_page(0, reset=True)))
        self.packet_filter_state = ttk.Label(bar, text="", style="Hint.TLabel")
        self.packet_filter_state.pack(side="left")
        self.packet_export = self.button(bar, tr("Экспорт CSV…"), lambda: self.packet_table.export(), side="right",
                                         tip=tr("Сохранить в CSV все пакеты, подходящие под фильтр (не только текущую страницу)."))
        self.packet_export.configure(state="disabled")
        self.next_button = self.button(bar, "›", lambda: self.move_packet_page(1), style="Tool.TButton", side="right")
        self.prev_button = self.button(bar, "‹", lambda: self.move_packet_page(-1), style="Tool.TButton", side="right")
        self.packet_label = tk.StringVar(value=tr("Нет захвата"))
        ttk.Label(bar, textvariable=self.packet_label, style="Muted.TLabel").pack(side="right", padx=8)
        self.prev_button.configure(state="disabled", width=3)
        self.next_button.configure(state="disabled", width=3)
        panes = ttk.PanedWindow(page, orient="vertical")
        panes.pack(fill="both", expand=True)
        top = ttk.Frame(panes)
        panes.add(top, weight=3)
        self.packet_table = Table(
            self, top,
            (("№", 70, "e"), (tr("Время"), 110), (tr("Протокол"), 90), (tr("Источник"), 200),
             (tr("Назначение"), 200), (tr("Байт"), 70, "e"), (tr("Сведения"), 160)),
            empty=tr("Пакетов пока нет.\nНачните захват или откройте файл PCAP/PCAPNG."),
            sortable=False, name="packets", exporter=self.export_packets,
        )
        bottom = ttk.PanedWindow(panes, orient="horizontal")
        panes.add(bottom, weight=2)
        left = ttk.Frame(bottom, padding=(0, self.px(8), self.px(4), 0))
        bottom.add(left, weight=3)
        card = ttk.Frame(left, style="Card.TFrame")
        card.pack(fill="both", expand=True)
        self.field_tree = ttk.Treeview(card, show="tree", selectmode="browse", height=9, style="Fields.Treeview")
        scroll = ttk.Scrollbar(card, orient="vertical", command=self.field_tree.yview)
        self.field_tree.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.field_tree.pack(side="left", fill="both", expand=True)
        self.field_tree.tag_configure("summary", foreground=BLUE)
        self.field_tree.tag_configure("note", foreground=AMBER)
        self.field_tree.bind("<<TreeviewSelect>>", self.select_field)
        for sequence in ("<Control-c>", "<Control-Cyrillic_es>"):
            self.field_tree.bind(sequence, lambda _: self.copy_field())
        self.field_ranges = {}
        self.field_empty = ttk.Label(self.field_tree, text=tr("Выберите пакет, чтобы увидеть его поля."),
                                     style="Empty.TLabel")
        self.field_empty.place(relx=0.5, rely=0.5, anchor="center")
        Tooltip(self.field_tree, tr("Выберите поле — его байты подсветятся в дампе справа. Ctrl+C — скопировать поле."))
        right = ttk.Frame(bottom, padding=(self.px(4), 0, 0, 0))
        bottom.add(right, weight=2)
        self.packet_details = self.text_area(right, 9, expand=True)
        self.packet_details.configure(wrap="none")
        self.packet_details.tag_configure("hl", background=SELECT, foreground=FG)
        self.show_text(self.packet_details, tr("Байты пакета появятся здесь."), "muted")
        self.packet_table.view.bind("<<TreeviewSelect>>", self.select_packet)
        dump_width = tkfont.Font(root=self.root, family=self.mono, size=10).measure("0" * 76) + self.px(48)
        bottom.bind("<Map>", lambda _: self.root.after_idle(
            lambda: bottom.winfo_width() > 100 and bottom.sashpos(
                0, int(max(bottom.winfo_width() * 0.35, bottom.winfo_width() - dump_width)))), add="+")

    @staticmethod
    def local_ips():
        return {ip(addr.address) for addresses in psutil.net_if_addrs().values()
                for addr in addresses if addr.family in (socket.AF_INET, socket.AF_INET6)}

    def require_admin(self):
        if self.admin:
            return True
        if messagebox.askyesno(tr("Захват пакетов"), tr("Pktmon требует прав администратора. Перезапустить NetScope с этими правами?"),
                               parent=self.root):
            if FROZEN:
                python, args = sys.executable, "--capture-tab"
            else:
                python = Path(sys.executable).with_name("pythonw.exe")
                if not python.is_file():
                    python = sys.executable
                args = subprocess.list2cmdline(["-B", str(Path(__file__).resolve()), "--capture-tab"])
            execute = ctypes.windll.shell32.ShellExecuteW
            execute.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_wchar_p,
                                ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_int]
            execute.restype = ctypes.c_void_p
            result = execute(None, "runas", str(python), args, None, 1)
            if result and result > 32:
                self.shutdown()
            else:
                self.say(tr("Windows не запустила приложение с правами администратора"), "warn")
        return False

    def capture_controls(self):
        active = self.capture or self.pending_capture
        self.start_button.configure(state="disabled" if active or self.capture_busy else "normal")
        self.stop_button.configure(
            state="normal" if active and not self.capture_busy else "disabled",
            text=tr("↻  Повторить сохранение") if self.pending_capture else tr("■  Остановить и сохранить"),
        )
        self.open_capture_button.configure(state="disabled" if self.capture_busy or self.capture else "normal")
        if self.capture:
            if not self.rec_badge.winfo_ismapped():
                self.rec_badge.pack(side="right", padx=(0, 8))
        else:
            self.rec_badge.pack_forget()

    def start_capture(self):
        if self.capture or self.pending_capture or self.capture_busy or not self.require_admin():
            return
        dest = filedialog.asksaveasfilename(defaultextension=".pcapng", filetypes=[("PCAPNG", "*.pcapng")],
                                            initialfile=f"capture-{time.strftime('%Y%m%d-%H%M%S')}.pcapng")
        if not dest:
            return
        size = 0 if self.full_capture.get() else 128
        self.capture_busy = True
        self.capture_controls()
        self.say(tr("Запускаю Pktmon…"))

        def start():
            owners = ProcessMap()
            owners.update(connections())
            addresses = self.local_ips()
            capture_dir = Path(tempfile.mkdtemp(prefix="NetScope-"))
            etl = capture_dir / "packets.etl"
            try:
                system_command("pktmon", "start", "--capture", "--comp", "nics", "--pkt-size", size,
                               "--file-name", etl, "--file-size", 128, "--log-mode", "circular")
            except Exception:
                with suppress(OSError):
                    capture_dir.rmdir()
                raise
            return etl, Path(dest), owners, addresses

        def started(state):
            self.capture = state
            self.capture_started = time.monotonic()
            self.capture_busy = False
            self.capture_controls()
            self.rec_badge.configure(text=tr("●  Захват  00:00"))
            self.say(tr("Идёт захват на сетевых адаптерах · циклический файл 128 МиБ"), "ok")

        def failed(error):
            self.capture_busy = False
            self.capture_controls()
            self.error(error)
        self.work(start, started, failed)

    def stop_capture(self, closing=False):
        if self.capture_busy:
            return
        if self.pending_capture:
            etl, old_dest, owners, addresses = self.pending_capture
            chosen = filedialog.asksaveasfilename(
                defaultextension=".pcapng", filetypes=[("PCAPNG", "*.pcapng")],
                initialdir=old_dest.parent, initialfile=old_dest.name,
            )
            if chosen:
                self.pending_capture = etl, Path(chosen), owners, addresses
                self.save_pending_capture(closing)
            return
        if not self.capture:
            return
        self.capture_busy = True
        self.capture_controls()
        self.say(tr("Останавливаю Pktmon и сохраняю пакеты…"))

        def stop():
            system_command("pktmon", "stop")

        def stopped(_):
            self.pending_capture = self.capture
            self.capture = None
            self.capture_started = None
            self.save_pending_capture(closing)

        def failed(error):
            self.capture_busy = False
            self.capture_controls()
            self.error(error)
        self.work(stop, stopped, failed)

    def save_pending_capture(self, closing):
        etl, dest, owners, addresses = self.pending_capture
        self.capture_busy = True
        self.capture_controls()
        self.say(tr("Сохраняю захват…"))

        def complete(result):
            self.pending_capture = None
            self.capture_busy = False
            self.capture_controls()
            self.set_packets(dest, result)
            self.usage = result[2]
            self.show_usage()
            if closing:
                self.shutdown()

        def failed(error):
            self.capture_busy = False
            self.capture_controls()
            self.error(tr("{error}\n\nЖурнал захвата: {etl}\nВыберите «Повторить сохранение», чтобы указать другой путь.", error=error, etl=etl))
        self.work(lambda: save_capture_file(etl, dest, owners, addresses), complete, failed)

    def open_capture(self):
        path = filedialog.askopenfilename(filetypes=[(tr("Захват пакетов"), "*.pcap *.pcapng"), (tr("Все файлы"), "*.*")])
        if path:
            self.say(tr("Читаю {name}…", name=Path(path).name))
            self.work(lambda: inspect_capture(path), lambda result: self.set_packets(path, result))

    def set_packets(self, path, result):
        self.packets, self.packet_count, _ = result
        self.move_packet_page(0, reset=True)
        self.say(tr("{packet_count:,} пакетов · {path}", packet_count=self.packet_count, path=path), "ok")

    @staticmethod
    def packet_tag(proto, info):
        if "RST" in info:
            return "bad"
        if info.startswith("DNS"):
            return "warn"
        if "SYN" in info or proto.startswith("ICMP"):
            return "info"
        if proto not in ("TCP", "UDP"):
            return "dim"
        return ""

    def packet_clock(self, i):
        timestamp = self.packets[i][0]
        try:
            return datetime.datetime.fromtimestamp(timestamp).strftime("%H:%M:%S.%f")[:-3] if timestamp is not None else "—"
        except (ValueError, OverflowError, OSError):
            return "—"

    def filtered_packets(self):
        """Возвращает (режим, строки, ошибка): режим — "", "text" или "filter"."""
        raw = self.packet_search.get().strip()
        mode, predicate, error = ("text" if raw else ""), None, None
        if raw and looks_like_filter(raw):
            mode = "filter"
            try:
                predicate = compile_filter(raw)
            except FilterError as problem:
                return mode, [], str(problem)
        term = raw.casefold()
        items = []
        for i, record in enumerate(self.packets):
            _, length, proto, source, sport, target, dport, info = record[:8]
            row = (i + 1, proto, endpoint(source, sport), endpoint(target, dport), length, info)
            if predicate is not None:
                if not predicate({"proto": proto, "src": source, "sport": sport, "dst": target, "dport": dport,
                                  "length": length, "info": info}):
                    continue
            elif term and term not in " ".join(map(str, row)).casefold():
                continue
            items.append((i, row))
        return mode, items, error

    def export_packets(self):
        _, items, _ = self.filtered_packets()
        return self.packet_table.headers(), [(row[0], self.packet_clock(i), *row[1:]) for i, row in items]

    def move_packet_page(self, delta, reset=False):
        if not hasattr(self, "packet_count"):
            return
        mode, items, error = self.filtered_packets()
        term = mode
        if error:
            self.packet_filter_state.configure(text=f"⚠ {error}", foreground=RED)
        elif mode == "filter":
            self.packet_filter_state.configure(text=tr("✓ фильтр"), foreground=TEAL)
        else:
            self.packet_filter_state.configure(text=tr("поиск по тексту") if mode else "", foreground=MUTED)
        pages = max(1, (len(items) + 499) // 500)
        self.packet_page = 0 if reset else max(0, min(pages - 1, self.packet_page + delta))
        display = []
        for i, row in items[self.packet_page * 500:(self.packet_page + 1) * 500]:
            display.append((str(i), (row[0], self.packet_clock(i), *row[1:]), None, self.packet_tag(row[1], row[5])))
        self.packet_export.configure(state="normal" if items else "disabled")
        empty = (tr("Ошибка в фильтре:\n{error}", error=error) if error else tr("Нет пакетов, подходящих под фильтр.")
                 if self.packets else tr("Файл не содержит пакетов."))
        self.packet_table.set_rows(display, empty=empty)
        self.packet_table.view.yview_moveto(0)
        self.clear_packet_details()
        self.prev_button.configure(state="normal" if self.packet_page > 0 else "disabled")
        self.next_button.configure(state="normal" if self.packet_page < pages - 1 else "disabled")
        shown = tr("найдено {0:,}", len(items)) if term else f"{len(self.packets):,}"
        if len(self.packets) < self.packet_count:
            shown += tr(" (доступно {0:,} из {packet_count:,})", len(self.packets), packet_count=self.packet_count)
        self.packet_label.set(tr("Стр. {0} из {pages}  ·  {shown}", self.packet_page + 1, pages=pages, shown=shown))

    def clear_packet_details(self):
        self.field_tree.delete(*self.field_tree.get_children())
        self.field_ranges = {}
        self.field_empty.place(relx=0.5, rely=0.5, anchor="center")
        self.show_text(self.packet_details, tr("Байты пакета появятся здесь."), "muted")

    def select_packet(self, _):
        selected = self.packet_table.selected()
        if selected is None:
            return
        index = int(selected)
        record = self.packets[index]
        length, info, payload = record[1], record[7], record[8]
        link = record[9] if len(record) > 9 else 1
        data = bytes.fromhex(payload.replace(" ", ""))
        self.packet_data_length = len(data)
        nodes = dissect(link, data)
        nodes[0]["text"] = (tr("Кадр №{0}: {length:,} байт на линии, сохранено {1}{2} · {3}", index + 1, len(data), tr(" (показаны первые 256)") if len(data) >= 256 else '', self.packet_clock(index), length=length))
        tree = self.field_tree
        tree.delete(*tree.get_children())
        self.field_ranges = {}

        def insert(parent, items, depth):
            for item in items:
                tags = ("summary",) if depth == 0 else ()
                if item["range"] is None:
                    tags = ("note",)
                iid = tree.insert(parent, "end", text=item["text"], open=depth == 0, tags=tags)
                self.field_ranges[iid] = item["range"]
                insert(iid, item["children"], depth + 1)
        insert("", nodes, 0)
        self.field_empty.place_forget()
        self.show_text(self.packet_details, hex_dump(data))

    def select_field(self, _):
        area = self.packet_details
        area.tag_remove("hl", "1.0", "end")
        selection = self.field_tree.selection()
        if not selection:
            return
        span = self.field_ranges.get(selection[0])
        if not span:
            return
        start, size = span
        end = min(start + size, getattr(self, "packet_data_length", 0))
        first = None
        for line_start in range(start - start % 16, end, 16):
            line = line_start // 16 + 1
            low, high = max(start, line_start) - line_start, min(end, line_start + 16) - line_start
            if high <= low:
                continue
            column = lambda j: 7 + j * 3 + (1 if j >= 8 else 0)
            area.tag_add("hl", f"{line}.{column(low)}", f"{line}.{column(high - 1) + 2}")
            area.tag_add("hl", f"{line}.{58 + low}", f"{line}.{58 + high}")
            first = first or f"{line}.0"
        if first:
            area.see(first)

    def copy_field(self):
        selection = self.field_tree.selection()
        if selection:
            self.root.clipboard_clear()
            self.root.clipboard_append(self.field_tree.item(selection[0], "text"))
            self.say(tr("Поле скопировано в буфер обмена"), "ok")

    # ── маршрут ─────────────────────────────────────────────────────────────

    def build_route(self):
        page = self.page(tr("Маршрут"))
        bar = self.bar(page)
        self.host = tk.StringVar()
        ttk.Label(bar, text=tr("Узел или IP"), style="Muted.TLabel").pack(side="left", padx=(0, 8))
        self.host_entry = ttk.Combobox(bar, textvariable=self.host, width=36)
        self.host_entry.pack(side="left", padx=(0, 10))
        self.host_entry.bind("<Return>", lambda _: self.run_route(*self.route_programs[0][1:3]))
        self.search_fields["route"] = self.host_entry
        Tooltip(self.host_entry, tr("Например: example.com, 8.8.8.8 или 2001:4860:4860::8888.\nEnter — Ping."))
        self.route_programs = (
            ("Ping", "ping", ("-n", "5"), tr("Пять эхо-запросов: задержка и потери до узла."), False),
            ("Ping ∞", "ping", ("-t",), tr("Непрерывный Ping с графиком задержки и потерь — удобно ловить нестабильную связь. Остановите кнопкой «Остановить»."), True),
            ("Tracert", "tracert", ("-d", "-w", "900"), tr("Список маршрутизаторов на пути к узлу."), False),
            ("PathPing", "pathping", ("-n", "-q", "20", "-p", "200", "-w", "1000"),
             tr("Потери на каждом участке маршрута. Может занять несколько минут."), False),
        )
        self.route_buttons = [self.button(bar, title, lambda p=program, a=args, c=continuous: self.run_route(p, a, c),
                                          style="Accent.TButton" if n == 0 else "TButton", tip=tip)
                              for n, (title, program, args, tip, continuous) in enumerate(self.route_programs)]
        self.route_stop = self.button(bar, tr("■  Остановить"), self.stop_route, style="Danger.TButton")
        self.route_stop.configure(state="disabled")
        self.button(bar, tr("Очистить"), self.clear_route, side="right")
        self.ping_samples = []
        self.ping_panel = ttk.Frame(page)
        stats = ttk.Frame(self.ping_panel, padding=(0, 0, 0, self.px(6)))
        stats.pack(fill="x")
        self.ping_values = {}
        for key, title in (("last", tr("Сейчас")), ("avg", tr("Среднее")), ("min", tr("Мин")), ("max", tr("Макс")),
                           ("jitter", tr("Джиттер")), ("loss", tr("Потери")), ("sent", tr("Отправлено"))):
            cell = ttk.Frame(stats)
            cell.pack(side="left", padx=(0, self.px(22)))
            ttk.Label(cell, text=title, style="Hint.TLabel").pack(anchor="w")
            label = ttk.Label(cell, text="—", style="Value.TLabel")
            label.pack(anchor="w")
            self.ping_values[key] = label
        card = ttk.Frame(self.ping_panel, style="Card.TFrame")
        card.pack(fill="x")
        self.ping_chart = tk.Canvas(card, height=self.px(150), bg=PANEL, highlightthickness=0)
        self.ping_chart.pack(fill="x", padx=2, pady=2)
        self.ping_chart.bind("<Configure>", lambda _: self.draw_ping())
        self.route_output = self.text_area(page, 18, expand=True)
        self.show_text(self.route_output, tr("Ping измеряет задержку до узла.\nTracert показывает маршрут.\nPathPing оценивает потери на маршруте и может занять несколько минут.\n\nРезультат выводится по мере выполнения."), "muted")

    @staticmethod
    def remember(combo, value):
        values = [value] + [item for item in combo.cget("values") if item != value]
        combo.configure(values=values[:15])

    def clear_route(self):
        self.show_text(self.route_output, "")
        if not self.route_proc:
            self.ping_panel.pack_forget()

    def run_route(self, program, args, continuous=False):
        if self.route_proc:
            return
        raw = self.host.get().strip()
        if "://" in raw:
            raw = urlsplit(raw).hostname or raw
            self.host.set(raw)
        try:
            host = route_host(raw)
        except (ValueError, UnicodeError) as error:
            self.show_text(self.route_output, f"⚠  {error}", "error")
            self.say(str(error), "error")
            self.host_entry.focus_set()
            return
        self.remember(self.host_entry, raw)
        self.route_last = program, args, continuous
        self.route_continuous = continuous
        if continuous:
            self.ping_samples = []
            self.ping_host = host
            if not self.ping_panel.winfo_ismapped():
                self.ping_panel.pack(fill="x", before=self.route_output.master)
            self.update_ping()
        else:
            self.ping_panel.pack_forget()
        command = [os.path.join(SYSTEM, program + ".exe"), *args, host]
        try:
            proc = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    stdin=subprocess.DEVNULL, creationflags=NO_WINDOW)
        except OSError as error:
            self.error(error)
            return
        self.route_proc, self.route_stopped, started = proc, False, time.monotonic()
        for button in self.route_buttons:
            button.configure(state="disabled")
        self.route_stop.configure(state="normal")
        self.busy(1)
        self.show_text(self.route_output, f"{program} {' '.join(args)} {host}\n", "head")
        self.say(tr("{program} {host} выполняется…", program=program, host=host) + (tr(" Остановите кнопкой «Остановить».") if continuous else ""))

        def reader():
            try:
                for line in iter(proc.stdout.readline, b""):
                    text = line.decode("oem", errors="replace").replace("\r", "").rstrip("\n") + "\n"
                    self.jobs.put((self.route_line, text))
                    if continuous:
                        value = parse_ping_line(text)
                        if value is not False:
                            self.jobs.put((self.ping_sample, value))
            finally:
                code = proc.wait()
                self.jobs.put((lambda c: self.route_done(c, time.monotonic() - started), code))
        threading.Thread(target=reader, daemon=True).start()
        if not continuous:
            self.root.after(420_000, lambda: proc.poll() is None and proc.kill())

    def route_line(self, text):
        area = self.route_output
        self.append_text(area, text)
        lines = int(area.index("end-1c").split(".")[0])
        if lines > 600:
            area.configure(state="normal")
            area.delete("2.0", f"{lines - 500}.0")
            area.configure(state="disabled")

    def ping_sample(self, value):
        self.ping_samples.append(value)
        del self.ping_samples[:-3600]
        self.update_ping()

    def update_ping(self):
        stats = ping_stats(self.ping_samples)
        for key, label in self.ping_values.items():
            value, color = stats.get(key), FG
            if value is None and key != "last":
                text = "—"
            elif key == "last":
                text, color = (tr("потерян"), RED) if self.ping_samples and value is None else (
                    (format_ms(value), TEAL) if value is not None else ("—", FG))
            elif key == "loss":
                text = f"{value:.1f} %"
                color = TEAL if value == 0 else AMBER if value < 5 else RED
            elif key == "sent":
                text = f"{value:,}" + (tr(" ({0:,} потер.)", stats['lost']) if stats["lost"] else "")
            elif key == "jitter":
                text = tr("{value:.1f} мс", value=value)
            else:
                text = format_ms(value, 1 if key == "avg" else None)
            label.configure(text=text, foreground=color)
        self.draw_ping()

    def draw_ping(self):
        canvas = self.ping_chart
        canvas.delete("all")
        width, height = canvas.winfo_width(), canvas.winfo_height()
        if width < 50:
            return
        left, right, top, bottom = self.px(70), self.px(14), self.px(22), self.px(10)
        plot_w, plot_h = width - left - right, height - top - bottom
        small = (FONT, 9)
        window = 120
        samples = self.ping_samples[-window:]
        canvas.create_text(left, self.px(11), text=tr("Задержка до {0}, последние {window} запросов", getattr(self, 'ping_host', ''), window=window), fill=MUTED, anchor="w", font=small)
        canvas.create_text(width - right, self.px(11), text=tr("▮ потеря"), fill=RED, anchor="e", font=small)
        values = [value for value in samples if value is not None]
        peak = max(10.0, max(values, default=0) * 1.2)
        for fraction in (0, 0.5, 1):
            y = top + plot_h * (1 - fraction)
            canvas.create_line(left, y, width - right, y, fill=LINE, dash=() if fraction == 0 else (2, 4))
            canvas.create_text(left - self.px(8), y, text=tr("{0:.0f} мс", peak * fraction), fill=MUTED, anchor="e", font=small)
        if not samples:
            canvas.create_text(left + plot_w / 2, top + plot_h / 2, text=tr("Ожидание ответов…"), fill=MUTED, font=(FONT, 10))
            return
        step = plot_w / max(1, window - 1)
        offset = window - len(samples)
        points = []
        for n, value in enumerate(samples):
            x = left + (offset + n) * step
            if value is None:
                canvas.create_rectangle(x - max(1, step / 3), top, x + max(1, step / 3), top + plot_h, fill=RED, outline="")
                if len(points) >= 4:
                    canvas.create_line(*points, fill=TEAL, width=self.px(2))
                points = []
                continue
            points.extend((x, top + plot_h * (1 - value / peak)))
        if len(points) >= 4:
            canvas.create_line(*points, fill=TEAL, width=self.px(2), joinstyle="round")
        elif len(points) == 2:
            x, y = points
            canvas.create_oval(x - 2, y - 2, x + 2, y + 2, fill=TEAL, outline="")
        stats = ping_stats(samples)
        if "avg" in stats:
            y = top + plot_h * (1 - stats["avg"] / peak)
            canvas.create_line(left, y, width - right, y, fill=AMBER, dash=(4, 3))

    def route_done(self, code, elapsed):
        self.route_proc = None
        self.busy(-1)
        for button in self.route_buttons:
            button.configure(state="normal")
        self.route_stop.configure(state="disabled")
        if getattr(self, "route_continuous", False):
            stats = ping_stats(self.ping_samples)
            text = tr("\n— Отправлено {0:,}, потеряно {1:,} ({2:.1f} %)", stats['sent'], stats['lost'], stats['loss'])
            if "avg" in stats:
                text += (tr(", задержка мин {0}, сред {1}, макс {2}, джиттер {3:.1f} мс", format_ms(stats['min']), format_ms(stats['avg'], 1), format_ms(stats['max']), stats['jitter']))
            self.append_text(self.route_output, text + f" · {format_duration(elapsed)}\n",
                             "ok" if not stats["lost"] else "error")
            self.say(tr("Непрерывный Ping остановлен · потери {0:.1f} %", stats['loss']), "ok" if not stats["lost"] else "warn")
        elif self.route_stopped:
            self.append_text(self.route_output, tr("\n— Остановлено через {elapsed:.1f} с\n", elapsed=elapsed), "error")
            self.say(tr("Остановлено"), "warn")
        elif code:
            self.append_text(self.route_output, tr("\n— Завершено с кодом {code} за {elapsed:.1f} с\n", code=code, elapsed=elapsed), "error")
            self.say(tr("Команда завершилась с кодом {code}", code=code), "warn")
        else:
            self.append_text(self.route_output, tr("\n— Готово за {elapsed:.1f} с\n", elapsed=elapsed), "ok")
            self.say(tr("Готово за {elapsed:.1f} с", elapsed=elapsed), "ok")
        self.route_output.see("end")

    def stop_route(self):
        if self.route_proc and self.route_proc.poll() is None:
            self.route_stopped = True
            with suppress(OSError):
                self.route_proc.kill()

    # ── HTTP ────────────────────────────────────────────────────────────────

    def build_http(self):
        page = self.page("HTTP")
        bar = self.bar(page)
        self.http_method = ttk.Combobox(bar, values=("GET", "HEAD"), state="readonly", width=6)
        self.http_method.set("GET")
        self.http_method.pack(side="left", padx=(0, 8))
        self.url = tk.StringVar()
        self.url_entry = ttk.Combobox(bar, textvariable=self.url, width=44)
        self.url_entry.pack(side="left", padx=(0, 10))
        self.url_entry.bind("<Return>", lambda _: self.request_http())
        Tooltip(self.url_entry, tr("Адрес http:// или https://. Если схема не указана, используется https://.\nEnter — выполнить запрос."))
        self.http_button = self.button(bar, tr("Выполнить запрос"), self.request_http, style="Accent.TButton")
        self.page_button = self.button(bar, tr("Запросы страницы"), self.request_page,
                                       tip=tr("Открывает адрес в отдельном сеансе Microsoft Edge и записывает все запросы, которые делает страница."))
        self.button(bar, tr("Открыть HAR…"), self.open_har, tip=tr("Импорт файла HAR, сохранённого в инструментах разработчика браузера."))
        bar = self.bar(page, bottom=6)
        self.http_filter = tk.StringVar()
        self.search(bar, self.http_filter, "http", 36)
        self.http_filter.trace_add("write", lambda *_: self.debounce("http", 150, self.draw_http))
        self.http_raw = tk.BooleanVar(value=False)
        ttk.Checkbutton(bar, text=tr("Исходный JSON"), variable=self.http_raw,
                        command=lambda: self.select_http(None)).pack(side="right")
        self.button(bar, tr("Экспорт CSV…"), lambda: self.http_table.export(), side="right",
                    tip=tr("Сохранить показанные запросы в CSV. Ctrl+Shift+C — скопировать все строки.")).pack_configure(padx=(0, 12))
        self.http_summary = tk.StringVar(value="")
        ttk.Label(bar, textvariable=self.http_summary, style="Hint.TLabel").pack(side="left")
        self.http_timeline, self.http_span = {}, 0
        self.http_table = Table(self, page, ((tr("Метод"), 70), (tr("Статус"), 70, "e"), (tr("Время, мс"), 90, "e"), ("URL", 520)),
                                empty=tr("Запросов пока нет.\nВведите адрес и нажмите Enter."), name="http",
                                side=300, painter=self.paint_waterfall)
        self.http_detail = self.text_area(page, 12)
        self.show_text(self.http_detail, tr("«Запросы страницы» загружает URL в отдельном сеансе Edge и показывает обращения к ресурсам.\nТакже можно выполнить GET/HEAD или открыть HAR из браузера."), "muted")
        self.http_table.view.bind("<<TreeviewSelect>>", self.select_http)

    def normalized_url(self):
        url = self.url.get().strip()
        if url and "://" not in url:
            url = "https://" + url
            self.url.set(url)
        return url

    def request_http(self):
        if self.http_button.instate(["disabled"]):
            return
        url, method = self.normalized_url(), self.http_method.get()
        if not url:
            self.url_entry.focus_set()
            self.say(tr("Введите адрес"), "warn")
            return
        self.remember(self.url_entry, url)
        self.http_button.configure(state="disabled")
        self.say(f"{method} {url}…")

        def done(row):
            self.http_button.configure(state="normal")
            self.http_rows.insert(0, row)
            self.draw_http(select_first=True)
            self.say(tr("HTTP {0} · {1} мс", row[1], row[2]), "ok" if int(row[1]) < 400 else "warn")

        def failed(error):
            self.http_button.configure(state="normal")
            self.show_text(self.http_detail, f"{method} {url}\n\n⚠  {error}", "error")
            self.say(tr("Запрос не выполнен: {error}", error=error), "error")
        self.work(lambda: get_http(url, method), done, failed)

    def request_page(self):
        url = self.normalized_url()
        if not url:
            self.url_entry.focus_set()
            self.say(tr("Введите адрес страницы"), "warn")
            return
        self.remember(self.url_entry, url)
        self.page_button.configure(state="disabled")
        self.say(tr("Записываю запросы страницы в отдельном сеансе Edge…"))

        def finish(rows):
            self.page_button.configure(state="normal")
            self.http_rows = rows
            self.draw_http(select_first=True)
            self.say(tr("Edge · {0:,} запросов", len(rows)), "ok")

        def failed(error):
            self.page_button.configure(state="normal")
            self.error(error)
        self.work(lambda: inspect_page(url, self.shutdown_event), finish, failed, finish_on_close=True)

    def open_har(self):
        path = filedialog.askopenfilename(filetypes=[("HAR", "*.har"), (tr("Все файлы"), "*.*")])
        if path:
            def done(rows):
                self.http_rows = rows
                self.draw_http(select_first=True)
                self.say(tr("HAR · {0:,} запросов · {name}", len(rows), name=Path(path).name), "ok")
            self.work(lambda: decode_har(path), done)

    @staticmethod
    def status_tag(row):
        status = row[1]
        if isinstance(status, int) or str(status).isdigit():
            status = int(status)
            return "good" if status < 300 else "info" if status < 400 else "bad"
        return "bad" if isinstance(row[4], dict) and row[4].get("error") else "dim"

    @staticmethod
    def http_timing(detail):
        """Начало (секунды) и длительность (мс) запроса, если источник их сообщает."""
        if not isinstance(detail, dict):
            return None
        start = detail.get("start")
        if not isinstance(start, (int, float)) and isinstance(detail.get("startedDateTime"), str):
            with suppress(ValueError):
                start = datetime.datetime.fromisoformat(detail["startedDateTime"].replace("Z", "+00:00")).timestamp()
        if not isinstance(start, (int, float)):
            return None
        duration = detail.get("time")
        return start, max(0.0, float(duration)) if isinstance(duration, (int, float)) else None

    @staticmethod
    def http_size(detail):
        if not isinstance(detail, dict):
            return 0
        size = detail.get("transferredBytes")
        if isinstance(size, (int, float)):
            return size
        response = detail.get("response") or {}
        size = response.get("_transferSize")
        if isinstance(size, (int, float)) and size > 0:
            return size
        parts = [response.get(key) for key in ("bodySize", "headersSize")]
        return sum(part for part in parts if isinstance(part, (int, float)) and part > 0)

    def build_timeline(self):
        timings = {str(i): self.http_timing(row[4]) for i, row in enumerate(self.http_rows)}
        timings = {iid: value for iid, value in timings.items() if value}
        self.http_timeline, self.http_span = {}, 0
        if not timings:
            return
        origin = min(start for start, _ in timings.values())
        for iid, (start, duration) in timings.items():
            offset = (start - origin) * 1000
            self.http_timeline[iid] = (offset, duration)
            self.http_span = max(self.http_span, offset + (duration or 0))
        self.http_span = max(self.http_span, 1)

    def paint_waterfall(self, table, canvas, rows):
        canvas.delete("all")
        width, height = canvas.winfo_width(), canvas.winfo_height()
        pad = self.px(10)
        small = (FONT, 8)
        header = rows[0][1] if rows else self.px(30)
        canvas.create_rectangle(0, 0, width, header, fill=LINE, outline="")
        canvas.create_line(0, 0, 0, height, fill=LINE)
        if not self.http_timeline:
            canvas.create_text(pad, header / 2, text=tr("Хронология"), fill=MUTED, anchor="w", font=(FONT, 9, "bold"))
            if self.http_rows:
                canvas.create_text(width / 2, header + (height - header) / 2, width=width - 2 * pad, justify="center",
                                   text=tr("Время начала известно только для\n«Запросов страницы» и HAR"),
                                   fill=MUTED, font=small)
            return
        span = self.http_span
        plot = width - 2 * pad
        canvas.create_text(pad, header / 2, text="0", fill=MUTED, anchor="w", font=small)
        canvas.create_text(width - pad, header / 2, text=tr("{span:,.0f} мс", span=span), fill=MUTED, anchor="e", font=small)
        canvas.create_text(width / 2, header / 2, text=tr("Хронология"), fill=MUTED, font=(FONT, 9, "bold"))
        selected = table.selected()
        for iid, top, bottom in rows:
            tags = table.view.item(iid, "tags")
            if iid == selected:
                canvas.create_rectangle(0, top, width, bottom, fill=SELECT, outline="")
            elif "odd" in tags:
                canvas.create_rectangle(0, top, width, bottom, fill=PANEL_ALT, outline="")
        for fraction in (0.25, 0.5, 0.75):
            x = pad + plot * fraction
            canvas.create_line(x, header, x, height, fill=LINE, dash=(2, 4))
        colors = {"good": TEAL, "info": BLUE, "bad": RED, "warn": AMBER}
        for iid, top, bottom in rows:
            timing = self.http_timeline.get(iid)
            if not timing:
                continue
            offset, duration = timing
            x0 = pad + plot * offset / span
            color = next((colors[tag] for tag in table.view.item(iid, "tags") if tag in colors), MUTED)
            inset = max(3, (bottom - top) // 4)
            if duration is None:
                canvas.create_oval(x0 - 3, (top + bottom) / 2 - 3, x0 + 3, (top + bottom) / 2 + 3, fill=color, outline="")
            else:
                x1 = max(x0 + 2, pad + plot * (offset + duration) / span)
                canvas.create_rectangle(x0, top + inset, x1, bottom - inset, fill=color, outline="")

    def draw_http(self, select_first=False):
        self.build_timeline()
        term = self.http_filter.get().casefold().strip()
        rows = []
        for i, row in enumerate(self.http_rows):
            values = tuple(row[:4])
            if term and term not in " ".join(map(str, values)).casefold():
                continue
            rows.append((str(i), values, None, self.status_tag(row)))
        failed = sum(1 for row in self.http_rows if self.status_tag(row) == "bad")
        summary = ""
        if self.http_rows:
            summary = tr("Запросов: {0:,}", len(self.http_rows)) + (tr("  ·  показано {0:,}", len(rows)) if term else "")
            summary += tr("  ·  с ошибками {failed:,}", failed=failed) if failed else ""
            size = sum(self.http_size(row[4]) for row in self.http_rows)
            summary += tr("  ·  передано {0}", format_bytes(size)) if size else ""
            summary += tr("  ·  загрузка {http_span:,.0f} мс", http_span=self.http_span) if self.http_timeline else ""
        self.http_summary.set(summary)
        self.http_table.set_rows(rows, empty=tr("Ничего не найдено — измените фильтр.") if self.http_rows
                                 else tr("Запросов не найдено."))
        if select_first and rows:
            first = self.http_table.view.get_children()[0]
            self.http_table.view.selection_set(first)
            self.http_table.view.see(first)
            self.select_http(None)

    def select_http(self, _):
        self.http_table.paint_side()
        selected = self.http_table.selected()
        if selected is None:
            return
        detail = self.http_rows[int(selected)][4]
        if self.http_raw.get():
            self.show_text(self.http_detail, json.dumps(detail, ensure_ascii=False, indent=2))
            return
        text = describe_http(detail)
        first, _, rest = text.partition("\n")
        self.show_text(self.http_detail, first + "\n", "head")
        self.append_text(self.http_detail, rest)
        for index in (tr("── Заголовки запроса"), tr("── Заголовки ответа"), tr("── Тело ответа")):
            position = self.http_detail.search(index, "1.0", "end")
            if position:
                self.http_detail.tag_add("head", position, f"{position} lineend")
        position = self.http_detail.search(tr("Ошибка:"), "1.0", "end")
        if position:
            self.http_detail.tag_add("error", position, f"{position} lineend")
        self.http_detail.yview_moveto(0)

    # ── сеть ────────────────────────────────────────────────────────────────

    def build_network(self):
        page = self.page(tr("Сеть"))
        self.network_page = page
        bar = self.bar(page)
        self.button(bar, tr("⟳  Обновить"), lambda: self.refresh_network(manual=True), tip="F5")
        self.button(bar, tr("Сбросить кэш DNS"), self.flush_dns,
                    tip=tr("Выполняет ipconfig /flushdns: Windows забудет сохранённые ответы DNS и запросит имена заново. Помогает, если сайт переехал на другой адрес, а компьютер ходит по старому."))
        self.button(bar, tr("Скопировать сводку"), self.copy_network_summary,
                    tip=tr("Копирует сведения о показанных адаптерах в буфер обмена — удобно отправить в поддержку."))
        self.button(bar, tr("Сетевые подключения…"), lambda: subprocess.Popen(["control.exe", "ncpa.cpl"]),
                    tip=tr("Открыть окно «Сетевые подключения» Windows."))
        self.net_only_up = tk.BooleanVar(value=True)
        box = ttk.Checkbutton(bar, text=tr("Только подключённые"), variable=self.net_only_up, command=self.draw_network)
        box.pack(side="right")
        Tooltip(box, tr("Скрыть отключённые адаптеры и loopback."))
        self.net_summary = tk.StringVar(value=tr("Загрузка…"))
        info = self.bar(page, bottom=6)
        ttk.Label(info, textvariable=self.net_summary, style="Hint.TLabel").pack(side="left")
        panes = ttk.PanedWindow(page, orient="horizontal")
        panes.pack(fill="both", expand=True)
        left = ttk.Frame(panes, padding=(0, 0, self.px(4), 0))
        panes.add(left, weight=3)
        self.net_items, self.net_counters, self.net_by_iid = [], {}, {}
        self.net_table = Table(
            self, left,
            ((tr("Адаптер"), 210), (tr("Состояние"), 100), (tr("Тип"), 90), ("IPv4", 150), (tr("Скорость"), 100, "e")),
            empty=tr("Загружаю сведения об адаптерах…"), name="network",
            actions=((tr("Ping шлюза"), self.ping_gateway, lambda iid: bool(self.adapter_gateway(iid))),
                     (tr("Показать график трафика"), self.show_adapter_traffic, lambda iid: True)),
        )
        right = ttk.Frame(panes, padding=(self.px(4), 0, 0, 0))
        panes.add(right, weight=2)
        self.net_detail = self.text_area(right, 10, expand=True, pad_top=0)
        self.show_text(self.net_detail, tr("Выберите адаптер, чтобы увидеть подробности."), "muted")
        self.net_table.view.bind("<<TreeviewSelect>>", self.select_adapter)

    def refresh_network(self, manual=False):
        def loaded(result):
            self.net_items, self.net_counters = result
            self.draw_network()
            if manual:
                self.say(tr("Сведения об адаптерах обновлены · {0}", len(self.net_items)), "ok")
        self.work(lambda: (tools.adapters(), psutil.net_io_counters(pernic=True)), loaded,
                  lambda error: self.say(tr("Адаптеры: {error}", error=error), "error"), quiet=not manual)

    def draw_network(self):
        primary = tools.primary_adapter(self.net_items)
        only_up = self.net_only_up.get()
        rows, self.net_by_iid = [], {}
        for item in self.net_items:
            if only_up and (not item["up"] or item["loopback"]):
                continue
            iid = str(item["index"])
            self.net_by_iid[iid] = item
            ipv4 = ", ".join(f"{addr}/{prefix}" for addr, prefix in item["ipv4"][:1])
            if len(item["ipv4"]) > 1:
                ipv4 += f" +{len(item['ipv4']) - 1}"
            name = item["name"] + ("  ★" if item is primary else "")
            tag = "good" if item is primary else "" if item["up"] else "dim"
            rows.append((iid, (name, item["status"], item["type"], ipv4 or "—", tools.format_speed(item["speed"])),
                         (0 if item is primary else 1, item["name"].casefold(), item["status"], item["type"], ipv4,
                          item["speed"] or 0), tag))
        rows.sort(key=lambda row: row[2][:2])
        self.net_table.set_rows(rows, empty=tr("Нет подключённых адаптеров") if self.net_items else tr("Загружаю…"))
        servers = tools.system_dns_servers(self.net_items)
        parts = [tr("Компьютер: {0}", socket.gethostname())]
        if primary:
            gateway = next((g for g in primary["gateways"] if g != "0.0.0.0"), primary["gateways"][0])
            parts += [tr("основной адаптер: {0} ★", primary['name']), tr("шлюз: {gateway}", gateway=gateway)]
        if servers:
            parts.append("DNS: " + ", ".join(servers[:3]))
        self.net_summary.set("  ·  ".join(parts))
        if not self.net_table.selected() and rows:
            first = str(primary["index"]) if primary and str(primary["index"]) in self.net_by_iid else rows[0][0]
            self.net_table.view.selection_set(first)
        elif self.net_table.selected():
            self.select_adapter(None)

    def adapter_lines(self, item):
        lines = [f"{item['name']}", f"{item['description']}"]
        lines.append(tr("Состояние: {0} · тип: {1}", item['status'], item['type'])
                     + (tr(" · скорость: {0}", tools.format_speed(item['speed'])) if item["speed"] else ""))
        if item["mac"]:
            lines.append(tr("MAC-адрес: {0}", item['mac']))
        for addr, prefix in item["ipv4"]:
            lines.append(tr("IPv4: {addr}/{prefix} (маска {0})", tools.prefix_mask(prefix), addr=addr, prefix=prefix))
        for addr, prefix in item["ipv6"]:
            lines.append(f"IPv6: {addr}/{prefix}")
        lines.append(tr("Шлюз: ") + (", ".join(item["gateways"]) if item["gateways"] else tr("нет")))
        lines.append(tr("DNS-серверы: ") + (", ".join(item["dns"]) if item["dns"] else tr("нет")))
        if item["dns_suffix"]:
            lines.append(tr("DNS-суффикс: {0}", item['dns_suffix']))
        lines.append("DHCP: " + (tr("включён, сервер {0}", item['dhcp_server']) if item["dhcp"] and item["dhcp_server"]
                                 else tr("включён") if item["dhcp"] else tr("выключен (адрес задан вручную)")))
        details = [tr("индекс {0}", item['index']), tr("метрика {0}", item['metric'])]
        if item["mtu"]:
            details.insert(0, f"MTU {item['mtu']}")
        lines.append(tr("Интерфейс: ") + ", ".join(details))
        counters = self.net_counters.get(item["name"])
        if counters:
            lines.append(tr("Трафик с момента включения: получено {0}, отправлено {1}", format_bytes(counters.bytes_recv), format_bytes(counters.bytes_sent)))
            problems = counters.errin + counters.errout + counters.dropin + counters.dropout
            lines.append(tr("Ошибки: приём {errin:,}, передача {errout:,} · отброшено: приём {dropin:,}, передача {dropout:,}", errin=counters.errin, errout=counters.errout, dropin=counters.dropin, dropout=counters.dropout)
                         + ("" if problems else tr(" — всё в порядке")))
        return lines

    def select_adapter(self, _):
        item = self.net_by_iid.get(self.net_table.selected() or "")
        if not item:
            return
        lines = self.adapter_lines(item)
        area = self.net_detail
        self.show_text(area, lines[0] + "\n", "head")
        self.append_text(area, lines[1] + "\n\n", "muted")
        for line in lines[2:]:
            label, _, value = line.partition(": ")
            self.append_text(area, label + ": ", "muted")
            self.append_text(area, value + "\n", "error" if label == tr("Ошибки") and tr("в порядке") not in value else None)
        area.yview_moveto(0)

    def copy_network_summary(self):
        if not self.net_items:
            self.say(tr("Сведения об адаптерах ещё не загружены"), "warn")
            return
        blocks = [self.net_summary.get().replace("  ·  ", "\n"), tr("Время: {0}", time.strftime('%d.%m.%Y %H:%M:%S'))]
        for iid in self.net_table.view.get_children():
            blocks.append("\n".join(self.adapter_lines(self.net_by_iid[iid])))
        self.root.clipboard_clear()
        self.root.clipboard_append("\n\n".join(blocks))
        self.say(tr("Сводка по {0} адаптерам скопирована в буфер обмена", len(blocks) - 2), "ok")

    def flush_dns(self):
        def done(output):
            lines = [line for line in str(output).splitlines() if line.strip()]
            self.say(lines[-1] if lines else tr("Кэш DNS очищен"), "ok")

        def failed(error):
            self.say(tr("Не удалось очистить кэш DNS: {error}", error=error), "error")
        self.work(lambda: system_command("ipconfig", "/flushdns"), done, failed)

    def adapter_gateway(self, iid):
        gateways = self.net_by_iid.get(iid, {}).get("gateways", [])
        return next((g for g in gateways if g not in ("0.0.0.0", "::")), None)

    def ping_gateway(self, iid):
        gateway = self.adapter_gateway(iid)
        if gateway:
            self.host.set(gateway)
            self.tabs.select(3)
            self.run_route(*self.route_programs[0][1:3])

    def show_adapter_traffic(self, iid):
        item = self.net_by_iid.get(iid)
        if item and item["name"] in self.adapter.cget("values"):
            self.adapter.set(item["name"])
            self.tabs.select(1)
            self.draw_chart()
        else:
            self.say(tr("Для этого адаптера нет счётчиков трафика"), "warn")

    # ── DNS ─────────────────────────────────────────────────────────────────

    def build_dns(self):
        page = self.page("DNS")
        bar = self.bar(page)
        ttk.Label(bar, text=tr("Имя или IP"), style="Muted.TLabel").pack(side="left", padx=(0, 8))
        self.dns_name = ttk.Combobox(bar, width=32)
        self.dns_name.pack(side="left", padx=(0, 10))
        self.dns_name.bind("<Return>", lambda _: self.run_dns())
        self.search_fields["dns"] = self.dns_name
        Tooltip(self.dns_name, tr("Имя узла (example.com) или IP-адрес — для IP выполняется обратный запрос PTR.\nEnter — выполнить запрос."))
        self.dns_type = ttk.Combobox(bar, values=(tr("Основные"),) + tuple(tools.QTYPES), state="readonly", width=10)
        self.dns_type.set(tr("Основные"))
        self.dns_type.pack(side="left", padx=(0, 10))
        Tooltip(self.dns_type, tr("Тип записи. «Основные» — A, AAAA, CNAME, MX, TXT и NS одновременно."))
        ttk.Label(bar, text=tr("Сервер"), style="Muted.TLabel").pack(side="left", padx=(0, 8))
        self.dns_server = ttk.Combobox(bar, width=24, values=(
            tr("Системный"), *(f"{ip} · {name}" for ip, name in tools.PUBLIC_DNS), tr("Сравнить все")))
        self.dns_server.set(tr("Системный"))
        self.dns_server.pack(side="left", padx=(0, 10))
        self.dns_server.bind("<Return>", lambda _: self.run_dns())
        Tooltip(self.dns_server, tr("«Системный» — первый DNS-сервер основного адаптера. «Сравнить все» — опросить системный и публичные серверы и сравнить ответы. Можно ввести IP своего сервера."))
        self.dns_button = self.button(bar, tr("Запросить"), self.run_dns, style="Accent.TButton")
        info = self.bar(page, bottom=6)
        self.dns_summary = tk.StringVar(value="")
        ttk.Label(info, textvariable=self.dns_summary, style="Hint.TLabel").pack(side="left")
        self.dns_table = Table(
            self, page,
            ((tr("Сервер"), 170), (tr("Раздел"), 100), (tr("Имя"), 220), (tr("Тип"), 70), ("TTL", 70, "e"), (tr("Значение"), 420)),
            empty=tr("Введите имя узла и нажмите Enter.\nНапример: example.com, gmail.com (MX) или 8.8.8.8 (PTR)."),
            name="dns",
        )

    def dns_servers(self, choice, items):
        system = tools.system_dns_servers(items)
        if choice == tr("Системный") or not choice:
            if not system:
                raise ValueError(tr("Не найден системный DNS-сервер — выберите публичный сервер"))
            return [(tr("Системный {0}", system[0]), system[0])]
        if choice == tr("Сравнить все"):
            servers = [(tr("Системный {0}", system[0]), system[0])] if system else []
            return servers + [(f"{ip} {name}", ip) for ip, name in tools.PUBLIC_DNS if ip not in system[:1]]
        address = choice.split()[0]
        try:
            ipaddress.ip_address(address)
        except ValueError:
            raise ValueError(tr("Укажите IP-адрес DNS-сервера, например 1.1.1.1")) from None
        return [(choice, address)]

    def run_dns(self):
        if self.dns_button.instate(["disabled"]):
            return
        name = self.dns_name.get().strip()
        if "://" in name:
            name = urlsplit(name).hostname or name
        if not name:
            self.dns_name.focus_set()
            self.say(tr("Введите имя узла или IP-адрес"), "warn")
            return
        self.remember(self.dns_name, name)
        choice, server = self.dns_type.get(), self.dns_server.get().strip()
        types = tools.BASIC_TYPES if choice == tr("Основные") else (choice,)
        query, note = name, ""
        try:
            query = tools.reverse_name(name)
            types, note = ("PTR",), tr("обратный запрос {query}", query=query)
        except ValueError:
            pass
        self.dns_button.configure(state="disabled")
        self.say(f"DNS: {name}…")
        started = time.monotonic()

        def job():
            servers = self.dns_servers(server, tools.adapters())
            return servers, tools.dns_lookup([ip for _, ip in servers], query, types)

        def done(result):
            self.dns_button.configure(state="normal")
            servers, answers = result
            labels = {ip: label for label, ip in servers}
            rows, seen, times, problems = [], set(), {}, 0
            for server_ip, qtype, answer in answers:
                label = labels[server_ip]
                if isinstance(answer, Exception):
                    problems += 1
                    rows.append((str(len(rows)), (label, tr("Ошибка"), query, qtype, "", str(answer)), None, "bad"))
                    continue
                times[label] = max(times.get(label, 0), answer["time"])
                if answer["rcode"]:
                    problems += 1
                    key = (label, "rcode", answer["rcode"])
                    if key not in seen:
                        seen.add(key)
                        rows.append((str(len(rows)), (label, tr("Статус"), query, qtype, "", answer["rcode_text"]),
                                     None, "warn"))
                    continue
                answered = [record for record in answer["records"] if record[0] == tr("Ответ")]
                if not answered:
                    rows.append((str(len(rows)), (label, tr("Ответ"), query, qtype, "", tr("нет записей этого типа")),
                                 None, "dim"))
                for section, rname, rtype, ttl, value in answer["records"]:
                    if section != tr("Ответ") and answered:
                        continue
                    key = (label, section, rname, rtype, value)
                    if key in seen:
                        continue
                    seen.add(key)
                    rows.append((str(len(rows)), (label, section, rname, rtype, ttl, value),
                                 (label, section, rname, rtype, ttl, value), "" if section == tr("Ответ") else "dim"))
            self.dns_table.set_rows(rows)
            summary = [note] if note else []
            summary += [tr("{label}: {ms:.0f} мс", label=label, ms=ms) for label, ms in times.items()]
            self.dns_summary.set("  ·  ".join(summary))
            elapsed = time.monotonic() - started
            self.say(tr("DNS {name}: записей {0:,} · {elapsed:.1f} с", sum((1 for row in rows if row[1][1] == tr("Ответ") and row[1][4] != '')), name=name, elapsed=elapsed), "warn" if problems else "ok")

        def failed(error):
            self.dns_button.configure(state="normal")
            self.dns_table.set_rows([], empty=f"⚠ {error}")
            self.say(str(error), "error")
        self.work(job, done, failed)

    # ── порт ────────────────────────────────────────────────────────────────

    def build_ports(self):
        page = self.page(tr("Порт"))
        bar = self.bar(page)
        ttk.Label(bar, text=tr("Узел"), style="Muted.TLabel").pack(side="left", padx=(0, 8))
        self.port_host = ttk.Combobox(bar, width=30)
        self.port_host.pack(side="left", padx=(0, 10))
        self.port_host.bind("<Return>", lambda _: self.run_ports())
        self.search_fields["port"] = self.port_host
        Tooltip(self.port_host, tr("Имя узла или IP-адрес. Можно вставить URL — возьмутся имя и порт."))
        ttk.Label(bar, text=tr("Порты"), style="Muted.TLabel").pack(side="left", padx=(0, 8))
        self.port_list = ttk.Combobox(bar, width=18, values=("443", "80,443", "web", "mail", "common", "22", "3389"))
        self.port_list.set("443")
        self.port_list.pack(side="left", padx=(0, 10))
        self.port_list.bind("<Return>", lambda _: self.run_ports())
        Tooltip(self.port_list, tr("Через запятую и диапазоны: 80,443,8000-8010.\nНаборы: web (80, 443, 8080, 8443), mail (почтовые), common (23 популярных порта).\nНе больше 256 портов за раз."))
        self.port_tls = tk.BooleanVar(value=True)
        box = ttk.Checkbutton(bar, text=tr("Проверить TLS"), variable=self.port_tls)
        box.pack(side="left", padx=(0, 10))
        Tooltip(box, tr("Для открытых портов HTTPS и других TLS-служб (443, 8443, 993, 995, 465, 636, 853…), а также для единственного проверяемого порта — показать версию TLS и сертификат: кто выдал, для каких имён и сколько дней он ещё действует."))
        ttk.Label(bar, text=tr("Ожидание"), style="Muted.TLabel").pack(side="left", padx=(0, 8))
        self.port_timeout = ttk.Combobox(bar, values=(tr("1 с"), tr("2 с"), tr("3 с"), tr("5 с")), state="readonly", width=5)
        self.port_timeout.set(tr("2 с"))
        self.port_timeout.pack(side="left", padx=(0, 10))
        self.port_button = self.button(bar, tr("Проверить"), self.run_ports, style="Accent.TButton")
        info = self.bar(page, bottom=6)
        self.port_summary = tk.StringVar(value="")
        ttk.Label(info, textvariable=self.port_summary, style="Hint.TLabel").pack(side="left")
        self.port_table = Table(
            self, page,
            ((tr("Порт"), 70, "e"), (tr("Служба"), 120), (tr("Состояние"), 140), (tr("Время, мс"), 100, "e"), ("TLS", 300)),
            empty=tr("Укажите узел и порты и нажмите Enter.\nНапример: example.com и 443."), name="ports",
        )
        self.port_detail = self.text_area(page, 9)
        self.show_text(self.port_detail, tr("Выберите порт, чтобы увидеть подробности и сведения о сертификате."), "muted")
        self.port_table.view.bind("<<TreeviewSelect>>", self.select_port)
        self.port_results, self.port_target = {}, ("", "")

    def run_ports(self):
        if self.port_button.instate(["disabled"]):
            return
        host, spec = self.port_host.get().strip(), self.port_list.get().strip()
        if "://" in host:
            parts = urlsplit(host)
            host = parts.hostname or host
            with suppress(ValueError):
                spec = str(parts.port or (443 if parts.scheme == "https" else 80))
            self.port_host.set(host)
            self.port_list.set(spec)
        try:
            ports = tools.parse_port_list(spec)
        except ValueError as error:
            self.show_text(self.port_detail, f"⚠  {error}", "error")
            self.say(str(error), "error")
            self.port_list.focus_set()
            return
        if not host:
            self.port_host.focus_set()
            self.say(tr("Укажите узел или IP-адрес"), "warn")
            return
        self.remember(self.port_host, host)
        if spec not in self.port_list.cget("values"):
            self.remember(self.port_list, spec)
        timeout = float(self.port_timeout.get().split()[0])
        check_tls = self.port_tls.get()
        self.port_results, self.port_target = {}, (host, "")
        self.port_table.set_rows([], empty=tr("Проверяю…"))
        self.show_text(self.port_detail, "", None)
        self.port_button.configure(state="disabled")
        self.busy(1)
        self.say(tr("Проверяю {0} порт(ов) на {host}…", len(ports), host=host))
        started = time.monotonic()

        def check(address, port):
            status, ms, error = tools.check_port(address, port, timeout)
            tls = None
            if status == "open" and check_tls and (port in tools.TLS_PORTS or len(ports) == 1):
                tls = tools.tls_info(host, address, port, max(5.0, timeout))
            self.jobs.put((self.port_result, (port, status, ms, error, tls)))

        def runner():
            try:
                address = tools.resolve_host(host)
            except Exception as error:
                self.jobs.put((self.ports_done, (time.monotonic() - started, error)))
                return
            self.jobs.put((self.port_resolved, address))
            with concurrent.futures.ThreadPoolExecutor(max_workers=min(32, len(ports))) as pool:
                for port in ports:
                    pool.submit(check, address, port)
            self.jobs.put((self.ports_done, (time.monotonic() - started, None)))
        threading.Thread(target=runner, daemon=True).start()

    def port_resolved(self, address):
        self.port_target = (self.port_target[0], address)

    def port_result(self, item):
        port, status, ms, error, tls = item
        self.port_results[port] = item
        rows = []
        for port, status, ms, error, tls in sorted(self.port_results.values()):
            text, tag = {"open": (tr("открыт"), "good"), "closed": (tr("закрыт"), "dim"),
                         "timeout": (tr("нет ответа"), "warn")}.get(status, (tr("ошибка: {error}", error=error), "bad"))
            tls_text = tools.describe_cert(tls)[0] if tls else ""
            if tls and "✗" in tls_text and tag == "good":
                tag = "warn"
            rows.append((str(port), (port, tools.service_name(port), text, f"{ms:.0f}" if ms is not None else "—",
                                     tls_text), (port, tools.service_name(port), text, ms or 0, tls_text), tag))
        self.port_table.set_rows(rows)

    def ports_done(self, result):
        elapsed, error = result
        self.port_button.configure(state="normal")
        self.busy(-1)
        host, address = self.port_target
        if error:
            self.port_table.set_rows([], empty=f"⚠ {error}")
            self.say(str(error), "error")
            return
        opened = sum(1 for item in self.port_results.values() if item[1] == "open")
        self.port_summary.set(tr("{host} → {address}  ·  открыто {opened} из {0}  ·  {elapsed:.1f} с", len(self.port_results), host=host, address=address, opened=opened, elapsed=elapsed))
        self.say(tr("Проверка портов завершена · открыто {opened} из {0}", len(self.port_results), opened=opened), "ok" if opened else "warn")
        children = self.port_table.view.get_children()
        if len(children) == 1 or (children and not self.port_table.selected()):
            first = next((iid for iid in children if self.port_results[int(iid)][1] == "open"), children[0])
            self.port_table.view.selection_set(first)

    def select_port(self, _):
        selected = self.port_table.selected()
        if selected is None or int(selected) not in self.port_results:
            return
        port, status, ms, error, tls = self.port_results[int(selected)]
        host, address = self.port_target
        area = self.port_detail
        service = tools.service_name(port)
        self.show_text(area, f"{host}:{port}" + (f" ({service})" if service else "") + f" → {address}\n", "head")
        explain = {
            "open": (tr("Порт открыт: соединение установлено за {ms:.0f} мс.", ms=ms) if ms is not None else tr("Порт открыт."), "ok"),
            "closed": (tr("Порт закрыт: узел отклонил соединение — на этом порту ничего не слушает."), "muted"),
            "timeout": (tr("Нет ответа: порт фильтруется брандмауэром, или узел недоступен."), "error"),
        }.get(status, (tr("Ошибка соединения: {error}", error=error), "error"))
        self.append_text(area, explain[0] + "\n", explain[1])
        if tls:
            self.append_text(area, "\n── TLS ──\n", "head")
            for line in tools.describe_cert(tls)[1]:
                tag = "error" if "✗" in line or tr("истёк") in line else "ok" if "✓" in line else None
                self.append_text(area, line + "\n", tag)
        elif status == "open" and self.port_tls.get() and port not in tools.TLS_PORTS:
            self.append_text(area, tr("\nTLS не проверялся: порт не относится к типичным TLS-службам. Проверьте его отдельно, указав только этот порт.\n"), "muted")
        area.yview_moveto(0)

    # ── завершение ──────────────────────────────────────────────────────────

    def change_language(self):
        names = {name: code for code, name in i18n.LANGUAGES.items()}
        language = names.get(self.language_box.get(), i18n.LANG)
        self.language = language
        if language == i18n.LANG:
            return
        if self.capture or self.capture_busy or self.pending_capture:
            self.say(i18n.tr_in(language, "Язык сменится при следующем запуске"), "warn")
        elif messagebox.askyesno(i18n.tr_in(language, "Язык интерфейса"),
                                 i18n.tr_in(language, "Перезапустить NetScope сейчас, чтобы сменить язык?"),
                                 parent=self.root):
            self.restart()
        else:
            self.say(i18n.tr_in(language, "Язык сменится при следующем запуске"))

    def restart(self):
        if FROZEN:
            command = [sys.executable]
        else:
            python = Path(sys.executable).with_name("pythonw.exe")
            command = [str(python if python.is_file() else sys.executable), "-B", str(Path(__file__).resolve())]
        environment = {key: value for key, value in os.environ.items() if key != "NETSCOPE_LANG"}
        environment["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
        self.shutdown()
        subprocess.Popen(command, env=environment, close_fds=True)

    def close(self):
        if self.capture_busy:
            self.say(tr("Дождитесь завершения операции захвата"), "warn")
        elif self.capture:
            if messagebox.askyesno(tr("Захват пакетов"), tr("Остановить захват, сохранить файл и закрыть NetScope?"),
                                   parent=self.root):
                self.stop_capture(closing=True)
        elif self.pending_capture:
            etl = self.pending_capture[0]
            if messagebox.askyesno(tr("Захват пакетов"), tr("Закрыть NetScope? Журнал захвата останется в {etl}", etl=etl),
                                   parent=self.root):
                self.shutdown()
        else:
            self.shutdown()

    def shutdown(self):
        self.store_settings()
        self.shutdown_event.set()
        self.stop_route()
        self.closed = True
        with suppress(tk.TclError):
            for pending in self.root.tk.splitlist(self.root.tk.call("after", "info")):
                self.root.after_cancel(pending)
        self.root.destroy()


def enable_dpi_awareness():
    with suppress(AttributeError, OSError):
        ctypes.windll.shcore.SetProcessDpiAwareness(1)


def main():
    enable_dpi_awareness()
    root = tk.Tk()
    app = App(root)
    if "--capture-tab" in sys.argv:
        app.tabs.select(2)
    if "--smoke-test" in sys.argv:
        root.after(1200, root.destroy)
    root.mainloop()


if __name__ == "__main__":
    main()
