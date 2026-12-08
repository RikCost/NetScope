import collections
import ipaddress
import locale
import os
import re
import struct
import subprocess
import time

import psutil

from i18n import tr


SYSTEM = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
NO_WINDOW = subprocess.CREATE_NO_WINDOW


def system_command(program, *args, timeout=30, cancelled=None):
    command = [os.path.join(SYSTEM, program + ".exe"), *map(str, args)]
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          creationflags=NO_WINDOW) as child:
        deadline = time.monotonic() + timeout
        while True:
            if cancelled is not None and cancelled.is_set():
                child.kill()
                child.communicate()
                return ""
            remaining = max(0, deadline - time.monotonic())
            try:
                stdout, stderr = child.communicate(timeout=remaining if cancelled is None else min(0.25, remaining))
                break
            except subprocess.TimeoutExpired as error:
                if time.monotonic() >= deadline:
                    child.kill()
                    child.communicate()
                    raise TimeoutError(tr("{program}: время ожидания истекло.", program=program)) from error
    encoding = "oem" if os.name == "nt" else locale.getpreferredencoding(False)
    message = (stdout + stderr).decode(encoding, errors="replace").strip()
    if child.returncode:
        raise RuntimeError(message or tr("{program}: код {returncode}", program=program, returncode=child.returncode))
    return message


def connections():
    names = {p.pid: p.info["name"] for p in psutil.process_iter(["name"])}
    return [
        ("TCP" if c.type == 1 else "UDP", c.laddr, c.raddr, c.status, c.pid,
         names.get(c.pid) or "—")
        for c in psutil.net_connections(kind="inet") if c.laddr
    ]


def ip(text):
    address = ipaddress.ip_address(text.split("%")[0])
    return str(getattr(address, "ipv4_mapped", None) or address)


class ProcessMap:
    def __init__(self):
        self.owners = collections.defaultdict(set)

    def update(self, rows):
        for protocol, local, remote, state, pid, name in rows:
            if pid is None:
                continue
            endpoint = (protocol, ip(local.ip), local.port)
            if protocol == "UDP":
                self.owners[endpoint].add((pid, name))
            elif remote:
                self.owners[(*endpoint, ip(remote.ip), remote.port)].add((pid, name))

    def lookup(self, protocol, local, port, remote, remote_port):
        if protocol == "TCP":
            found = self.owners.get((protocol, local, port, remote, remote_port))
        elif protocol == "UDP":
            wildcard = "::" if ":" in local else "0.0.0.0"
            found = (self.owners.get((protocol, local, port), set()) |
                     self.owners.get((protocol, wildcard, port), set()))
        else:
            return None
        return next(iter(found)) if found and len(found) == 1 else None


def read_frames(path):
    with open(path, "rb") as stream:
        magic = stream.read(4)
        stream.seek(0)
        formats = {
            b"\xd4\xc3\xb2\xa1": ("<", 1e6), b"\xa1\xb2\xc3\xd4": (">", 1e6),
            b"\x4d\x3c\xb2\xa1": ("<", 1e9), b"\xa1\xb2\x3c\x4d": (">", 1e9),
        }
        if magic in formats:
            endian, scale = formats[magic]
            header = stream.read(24)
            if len(header) != 24:
                raise ValueError(tr("Повреждён заголовок PCAP."))
            link = struct.unpack_from(endian + "I", header, 20)[0] & 0xFFFF
            while header := stream.read(16):
                if len(header) != 16:
                    raise ValueError(tr("Повреждена запись PCAP."))
                seconds, fraction, size, original = struct.unpack(endian + "4I", header)
                if size > 16_777_216:
                    raise ValueError(tr("Слишком большая запись PCAP."))
                payload = stream.read(size)
                if len(payload) != size:
                    raise ValueError(tr("Обрыв записи PCAP."))
                yield seconds + fraction / scale, original, link, payload
            return
        if magic != bytes.fromhex("0a0d0d0a"):
            raise ValueError(tr("Ожидается файл PCAP или PCAPNG."))
        interfaces = []
        endian = "<"
        while header := stream.read(8):
            if len(header) != 8:
                raise ValueError(tr("Обрыв блока PCAPNG."))
            prefix = b""
            if header[:4] == magic:
                prefix = stream.read(4)
                marker = {bytes.fromhex("4d3c2b1a"): "<", bytes.fromhex("1a2b3c4d"): ">"}
                if prefix not in marker:
                    raise ValueError(tr("Повреждена секция PCAPNG."))
                endian = marker[prefix]
                interfaces.clear()
            kind, length = struct.unpack(endian + "II", header)
            if length < 12 + len(prefix) or length % 4 or length > 16_777_216:
                raise ValueError(tr("Неверная длина блока PCAPNG."))
            tail = stream.read(length - 8 - len(prefix))
            if len(tail) != length - 8 - len(prefix) or struct.unpack(endian + "I", tail[-4:])[0] != length:
                raise ValueError(tr("Повреждён блок PCAPNG."))
            body = prefix + tail[:-4]
            if kind == 1 and len(body) >= 8:
                link, snapshot = struct.unpack_from(endian + "H2xI", body)
                scale = 1e6
                time_offset = 0
                offset = 8
                while offset + 4 <= len(body):
                    code, size = struct.unpack_from(endian + "HH", body, offset)
                    offset += 4
                    if not code:
                        break
                    if offset + ((size + 3) & ~3) > len(body):
                        raise ValueError(tr("Повреждены параметры интерфейса PCAPNG."))
                    if code == 9 and size == 1 and offset < len(body):
                        value = body[offset]
                        scale = (2 if value & 128 else 10) ** (value & 127)
                    if code == 14 and size == 8:
                        time_offset = struct.unpack_from(endian + "q", body, offset)[0]
                    offset += (size + 3) & ~3
                interfaces.append((link, snapshot, scale, time_offset))
            elif kind in (2, 6):
                if len(body) < 20:
                    raise ValueError(tr("Неверная запись пакета PCAPNG."))
                layout = "H2x4I" if kind == 2 else "5I"
                interface, high, low, size, original = struct.unpack_from(endian + layout, body)
                if interface >= len(interfaces) or 20 + ((size + 3) & ~3) > len(body):
                    raise ValueError(tr("Неверная запись пакета PCAPNG."))
                link, _, scale, time_offset = interfaces[interface]
                yield ((high << 32) + low) / scale + time_offset, original, link, body[20:20 + size]
            elif kind == 3:
                if not interfaces or len(body) < 4:
                    raise ValueError(tr("Неверная запись пакета PCAPNG."))
                original = struct.unpack_from(endian + "I", body)[0]
                link, snapshot, _, _ = interfaces[0]
                size = min(original, snapshot) if snapshot else original
                if 4 + ((size + 3) & ~3) != len(body):
                    raise ValueError(tr("Неверный размер простого пакета PCAPNG."))
                yield None, original, link, body[4:4 + size]


def packet(link, data):
    offset = 0
    if link == 1 and len(data) >= 14:
        kind = int.from_bytes(data[12:14], "big")
        offset = 14
        while kind in (0x8100, 0x88A8) and len(data) >= offset + 4:
            kind = int.from_bytes(data[offset + 2:offset + 4], "big")
            offset += 4
        if kind == 0x0806:
            return "ARP", "", 0, "", 0, ""
        if kind not in (0x0800, 0x86DD):
            return f"EtherType {kind:04x}", "", 0, "", 0, ""
    elif link in (0, 108):
        offset = 4
    elif link == 113:
        offset = 16
    elif link == 276:
        offset = 20
    elif link not in (101, 228, 229):
        return f"LINKTYPE {link}", "", 0, "", 0, ""
    if len(data) <= offset:
        return "—", "", 0, "", 0, ""
    version = data[offset] >> 4
    noninitial = False
    if version == 4 and len(data) >= offset + 20:
        protocol = data[offset + 9]
        source = str(ipaddress.ip_address(data[offset + 12:offset + 16]))
        target = str(ipaddress.ip_address(data[offset + 16:offset + 20]))
        noninitial = bool(int.from_bytes(data[offset + 6:offset + 8], "big") & 8191)
        header_size = (data[offset] & 15) * 4
        if header_size < 20:
            return "IPv4", source, 0, target, 0, tr("Неверная длина заголовка")
        offset += header_size
    elif version == 6 and len(data) >= offset + 40:
        protocol = data[offset + 6]
        source = str(ipaddress.ip_address(data[offset + 8:offset + 24]))
        target = str(ipaddress.ip_address(data[offset + 24:offset + 40]))
        offset += 40
        while protocol in (0, 43, 44, 51, 60) and offset + 2 <= len(data):
            next_protocol, length = data[offset:offset + 2]
            if protocol == 44:
                if offset + 8 > len(data):
                    return "IPv6", source, 0, target, 0, tr("Усечённый заголовок фрагмента")
                noninitial = bool(int.from_bytes(data[offset + 2:offset + 4], "big") & 0xfff8)
                offset += 8
            else:
                offset += (length + 2) * 4 if protocol == 51 else (length + 1) * 8
            protocol = next_protocol
            if noninitial:
                break
    else:
        return "—", "", 0, "", 0, ""
    name = {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6"}.get(protocol, f"IP {protocol}")
    if noninitial or protocol not in (6, 17) or len(data) < offset + 4:
        return name, source, 0, target, 0, tr("Фрагмент") if noninitial else ""
    sport, dport = struct.unpack_from("!HH", data, offset)
    info = ""
    if protocol == 6 and len(data) >= offset + 14:
        flags = data[offset + 13]
        info = " ".join(label for bit, label in enumerate(("FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR")) if flags & (1 << bit))
    if 53 in (sport, dport):
        info = "DNS · " + info if info else "DNS"
    return name, source, sport, target, dport, info


def inspect_capture(path, owners=None, local_addresses=()):
    rows = []
    totals = collections.defaultdict(lambda: [0, 0])
    count = 0
    for timestamp, length, link, payload in read_frames(path):
        protocol, source, sport, target, dport, info = packet(link, payload)
        count += 1
        if len(rows) < 20_000:
            rows.append((timestamp, length, protocol, source, sport, target, dport, info, payload[:256].hex(" "), link))
        if owners is not None:
            for direction, local, port, remote, remote_port in (
                (1, source, sport, target, dport), (0, target, dport, source, sport),
            ):
                if local in local_addresses:
                    owner = owners.lookup(protocol, local, port, remote, remote_port)
                    totals[owner or (None, tr("Не сопоставлено"))][direction] += length
    return rows, count, sorted(totals.items(), key=lambda item: sum(item[1]), reverse=True)


def route_host(value):
    value = value.strip()
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        pass
    ascii_name = value.encode("idna").decode("ascii")
    if not re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?\.?", ascii_name):
        raise ValueError(tr("Введите имя узла или IP-адрес без URL и порта."))
    return ascii_name
