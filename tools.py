"""Сведения о сетевых адаптерах, DNS-запросы и проверка TCP-портов и TLS."""

import concurrent.futures
import ctypes
from contextlib import suppress
import ipaddress
import os
import random
import socket
import ssl
import struct
import tempfile
import time
from ctypes import wintypes

from i18n import tr
from dissect import DNS_RCODES, PORT_NAMES, Truncated, dns_name


# ── адаптеры (GetAdaptersAddresses) ─────────────────────────────────────────

class SOCKET_ADDRESS(ctypes.Structure):
    _fields_ = [("lpSockaddr", ctypes.c_void_p), ("iSockaddrLength", ctypes.c_int)]


class ADDRESS_ENTRY(ctypes.Structure):
    """Общее начало списков адресов DNS-серверов и шлюзов."""
    _fields_ = [("Length", wintypes.ULONG), ("Flags", wintypes.DWORD), ("Next", ctypes.c_void_p),
                ("Address", SOCKET_ADDRESS)]


class UNICAST_ENTRY(ctypes.Structure):
    _fields_ = [("Length", wintypes.ULONG), ("Flags", wintypes.DWORD), ("Next", ctypes.c_void_p),
                ("Address", SOCKET_ADDRESS), ("PrefixOrigin", ctypes.c_int), ("SuffixOrigin", ctypes.c_int),
                ("DadState", ctypes.c_int), ("ValidLifetime", wintypes.ULONG),
                ("PreferredLifetime", wintypes.ULONG), ("LeaseLifetime", wintypes.ULONG),
                ("OnLinkPrefixLength", ctypes.c_uint8)]


class ADAPTER(ctypes.Structure):
    _fields_ = [
        ("Length", wintypes.ULONG), ("IfIndex", wintypes.ULONG), ("Next", ctypes.c_void_p),
        ("AdapterName", ctypes.c_char_p), ("FirstUnicastAddress", ctypes.c_void_p),
        ("FirstAnycastAddress", ctypes.c_void_p), ("FirstMulticastAddress", ctypes.c_void_p),
        ("FirstDnsServerAddress", ctypes.c_void_p), ("DnsSuffix", ctypes.c_wchar_p),
        ("Description", ctypes.c_wchar_p), ("FriendlyName", ctypes.c_wchar_p),
        ("PhysicalAddress", ctypes.c_ubyte * 8), ("PhysicalAddressLength", wintypes.ULONG),
        ("Flags", wintypes.ULONG), ("Mtu", wintypes.ULONG), ("IfType", wintypes.ULONG),
        ("OperStatus", ctypes.c_int), ("Ipv6IfIndex", wintypes.ULONG), ("ZoneIndices", wintypes.ULONG * 16),
        ("FirstPrefix", ctypes.c_void_p), ("TransmitLinkSpeed", ctypes.c_uint64),
        ("ReceiveLinkSpeed", ctypes.c_uint64), ("FirstWinsServerAddress", ctypes.c_void_p),
        ("FirstGatewayAddress", ctypes.c_void_p), ("Ipv4Metric", wintypes.ULONG), ("Ipv6Metric", wintypes.ULONG),
        ("Luid", ctypes.c_uint64), ("Dhcpv4Server", SOCKET_ADDRESS), ("CompartmentId", wintypes.ULONG),
        ("NetworkGuid", ctypes.c_ubyte * 16), ("ConnectionType", ctypes.c_int), ("TunnelType", ctypes.c_int),
        ("Dhcpv6Server", SOCKET_ADDRESS), ("Dhcpv6ClientDuid", ctypes.c_ubyte * 130),
        ("Dhcpv6ClientDuidLength", wintypes.ULONG), ("Dhcpv6Iaid", wintypes.ULONG),
        ("FirstDnsSuffix", ctypes.c_void_p),
    ]


IF_TYPES = {6: "Ethernet", 71: "Wi-Fi", 24: "Loopback", 131: tr("Туннель"), 23: "PPP", 243: tr("Мобильная"),
            244: tr("Мобильная"), 53: tr("Виртуальный"), 37: "ATM"}
OPER_STATUS = {1: tr("подключён"), 2: tr("отключён"), 3: tr("тестирование"), 4: tr("неизвестно"), 5: tr("ожидание"),
               6: tr("отсутствует"), 7: tr("нет связи")}
GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST, GAA_FLAG_INCLUDE_GATEWAYS = 0x2, 0x4, 0x80
IP_ADAPTER_DHCP_ENABLED = 0x4
UNKNOWN_SPEED = 2 ** 64 - 1


def sockaddr_text(address):
    if not address.lpSockaddr or address.iSockaddrLength < 8:
        return None
    raw = ctypes.string_at(address.lpSockaddr, address.iSockaddrLength)
    family = int.from_bytes(raw[:2], "little")
    if family == socket.AF_INET:
        return str(ipaddress.IPv4Address(raw[4:8]))
    if family == socket.AF_INET6 and len(raw) >= 24:
        return str(ipaddress.IPv6Address(raw[8:24]))
    return None


def address_list(pointer, kind=ADDRESS_ENTRY):
    items = []
    while pointer:
        entry = ctypes.cast(pointer, ctypes.POINTER(kind)).contents
        text = sockaddr_text(entry.Address)
        if text:
            items.append((text, entry.OnLinkPrefixLength) if kind is UNICAST_ENTRY else text)
        pointer = entry.Next
    return items


def prefix_mask(prefix):
    return str(ipaddress.IPv4Network(f"0.0.0.0/{prefix}").netmask) if 0 <= prefix <= 32 else "?"


def adapters():
    """Список адаптеров: имя, состояние, адреса, шлюзы, DNS-серверы, MAC, скорость и др."""
    get = ctypes.windll.iphlpapi.GetAdaptersAddresses
    get.argtypes = [wintypes.ULONG, wintypes.ULONG, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(wintypes.ULONG)]
    get.restype = wintypes.ULONG
    size = wintypes.ULONG(32_768)
    flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_INCLUDE_GATEWAYS
    for _ in range(4):
        buffer = ctypes.create_string_buffer(size.value)
        result = get(socket.AF_UNSPEC, flags, None, buffer, ctypes.byref(size))
        if result == 0:
            break
        if result != 111:  # ERROR_BUFFER_OVERFLOW
            raise OSError(result, tr("GetAdaptersAddresses: код {result}", result=result))
    else:
        raise OSError(tr("GetAdaptersAddresses: не удалось выделить буфер"))
    items = []
    pointer = ctypes.addressof(buffer)
    while pointer:
        adapter = ctypes.cast(pointer, ctypes.POINTER(ADAPTER)).contents
        addresses = address_list(adapter.FirstUnicastAddress, UNICAST_ENTRY)
        speed = adapter.ReceiveLinkSpeed
        items.append({
            "name": adapter.FriendlyName or "",
            "description": adapter.Description or "",
            "index": adapter.IfIndex,
            "up": adapter.OperStatus == 1,
            "status": OPER_STATUS.get(adapter.OperStatus, str(adapter.OperStatus)),
            "type": IF_TYPES.get(adapter.IfType, tr("тип {IfType}", IfType=adapter.IfType)),
            "loopback": adapter.IfType == 24,
            "mac": "-".join(f"{byte:02X}" for byte in adapter.PhysicalAddress[:adapter.PhysicalAddressLength]),
            "mtu": adapter.Mtu if adapter.Mtu != 0xFFFFFFFF else None,
            "speed": speed if speed not in (0, UNKNOWN_SPEED) else None,
            "tx_speed": adapter.TransmitLinkSpeed if adapter.TransmitLinkSpeed not in (0, UNKNOWN_SPEED) else None,
            "ipv4": [(addr, prefix) for addr, prefix in addresses if ":" not in addr],
            "ipv6": [(addr, prefix) for addr, prefix in addresses if ":" in addr],
            "gateways": address_list(adapter.FirstGatewayAddress),
            "dns": address_list(adapter.FirstDnsServerAddress),
            "dns_suffix": adapter.DnsSuffix or "",
            "dhcp": bool(adapter.Flags & IP_ADAPTER_DHCP_ENABLED),
            "dhcp_server": sockaddr_text(adapter.Dhcpv4Server),
            "metric": adapter.Ipv4Metric,
        })
        pointer = adapter.Next
    return items


def format_speed(bits):
    if not bits:
        return "—"
    for unit, size in ((tr("Гбит/с"), 1e9), (tr("Мбит/с"), 1e6), (tr("Кбит/с"), 1e3)):
        if bits >= size:
            value = bits / size
            return f"{value:.0f} {unit}" if value >= 10 or value == int(value) else f"{value:.1f} {unit}"
    return tr("{bits} бит/с", bits=bits)


def primary_adapter(items):
    """Подключённый адаптер со шлюзом и наименьшей метрикой — через него идёт трафик по умолчанию."""
    candidates = [item for item in items if item["up"] and item["gateways"] and not item["loopback"]]
    return min(candidates, key=lambda item: item["metric"] or 0, default=None)


def system_dns_servers(items=None):
    items = adapters() if items is None else items
    primary = primary_adapter(items)
    ordered = ([primary] if primary else []) + [item for item in items if item is not primary and item["up"]]
    servers = []
    for item in ordered:
        for server in item["dns"]:
            if server not in servers and not server.lower().startswith("fec0:"):
                servers.append(server)
    return servers


# ── DNS ─────────────────────────────────────────────────────────────────────

QTYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28, "SRV": 33,
          "HTTPS": 65, "CAA": 257}
QTYPE_NAMES = {value: key for key, value in QTYPES.items()}
QTYPE_NAMES.update({41: "OPT", 46: "RRSIG", 64: "SVCB"})
BASIC_TYPES = ("A", "AAAA", "CNAME", "MX", "TXT", "NS")
PUBLIC_DNS = (("1.1.1.1", "Cloudflare"), ("8.8.8.8", "Google"), ("9.9.9.9", "Quad9"), ("77.88.8.8", tr("Яндекс")))


def encode_name(name):
    name = name.strip().rstrip(".")
    if not name:
        return b"\0"
    encoded = b""
    for label in name.split("."):
        raw = label.encode("idna") if any(ord(char) > 127 for char in label) else label.encode("ascii")
        if not 0 < len(raw) < 64:
            raise ValueError(tr("Неверная часть имени: «{label}»", label=label))
        encoded += bytes([len(raw)]) + raw
    if len(encoded) > 254:
        raise ValueError(tr("Слишком длинное имя"))
    return encoded + b"\0"


def reverse_name(address):
    return ipaddress.ip_address(address).reverse_pointer


def build_query(name, qtype, ident):
    header = struct.pack("!6H", ident, 0x0100, 1, 0, 0, 1)
    question = encode_name(name) + struct.pack("!HH", qtype, 1)
    opt = b"\0" + struct.pack("!HHIH", 41, 1232, 0, 0)
    return header + question + opt


def record_value(data, offset, size, rtype):
    raw = data[offset:offset + size]
    if rtype == 1 and size == 4:
        return str(ipaddress.IPv4Address(raw))
    if rtype == 28 and size == 16:
        return str(ipaddress.IPv6Address(raw))
    if rtype in (2, 5, 12):
        return dns_name(data, offset, 0)[0]
    if rtype == 15 and size >= 3:
        return f"{int.from_bytes(raw[:2], 'big')} {dns_name(data, offset + 2, 0)[0]}"
    if rtype == 16:
        parts, position = [], 0
        while position < len(raw):
            length = raw[position]
            parts.append(raw[position + 1:position + 1 + length].decode("utf-8", errors="replace"))
            position += 1 + length
        return " ".join(f'"{part}"' for part in parts)
    if rtype == 6:
        mname, position = dns_name(data, offset, 0)
        rname, position = dns_name(data, position, 0)
        serial, refresh, retry, expire, minimum = struct.unpack_from("!5I", data, position)
        return (tr("{mname} {rname} серийный {serial}, обновление {refresh}, повтор {retry}, истечение {expire}, мин. TTL {minimum}", mname=mname, rname=rname, serial=serial, refresh=refresh, retry=retry, expire=expire, minimum=minimum))
    if rtype == 33 and size >= 7:
        priority, weight, port = struct.unpack_from("!3H", raw)
        return tr("приоритет {priority}, вес {weight}, порт {port}, {0}", dns_name(data, offset + 6, 0)[0], priority=priority, weight=weight, port=port)
    if rtype == 257 and size >= 2:
        flags, tag_length = raw[0], raw[1]
        tag = raw[2:2 + tag_length].decode("ascii", errors="replace")
        return f'{flags} {tag} "{raw[2 + tag_length:].decode("utf-8", errors="replace")}"'
    if rtype in (64, 65) and size >= 3:
        priority = int.from_bytes(raw[:2], "big")
        target, position = dns_name(data, offset + 2, 0)
        return tr("приоритет {priority}, {0}, параметры {1} байт", target or '.', offset + size - position, priority=priority)
    return tr("{size} байт: {0}", raw[:32].hex(' '), size=size) + ("…" if size > 32 else "")


def parse_response(data, ident=None):
    if len(data) < 12:
        raise ValueError(tr("Слишком короткий ответ DNS"))
    rid, flags, qd, an, ns, ar = struct.unpack_from("!6H", data)
    if ident is not None and rid != ident:
        raise ValueError(tr("Ответ не соответствует запросу"))
    offset = 12
    for _ in range(qd):
        _, offset = dns_name(data, offset, 0)
        offset += 4
    sections = []
    for section, count in ((tr("Ответ"), an), (tr("Полномочия"), ns), (tr("Дополнительно"), ar)):
        for _ in range(count):
            name, offset = dns_name(data, offset, 0)
            rtype, _, ttl, size = struct.unpack_from("!HHIH", data, offset)
            offset += 10
            if offset + size > len(data):
                raise Truncated
            if rtype != 41:
                sections.append((section, name, QTYPE_NAMES.get(rtype, str(rtype)), ttl,
                                 record_value(data, offset, size, rtype)))
            offset += size
    return {
        "rcode": flags & 15, "rcode_text": DNS_RCODES.get(flags & 15, str(flags & 15)),
        "authoritative": bool(flags & 0x0400), "truncated": bool(flags & 0x0200),
        "recursion": bool(flags & 0x0080), "records": sections,
    }


def dns_query(server, name, qtype, timeout=3.0):
    """Запрос к DNS-серверу по UDP; при усечённом ответе повторяет по TCP."""
    qtype = QTYPES[qtype] if isinstance(qtype, str) else qtype
    family = socket.AF_INET6 if ":" in server else socket.AF_INET
    ident = random.randrange(65536)
    query = build_query(name, qtype, ident)
    start = time.perf_counter()
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(query, (server, 53))
        deadline = start + timeout
        while True:
            sock.settimeout(max(0.05, deadline - time.perf_counter()))
            try:
                data, _ = sock.recvfrom(65535)
            except socket.timeout:
                raise TimeoutError(tr("{server} не ответил за {timeout:g} с", server=server, timeout=timeout)) from None
            if len(data) >= 2 and int.from_bytes(data[:2], "big") == ident:
                break
    via = "UDP"
    if len(data) >= 4 and data[2] & 0x02:
        with socket.create_connection((server, 53), timeout=timeout) as sock:
            sock.sendall(len(query).to_bytes(2, "big") + query)
            length = int.from_bytes(read_exact(sock, 2), "big")
            data = read_exact(sock, length)
        via = "TCP"
    result = parse_response(data, ident)
    result["time"] = (time.perf_counter() - start) * 1000
    result["via"] = via
    return result


def read_exact(sock, size):
    chunks = b""
    while len(chunks) < size:
        chunk = sock.recv(size - len(chunks))
        if not chunk:
            raise ConnectionError(tr("Сервер закрыл соединение"))
        chunks += chunk
    return chunks


def dns_lookup(servers, name, types, timeout=3.0):
    """Параллельно выполняет запросы (сервер × тип). Возвращает список (сервер, тип, результат или исключение)."""
    jobs = [(server, qtype) for server in servers for qtype in types]
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(16, len(jobs) or 1)) as pool:
        futures = {pool.submit(dns_query, server, name, qtype, timeout): (server, qtype) for server, qtype in jobs}
        results = {}
        for future in concurrent.futures.as_completed(futures):
            try:
                results[futures[future]] = future.result()
            except Exception as error:
                results[futures[future]] = error
    return [(server, qtype, results[(server, qtype)]) for server, qtype in jobs]


# ── порты и TLS ─────────────────────────────────────────────────────────────

PORT_PRESETS = {
    "web": (80, 443, 8080, 8443),
    "mail": (25, 110, 143, 465, 587, 993, 995),
    "common": (21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 465, 587, 993, 995, 1433, 3306,
               3389, 5432, 5900, 8080, 8443),
}
TLS_PORTS = {443, 465, 636, 853, 993, 995, 5061, 8443, 9443}
MAX_PORTS = 256


def parse_port_list(text):
    ports = []
    for part in text.replace(";", ",").replace(" ", ",").split(","):
        part = part.strip().casefold()
        if not part:
            continue
        if part in PORT_PRESETS:
            ports.extend(PORT_PRESETS[part])
            continue
        try:
            if "-" in part:
                low, high = map(int, part.split("-", 1))
            else:
                low = high = int(part)
        except ValueError:
            raise ValueError(tr("Неверный порт «{part}». Пример: 80,443,8000-8010 или web", part=part)) from None
        if not 1 <= low <= high <= 65535:
            raise ValueError(tr("Порт вне диапазона 1–65535: «{part}»", part=part))
        if high - low >= MAX_PORTS:
            raise ValueError(tr("Слишком широкий диапазон «{part}»: не больше {MAX_PORTS} портов за раз", part=part, MAX_PORTS=MAX_PORTS))
        ports.extend(range(low, high + 1))
    unique = list(dict.fromkeys(ports))
    if not unique:
        raise ValueError(tr("Укажите порт, например 443"))
    if len(unique) > MAX_PORTS:
        raise ValueError(tr("Не больше {MAX_PORTS} портов за одну проверку", MAX_PORTS=MAX_PORTS))
    return unique


def resolve_host(host):
    host = host.strip()
    if not host:
        raise ValueError(tr("Укажите узел или IP-адрес"))
    try:
        return str(ipaddress.ip_address(host.strip("[]")))
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as error:
        raise ValueError(tr("Не удалось найти узел «{host}»: {0}", error.strerror or error, host=host)) from None
    addresses = [info[4][0] for info in infos]
    return next((addr for addr in addresses if ":" not in addr), addresses[0])


def check_port(address, port, timeout):
    start = time.perf_counter()
    try:
        with socket.create_connection((address, port), timeout=timeout):
            return "open", (time.perf_counter() - start) * 1000, ""
    except ConnectionRefusedError:
        return "closed", (time.perf_counter() - start) * 1000, ""
    except (socket.timeout, TimeoutError):
        return "timeout", None, ""
    except OSError as error:
        return "error", None, error.strerror or str(error)


def decode_der(der):
    """Разбирает сертификат без проверки цепочки (через встроенный в CPython декодер)."""
    pem = ssl.DER_cert_to_PEM_cert(der)
    fd, path = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(fd, "w") as file:
            file.write(pem)
        return ssl._ssl._test_decode_cert(path)  # noqa: SLF001 — публичного API нет
    except (AttributeError, ssl.SSLError, ValueError):
        return {}
    finally:
        with suppress(OSError):
            os.unlink(path)


def tls_info(host, address, port, timeout):
    try:
        ipaddress.ip_address(host.strip("[]"))
        sni = None
    except ValueError:
        sni = host.strip()
    info = {"verified": False, "error": ""}
    try:
        context = ssl.create_default_context()
        if sni is None:
            context.check_hostname = False
        with socket.create_connection((address, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=sni) as conn:
                info.update(verified=sni is not None, version=conn.version(), cipher=conn.cipher()[0],
                            cert=conn.getpeercert())
                if sni is None:
                    info["error"] = tr("Имя узла не задано (указан IP) — совпадение имени не проверялось")
                return info
    except ssl.SSLCertVerificationError as error:
        info["error"] = error.verify_message or str(error)
        info["tls"] = True
    except (ssl.SSLError, OSError) as error:
        info["error"] = str(error)
        if not isinstance(error, ssl.SSLError):
            return info
    for _ in range(2):
        try:
            context = ssl._create_unverified_context()  # noqa: SLF001 — нужен сертификат даже при ошибке проверки
            with socket.create_connection((address, port), timeout=timeout) as raw:
                with context.wrap_socket(raw, server_hostname=sni) as conn:
                    info.update(version=conn.version(), cipher=conn.cipher()[0],
                                cert=decode_der(conn.getpeercert(binary_form=True)))
                    info.pop("handshake_error", None)
                    return info
        except (ssl.SSLError, OSError) as error:
            info["handshake_error"] = str(error)
            if isinstance(error, ssl.SSLError) and "timed out" not in str(error):
                break
    return info


def cert_name(parts):
    names = {}
    for item in parts or ():
        for key, value in item:
            names.setdefault(key, value)
    return names.get("commonName") or names.get("organizationName") or "—"


def describe_cert(info):
    """Краткая сводка и подробные строки по результату tls_info."""
    cert = info.get("cert") or {}
    if not info.get("version"):
        if info.get("tls"):
            return "TLS · ✗", [tr("Проверка сертификата: ✗ {0}", info['error']),
                               tr("Подробности сертификата получить не удалось: {0}", info.get('handshake_error', '—'))]
        problem = info.get("handshake_error") or info.get("error") or tr("нет данных")
        if "timed out" in problem or "timeout" in problem.casefold():
            return tr("TLS: нет ответа"), [tr("TLS-рукопожатие: сервер не ответил вовремя — попробуйте увеличить ожидание или повторить проверку.")]
        return tr("не TLS"), [tr("TLS-рукопожатие не удалось: {problem}", problem=problem)]
    lines = [tr("Протокол: {0}, шифр: {1}", info['version'], info.get('cipher', '?'))]
    lines.append(tr("Проверка сертификата: ✓ доверенный, имя совпадает") if info["verified"] and not info["error"]
                 else tr("Проверка сертификата: ✗ {0}", info['error']))
    days = None
    if cert:
        lines.append(tr("Владелец: {0}", cert_name(cert.get('subject'))))
        lines.append(tr("Издатель: {0}", cert_name(cert.get('issuer'))))
        names = [value for kind, value in cert.get("subjectAltName", ()) if kind in ("DNS", "IP Address")]
        if names:
            lines.append(tr("Имена (SAN): ") + ", ".join(names[:12]) + (tr(" и ещё {0}", len(names) - 12) if len(names) > 12 else ""))
        with suppress(KeyError, ValueError):
            start = ssl.cert_time_to_seconds(cert["notBefore"])
            end = ssl.cert_time_to_seconds(cert["notAfter"])
            days = int((end - time.time()) // 86400)
            lines.append(tr("Действует: {0} — {1} ", time.strftime('%d.%m.%Y', time.localtime(start)), time.strftime('%d.%m.%Y', time.localtime(end)))
                         + (tr("(осталось {days} дн.)", days=days) if days >= 0 else tr("(истёк {0} дн. назад)", -days)))
        if cert.get("serialNumber"):
            lines.append(tr("Серийный номер: {0}", cert['serialNumber']))
    summary = info["version"]
    if days is not None:
        summary += tr(" · {days} дн.", days=days) if days >= 0 else tr(" · истёк")
    if not (info["verified"] and not info["error"]):
        summary += " · ✗"
    return summary, lines


def service_name(port):
    return PORT_NAMES.get(port, "")
