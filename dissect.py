"""Разбор полей пакета для дерева сведений и фильтр-выражения для списка пакетов."""

import ipaddress
import re
import struct

from i18n import tr


PORT_NAMES = {
    20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP",
    80: "HTTP", 110: "POP3", 123: "NTP", 137: "NetBIOS", 138: "NetBIOS", 139: "NetBIOS", 143: "IMAP",
    161: "SNMP", 389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 514: "Syslog", 587: "SMTP",
    636: "LDAPS", 853: "DNS over TLS", 993: "IMAPS", 995: "POP3S", 1900: "SSDP", 3389: "RDP",
    5353: "mDNS", 5355: "LLMNR", 8080: "HTTP", 8443: "HTTPS",
}
ETHER_TYPES = {0x0800: "IPv4", 0x0806: "ARP", 0x86DD: "IPv6", 0x8100: "VLAN", 0x88A8: "VLAN (QinQ)"}
IP_PROTOCOLS = {1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 41: "IPv6", 47: "GRE", 50: "ESP", 51: "AH", 58: "ICMPv6"}
ICMP_TYPES = {0: tr("Эхо-ответ"), 3: tr("Узел недоступен"), 5: tr("Перенаправление"), 8: tr("Эхо-запрос"), 11: tr("Время жизни истекло")}
ICMP6_TYPES = {1: tr("Узел недоступен"), 2: tr("Пакет слишком велик"), 3: tr("Время жизни истекло"), 128: tr("Эхо-запрос"),
               129: tr("Эхо-ответ"), 133: tr("Запрос маршрутизатора"), 134: tr("Объявление маршрутизатора"),
               135: tr("Запрос соседа"), 136: tr("Объявление соседа"), 143: tr("Отчёт MLDv2")}
DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA",
             33: "SRV", 64: "SVCB", 65: "HTTPS", 255: "ANY"}
DNS_RCODES = {0: tr("нет ошибки"), 1: tr("ошибка формата"), 2: tr("сбой сервера"), 3: tr("имя не существует"),
              4: tr("не поддерживается"), 5: tr("отказано")}
TCP_FLAGS = ("FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR")


class Truncated(Exception):
    pass


def node(text, offset=None, length=0, children=None):
    return {"text": text, "range": (offset, length) if offset is not None else None, "children": children if children is not None else []}


def need(data, end):
    if len(data) < end:
        raise Truncated


def mac(raw):
    return ":".join(f"{byte:02x}" for byte in raw)


def port_text(port):
    name = PORT_NAMES.get(port)
    return f"{port} ({name})" if name else str(port)


def dissect(link, data):
    """Возвращает список узлов дерева: {"text", "range": (смещение, длина) | None, "children"}."""
    tree = [node(tr("Кадр: сохранено {0} байт", len(data)), 0, len(data))]
    try:
        dissect_link(link, data, tree)
    except Truncated:
        tree.append(node(tr("… данные обрезаны: сохранена только часть пакета")))
    except (struct.error, ValueError, IndexError) as error:
        tree.append(node(tr("… не удалось разобрать: {error}", error=error)))
    return tree


def dissect_link(link, data, tree):
    if link == 1:
        need(data, 14)
        kind = int.from_bytes(data[12:14], "big")
        fields = [node(tr("Получатель: {0}", mac(data[0:6])), 0, 6), node(tr("Отправитель: {0}", mac(data[6:12])), 6, 6)]
        offset = 14
        while kind in (0x8100, 0x88A8):
            need(data, offset + 4)
            tci = int.from_bytes(data[offset:offset + 2], "big")
            fields.append(node(tr("VLAN {0}, приоритет {1}", tci & 4095, tci >> 13), offset - 2, 6))
            kind = int.from_bytes(data[offset + 2:offset + 4], "big")
            offset += 4
        fields.append(node(tr("Тип: 0x{kind:04x} ({0})", ETHER_TYPES.get(kind, tr("неизвестно")), kind=kind), offset - 2, 2))
        tree.append(node(f"Ethernet II, {mac(data[6:12])} → {mac(data[0:6])}", 0, offset, fields))
        if kind == 0x0806:
            return dissect_arp(data, offset, tree)
        if kind not in (0x0800, 0x86DD):
            return None
    elif link in (0, 108):
        offset = 4
        tree.append(node("Loopback (BSD)", 0, 4))
    elif link == 113:
        offset = 16
        tree.append(node("Linux cooked capture", 0, 16))
    elif link == 276:
        offset = 20
        tree.append(node("Linux cooked capture v2", 0, 20))
    elif link in (101, 228, 229):
        offset = 0
    else:
        tree.append(node(tr("Канальный уровень LINKTYPE {link} не поддерживается", link=link)))
        return None
    need(data, offset + 1)
    version = data[offset] >> 4
    if version == 4:
        return dissect_ipv4(data, offset, tree)
    if version == 6:
        return dissect_ipv6(data, offset, tree)
    tree.append(node(tr("Неизвестная версия IP: {version}", version=version), offset, 1))
    return None


def dissect_arp(data, offset, tree):
    need(data, offset + 8)
    hlen, plen = data[offset + 4], data[offset + 5]
    op = int.from_bytes(data[offset + 6:offset + 8], "big")
    title = {1: tr("запрос"), 2: tr("ответ")}.get(op, str(op))
    fields = [node(tr("Операция: {title}", title=title), offset + 6, 2)]
    if hlen == 6 and plen == 4:
        need(data, offset + 28)
        sender_mac, sender_ip = data[offset + 8:offset + 14], data[offset + 14:offset + 18]
        target_mac, target_ip = data[offset + 18:offset + 24], data[offset + 24:offset + 28]
        fields += [
            node(tr("MAC отправителя: {0}", mac(sender_mac)), offset + 8, 6),
            node(tr("IP отправителя: {0}", ipaddress.ip_address(sender_ip)), offset + 14, 4),
            node(tr("MAC получателя: {0}", mac(target_mac)), offset + 18, 6),
            node(tr("IP получателя: {0}", ipaddress.ip_address(target_ip)), offset + 24, 4),
        ]
        summary = (tr("Кто имеет {0}? Сообщить {1}", ipaddress.ip_address(target_ip), ipaddress.ip_address(sender_ip))
                   if op == 1 else tr("{0} находится по адресу {1}", ipaddress.ip_address(sender_ip), mac(sender_mac)))
        title = f"{title}: {summary}"
    tree.append(node(f"ARP, {title}", offset, 8 + 2 * (hlen + plen), fields))


def dissect_ipv4(data, offset, tree):
    need(data, offset + 20)
    ihl = (data[offset] & 15) * 4
    total = int.from_bytes(data[offset + 2:offset + 4], "big")
    ident = int.from_bytes(data[offset + 4:offset + 6], "big")
    flags_frag = int.from_bytes(data[offset + 6:offset + 8], "big")
    ttl, protocol = data[offset + 8], data[offset + 9]
    source = ipaddress.ip_address(data[offset + 12:offset + 16])
    target = ipaddress.ip_address(data[offset + 16:offset + 20])
    flags = [name for bit, name in ((0x4000, tr("DF — не фрагментировать")), (0x2000, tr("MF — есть ещё фрагменты")))
             if flags_frag & bit]
    fragment = (flags_frag & 0x1FFF) * 8
    fields = [
        node(tr("Версия: 4, длина заголовка: {ihl} байт", ihl=ihl), offset, 1),
        node(f"DSCP {data[offset + 1] >> 2}, ECN {data[offset + 1] & 3}", offset + 1, 1),
        node(tr("Общая длина: {total}", total=total), offset + 2, 2),
        node(tr("Идентификатор: 0x{ident:04x} ({ident})", ident=ident), offset + 4, 2),
        node(tr("Флаги: ") + (", ".join(flags) if flags else tr("нет")), offset + 6, 2),
        node(tr("Смещение фрагмента: {fragment}", fragment=fragment), offset + 6, 2),
        node(tr("Время жизни (TTL): {ttl}", ttl=ttl), offset + 8, 1),
        node(tr("Протокол: {protocol} ({0})", IP_PROTOCOLS.get(protocol, tr("другой")), protocol=protocol), offset + 9, 1),
        node(tr("Контрольная сумма: 0x{0:04x}", int.from_bytes(data[offset + 10:offset + 12], 'big')), offset + 10, 2),
        node(tr("Источник: {source}", source=source), offset + 12, 4),
        node(tr("Назначение: {target}", target=target), offset + 16, 4),
    ]
    if ihl > 20:
        fields.append(node(tr("Параметры: {0} байт", ihl - 20), offset + 20, ihl - 20))
    tree.append(node(f"IPv4, {source} → {target}", offset, ihl, fields))
    if ihl < 20:
        return None
    end = min(len(data), offset + total) if total >= ihl else len(data)
    if fragment:
        tree.append(node(tr("Фрагмент IP: данные со смещения {fragment}", fragment=fragment), offset + ihl, end - offset - ihl))
        return None
    return dissect_transport(protocol, data, offset + ihl, end, tree)


def dissect_ipv6(data, offset, tree):
    need(data, offset + 40)
    first = int.from_bytes(data[offset:offset + 4], "big")
    payload = int.from_bytes(data[offset + 4:offset + 6], "big")
    next_header, hop_limit = data[offset + 6], data[offset + 7]
    source = ipaddress.ip_address(data[offset + 8:offset + 24])
    target = ipaddress.ip_address(data[offset + 24:offset + 40])
    fields = [
        node(tr("Версия: 6"), offset, 1),
        node(tr("Класс трафика: 0x{0:02x}, метка потока: 0x{1:05x}", first >> 20 & 255, first & 1048575), offset, 4),
        node(tr("Длина данных: {payload}", payload=payload), offset + 4, 2),
        node(tr("Следующий заголовок: {next_header} ({0})", IP_PROTOCOLS.get(next_header, tr("расширение")), next_header=next_header), offset + 6, 1),
        node(tr("Лимит переходов: {hop_limit}", hop_limit=hop_limit), offset + 7, 1),
        node(tr("Источник: {source}", source=source), offset + 8, 16),
        node(tr("Назначение: {target}", target=target), offset + 24, 16),
    ]
    tree.append(node(f"IPv6, {source} → {target}", offset, 40, fields))
    end = min(len(data), offset + 40 + payload) if payload else len(data)
    offset += 40
    names = {0: "Hop-by-Hop", 43: tr("Маршрутизация"), 44: tr("Фрагмент"), 51: "AH", 60: tr("Параметры получателя")}
    while next_header in names:
        need(data, offset + 2)
        following, length = data[offset], data[offset + 1]
        size = 8 if next_header == 44 else (length + 2) * 4 if next_header == 51 else (length + 1) * 8
        tree.append(node(tr("Заголовок расширения IPv6: {0}", names[next_header]), offset, size))
        if next_header == 44:
            need(data, offset + 4)
            if int.from_bytes(data[offset + 2:offset + 4], "big") & 0xFFF8:
                tree.append(node(tr("Фрагмент IPv6 (не первый)"), offset + 8, end - offset - 8))
                return None
        next_header = following
        offset += size
    return dissect_transport(next_header, data, offset, end, tree)


def dissect_transport(protocol, data, offset, end, tree):
    if protocol == 6:
        return dissect_tcp(data, offset, end, tree)
    if protocol == 17:
        return dissect_udp(data, offset, end, tree)
    if protocol in (1, 58):
        return dissect_icmp(protocol, data, offset, end, tree)
    if end > offset:
        tree.append(node(tr("Данные протокола {0}: {1} байт", IP_PROTOCOLS.get(protocol, protocol), end - offset),
                         offset, end - offset))
    return None


def dissect_tcp(data, offset, end, tree):
    need(data, offset + 20)
    sport, dport, seq, ack = struct.unpack_from("!HHII", data, offset)
    header = (data[offset + 12] >> 4) * 4
    flags = data[offset + 13]
    window, checksum, urgent = struct.unpack_from("!HHH", data, offset + 14)
    names = [name for bit, name in enumerate(TCP_FLAGS) if flags & (1 << bit)]
    fields = [
        node(tr("Порт источника: {0}", port_text(sport)), offset, 2),
        node(tr("Порт назначения: {0}", port_text(dport)), offset + 2, 2),
        node(tr("Номер последовательности: {seq}", seq=seq), offset + 4, 4),
        node(tr("Номер подтверждения: {ack}", ack=ack) if flags & 16 else tr("Номер подтверждения: не используется"), offset + 8, 4),
        node(tr("Длина заголовка: {header} байт", header=header), offset + 12, 1),
        node(tr("Флаги: ") + (" ".join(names) if names else tr("нет")), offset + 13, 1,
             [node(("✓ " if flags & (1 << bit) else "· ") + name, offset + 13, 1) for bit, name in enumerate(TCP_FLAGS)]),
        node(tr("Окно: {window}", window=window), offset + 14, 2),
        node(tr("Контрольная сумма: 0x{checksum:04x}", checksum=checksum), offset + 16, 2),
        node(tr("Указатель срочности: {urgent}", urgent=urgent), offset + 18, 2),
    ]
    if header > 20:
        fields.append(node(tr("Параметры: {0} байт", header - 20), offset + 20, header - 20, tcp_options(data, offset + 20, offset + header)))
    payload = max(0, end - offset - header)
    tree.append(node(tr("TCP, {0} → {1}, [{2}], данных {payload} байт", port_text(sport), port_text(dport), ' '.join(names), payload=payload),
                     offset, header, fields))
    start = offset + header
    if payload and start < len(data):
        stored = min(end, len(data)) - start
        if 53 in (sport, dport) and stored >= 2:
            dissect_dns(data, start + 2, tree, tcp_length=(start, 2))
        elif data[start] == 0x16 and stored >= 6 and data[start + 1] == 3:
            dissect_tls(data, start, tree)
        elif data[start:start + 4] in (b"GET ", b"POST", b"HEAD", b"PUT ", b"HTTP", b"DELE", b"OPTI", b"PATC"):
            line = data[start:min(len(data), end)].split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
            tree.append(node(f"HTTP: {line}", start, len(line)))
        else:
            tree.append(node(tr("Данные: {payload} байт", payload=payload) + (tr(" (сохранено {stored})", stored=stored) if stored < payload else ""),
                             start, stored))


def tcp_options(data, offset, end):
    items = []
    while offset < end and offset < len(data):
        kind = data[offset]
        if kind == 0:
            items.append(node(tr("Конец списка"), offset, 1))
            break
        if kind == 1:
            items.append(node("NOP", offset, 1))
            offset += 1
            continue
        if offset + 1 >= len(data):
            break
        length = data[offset + 1]
        if length < 2:
            break
        value = data[offset + 2:offset + length]
        if kind == 2 and len(value) == 2:
            text = f"MSS: {int.from_bytes(value, 'big')}"
        elif kind == 3 and len(value) == 1:
            text = tr("Масштаб окна: {0} (×{1})", value[0], 1 << value[0])
        elif kind == 4:
            text = tr("SACK разрешён")
        elif kind == 5:
            text = tr("SACK: {0} блок(а)", len(value) // 8)
        elif kind == 8 and len(value) == 8:
            text = tr("Метки времени: {0}, ответ {1}", int.from_bytes(value[:4], 'big'), int.from_bytes(value[4:], 'big'))
        else:
            text = tr("Параметр {kind}, {length} байт", kind=kind, length=length)
        items.append(node(text, offset, length))
        offset += length
    return items


def dissect_udp(data, offset, end, tree):
    need(data, offset + 8)
    sport, dport, length, checksum = struct.unpack_from("!HHHH", data, offset)
    fields = [
        node(tr("Порт источника: {0}", port_text(sport)), offset, 2),
        node(tr("Порт назначения: {0}", port_text(dport)), offset + 2, 2),
        node(tr("Длина: {length}", length=length), offset + 4, 2),
        node(tr("Контрольная сумма: 0x{checksum:04x}", checksum=checksum), offset + 6, 2),
    ]
    tree.append(node(tr("UDP, {0} → {1}, данных {2} байт", port_text(sport), port_text(dport), max(0, length - 8)), offset, 8, fields))
    start = offset + 8
    if start >= len(data):
        return
    if {53, 5353, 5355} & {sport, dport}:
        dissect_dns(data, start, tree)
    else:
        stored = min(end, len(data)) - start
        tree.append(node(tr("Данные: {0} байт", max(0, length - 8)) + (tr(" (сохранено {stored})", stored=stored) if stored < length - 8 else ""),
                         start, stored))


def dissect_icmp(protocol, data, offset, end, tree):
    need(data, offset + 4)
    kind, code = data[offset], data[offset + 1]
    names = ICMP_TYPES if protocol == 1 else ICMP6_TYPES
    title = names.get(kind, tr("тип {kind}", kind=kind))
    fields = [
        node(tr("Тип: {kind} ({title})", kind=kind, title=title), offset, 1),
        node(tr("Код: {code}", code=code), offset + 1, 1),
        node(tr("Контрольная сумма: 0x{0:04x}", int.from_bytes(data[offset + 2:offset + 4], 'big')), offset + 2, 2),
    ]
    if (protocol == 1 and kind in (0, 8)) or (protocol == 58 and kind in (128, 129)):
        need(data, offset + 8)
        ident, seq = struct.unpack_from("!HH", data, offset + 4)
        fields += [node(tr("Идентификатор: {ident}", ident=ident), offset + 4, 2), node(tr("Номер: {seq}", seq=seq), offset + 6, 2)]
        title += tr(", номер {seq}", seq=seq)
    tree.append(node(f"{'ICMP' if protocol == 1 else 'ICMPv6'}, {title}", offset, max(4, end - offset), fields))


def dns_name(data, offset, base):
    labels, jumped, end, hops = [], False, offset, 0
    while True:
        need(data, offset + 1)
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:
            need(data, offset + 2)
            pointer = base + (int.from_bytes(data[offset:offset + 2], "big") & 0x3FFF)
            if not jumped:
                end = offset + 2
            jumped, hops = True, hops + 1
            if hops > 20:
                raise ValueError(tr("зацикленное сжатие имени"))
            offset = pointer
            continue
        need(data, offset + 1 + length)
        labels.append(data[offset + 1:offset + 1 + length].decode("ascii", errors="replace"))
        offset += 1 + length
    return ".".join(labels) or tr("<корень>"), (end if jumped else offset)


def dissect_dns(data, base, tree, tcp_length=None):
    children = []
    if tcp_length:
        children.append(node(tr("Длина сообщения (TCP): {0}", int.from_bytes(data[tcp_length[0]:tcp_length[0] + 2], 'big')),
                             *tcp_length))
    root = node("DNS", base, 12, children)
    tree.append(root)
    need(data, base + 12)
    ident, flags, qd, an, ns, ar = struct.unpack_from("!6H", data, base)
    response = bool(flags & 0x8000)
    flag_names = [name for bit, name in ((0x0400, "AA"), (0x0200, "TC"), (0x0100, "RD"), (0x0080, "RA")) if flags & bit]
    children += [
        node(tr("Идентификатор: 0x{ident:04x}", ident=ident), base, 2),
        node(tr("Флаги: {0}, {1}", tr("ответ") if response else tr("запрос"), ' '.join(flag_names) or '—')
             + (tr(", код: {0}", DNS_RCODES.get(flags & 15, flags & 15)) if response else ""), base + 2, 2),
        node(tr("Вопросов {qd}, ответов {an}, NS {ns}, доп. {ar}", qd=qd, an=an, ns=ns, ar=ar), base + 4, 8),
    ]
    offset = base + 12
    summary = []
    for _ in range(qd):
        start = offset
        name, offset = dns_name(data, offset, base)
        need(data, offset + 4)
        qtype = int.from_bytes(data[offset:offset + 2], "big")
        offset += 4
        children.append(node(tr("Вопрос: {name} {0}", DNS_TYPES.get(qtype, qtype), name=name), start, offset - start))
        summary.append(f"{name} {DNS_TYPES.get(qtype, qtype)}")
    for section, count in ((tr("Ответ"), an), (tr("Сервер имён"), ns), (tr("Доп. запись"), ar)):
        for _ in range(count):
            start = offset
            name, offset = dns_name(data, offset, base)
            need(data, offset + 10)
            rtype, _, ttl, size = struct.unpack_from("!HHIH", data, offset)
            offset += 10
            need(data, offset + size)
            value = dns_value(data, offset, size, rtype, base)
            offset += size
            if rtype == 41:
                children.append(node("EDNS (OPT)", start, offset - start))
                continue
            children.append(node(f"{section}: {name} {DNS_TYPES.get(rtype, rtype)} {value} (TTL {ttl})", start, offset - start))
            if section == tr("Ответ") and rtype in (1, 28, 5):
                summary.append(value)
    root["text"] = f"DNS {tr('ответ') if response else tr('запрос')}: " + ", ".join(summary[:6]) if summary else root["text"]
    root["range"] = (base, offset - base)


def dns_value(data, offset, size, rtype, base):
    raw = data[offset:offset + size]
    if rtype == 1 and size == 4:
        return str(ipaddress.ip_address(raw))
    if rtype == 28 and size == 16:
        return str(ipaddress.ip_address(raw))
    if rtype in (2, 5, 12):
        return dns_name(data, offset, base)[0]
    if rtype == 15 and size > 2:
        return f"{int.from_bytes(raw[:2], 'big')} {dns_name(data, offset + 2, base)[0]}"
    if rtype == 16 and size:
        return '"' + raw[1:1 + raw[0]].decode("utf-8", errors="replace") + '"'
    return tr("{size} байт", size=size)


def dissect_tls(data, start, tree):
    version = {0x0301: "1.0", 0x0302: "1.1", 0x0303: "1.2", 0x0304: "1.3"}.get(
        int.from_bytes(data[start + 1:start + 3], "big"), "?")
    length = int.from_bytes(data[start + 3:start + 5], "big")
    children = [node(tr("Версия записи: TLS {version}", version=version), start + 1, 2), node(tr("Длина записи: {length}", length=length), start + 3, 2)]
    title = tr("TLS, рукопожатие")
    offset = start + 5
    if offset < len(data):
        kind = data[offset]
        name = {1: "ClientHello", 2: "ServerHello", 11: "Certificate", 16: "ClientKeyExchange"}.get(kind, tr("тип {kind}", kind=kind))
        title = f"TLS, {name}"
        children.append(node(tr("Сообщение: {name}", name=name), offset, 1))
        if kind == 1:
            sni = tls_sni(data, offset)
            if sni:
                children.append(node(tr("Имя сервера (SNI): {0}", sni[0]), sni[1], sni[2]))
                title += f", SNI {sni[0]}"
            else:
                children.append(node(tr("Имя сервера (SNI) не найдено — возможно, пакет сохранён не целиком")))
    tree.append(node(title, start, min(len(data) - start, length + 5), children))


def tls_sni(data, offset):
    try:
        position = offset + 4 + 2 + 32
        need(data, position + 1)
        position += 1 + data[position]
        need(data, position + 2)
        position += 2 + int.from_bytes(data[position:position + 2], "big")
        need(data, position + 1)
        position += 1 + data[position]
        need(data, position + 2)
        end = position + 2 + int.from_bytes(data[position:position + 2], "big")
        position += 2
        while position + 4 <= min(end, len(data)):
            kind = int.from_bytes(data[position:position + 2], "big")
            size = int.from_bytes(data[position + 2:position + 4], "big")
            if kind == 0:
                need(data, position + 9)
                name_length = int.from_bytes(data[position + 7:position + 9], "big")
                need(data, position + 9 + name_length)
                return data[position + 9:position + 9 + name_length].decode("ascii", errors="replace"), position + 9, name_length
            position += 4 + size
    except Truncated:
        return None
    return None


# ── фильтр-выражения ────────────────────────────────────────────────────────

class FilterError(ValueError):
    pass


TOKEN = re.compile(r"\s*(&&|\|\||>=|<=|==|!=|[()!<>=]|[^\s()!<>=&|]+)")
PROTOCOLS = {"tcp", "udp", "icmp", "icmp6", "icmpv6", "arp", "dns", "ip", "ip4", "ipv4", "ip6", "ipv6"}
FLAGS = {"syn", "ack", "fin", "rst", "psh", "urg"}
KEYWORDS = PROTOCOLS | FLAGS | {"port", "portrange", "host", "net", "src", "dst", "len", "length", "not",
                                "and", "or"}


def looks_like_filter(text):
    """Похоже ли выражение на фильтр, а не на обычный поиск по тексту."""
    tokens = tokenize(text)
    if not tokens:
        return False
    if any(token in ("&&", "||", "!", "(", ")") for token in tokens):
        return True
    first = tokens[0].casefold()
    return first in KEYWORDS or is_network(first)


def tokenize(text):
    tokens, position = [], 0
    text = text.strip()
    while position < len(text):
        match = TOKEN.match(text, position)
        if not match:
            raise FilterError(tr("Непонятный символ: {0!r}", text[position]))
        tokens.append(match.group(1))
        position = match.end()
    return tokens


def is_network(text):
    try:
        ipaddress.ip_network(text, strict=False)
        return True
    except ValueError:
        return False


def compile_filter(text):
    """Компилирует выражение вида «tcp port 443 and not host 10.0.0.1» в функцию от записи пакета.

    Запись: dict с ключами proto, src, sport, dst, dport, length, info."""
    parser = Parser(tokenize(text))
    if not parser.tokens:
        raise FilterError(tr("Пустое выражение"))
    predicate = parser.parse_or()
    if parser.position < len(parser.tokens):
        raise FilterError(tr("Лишнее в выражении: «{0}»", parser.tokens[parser.position]))
    return predicate


class Parser:
    def __init__(self, tokens):
        self.tokens, self.position = tokens, 0

    def peek(self):
        return self.tokens[self.position].casefold() if self.position < len(self.tokens) else None

    def take(self, expected=None):
        token = self.peek()
        if token is None:
            raise FilterError(tr("Выражение оборвано") + (tr(": ожидается {expected}", expected=expected) if expected else ""))
        self.position += 1
        return self.tokens[self.position - 1]

    def parse_or(self):
        left = self.parse_and()
        while self.peek() in ("or", "||"):
            self.take()
            right = self.parse_and()
            left = (lambda a, b: lambda r: a(r) or b(r))(left, right)
        return left

    def parse_and(self):
        left = self.parse_not()
        while self.peek() is not None and self.peek() not in ("or", "||", ")"):
            if self.peek() in ("and", "&&"):
                self.take()
            right = self.parse_not()
            left = (lambda a, b: lambda r: a(r) and b(r))(left, right)
        return left

    def parse_not(self):
        if self.peek() in ("not", "!"):
            self.take()
            inner = self.parse_not()
            return lambda r: not inner(r)
        if self.peek() == "(":
            self.take()
            inner = self.parse_or()
            if self.peek() != ")":
                raise FilterError(tr("Не хватает закрывающей скобки"))
            self.take()
            return inner
        return self.parse_term()

    def parse_term(self):
        token = self.take(tr("условие")).casefold()
        direction = None
        if token in ("src", "dst"):
            direction = token
            token = self.peek() or ""
            if token in ("port", "portrange", "host", "net", "ip"):
                self.take()
            elif self.peek() is not None and is_network(self.peek()):
                token = "host"
            else:
                raise FilterError(tr("После «{direction}» ожидается port, host или адрес", direction=direction))
        if direction and token == "ip":
            token = "host"
        if token in PROTOCOLS:
            return protocol_test(token)
        if token in FLAGS:
            flag = token.upper()
            return lambda r: r["proto"] == "TCP" and flag in r["info"].split()
        if token in ("port", "portrange"):
            value = self.take(tr("номер порта"))
            low, high = parse_ports(value)
            keys = ("sport", "dport") if direction is None else ("sport",) if direction == "src" else ("dport",)
            return lambda r: any(low <= (r[key] or -1) <= high for key in keys)
        if token in ("host", "ip", "net"):
            value = self.take(tr("адрес"))
            return address_test(value, direction)
        if token in ("len", "length"):
            operator = self.take(tr("сравнение"))
            if operator not in (">", "<", ">=", "<=", "=", "==", "!="):
                raise FilterError(tr("После len ожидается >, <, >=, <=, = или !="))
            try:
                number = int(self.take(tr("число")))
            except ValueError:
                raise FilterError(tr("Длина должна быть числом")) from None
            compare = {">": int.__gt__, "<": int.__lt__, ">=": int.__ge__, "<=": int.__le__,
                       "=": int.__eq__, "==": int.__eq__, "!=": int.__ne__}[operator]
            return lambda r: compare(int(r["length"]), number)
        if is_network(token):
            return address_test(token, direction)
        raise FilterError(tr("Неизвестное условие «{token}». Примеры: tcp, port 443, host 8.8.8.8, syn, len > 1000", token=token))


def parse_ports(value):
    try:
        if "-" in value:
            low, high = map(int, value.split("-", 1))
        else:
            low = high = int(value)
    except ValueError:
        raise FilterError(tr("Неверный порт «{value}»", value=value)) from None
    if not (0 <= low <= high <= 65535):
        raise FilterError(tr("Порт вне диапазона 0–65535: «{value}»", value=value))
    return low, high


def address_test(value, direction):
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError:
        raise FilterError(tr("Неверный адрес или сеть «{value}»", value=value)) from None
    keys = ("src", "dst") if direction is None else (direction,)

    def test(record):
        for key in keys:
            text = record[key]
            if not text:
                continue
            try:
                if ipaddress.ip_address(text.split("%")[0]) in network:
                    return True
            except ValueError:
                continue
        return False
    return test


def protocol_test(name):
    if name == "tcp":
        return lambda r: r["proto"] == "TCP"
    if name == "udp":
        return lambda r: r["proto"] == "UDP"
    if name == "icmp":
        return lambda r: r["proto"].startswith("ICMP")
    if name in ("icmp6", "icmpv6"):
        return lambda r: r["proto"] == "ICMPv6"
    if name == "arp":
        return lambda r: r["proto"] == "ARP"
    if name == "dns":
        return lambda r: r["info"].startswith("DNS") or bool({53, 5353, 5355} & {r["sport"], r["dport"]})
    if name in ("ip", "ip4", "ipv4"):
        return lambda r: bool(r["src"]) and "." in r["src"] and ":" not in r["src"]
    return lambda r: ":" in (r["src"] or "")
