"""Сборка тестовых кадров и захватов. Используется тестами и make_fixtures.py."""

import ipaddress
import struct

SRC_MAC = bytes.fromhex("112233445566")
DST_MAC = bytes.fromhex("aabbccddeeff")


def eth(kind, payload, vlan=None):
    tag = struct.pack("!HH", 0x8100, vlan) if vlan is not None else b""
    return DST_MAC + SRC_MAC + tag + struct.pack("!H", kind) + payload


def ipv4(proto, payload, src="192.168.1.5", dst="8.8.8.8", flags_frag=0x4000, ttl=64):
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 0x1234, flags_frag, ttl, proto, 0,
                       ipaddress.ip_address(src).packed, ipaddress.ip_address(dst).packed)
    return head + payload


def ipv6(next_header, payload, src="2001:db8::1", dst="2001:db8::2", hop_by_hop=False):
    if hop_by_hop:
        payload = bytes([next_header, 0]) + b"\x01\x04\0\0\0\0" + payload
        next_header = 0
    head = struct.pack("!IHBB", 6 << 28, len(payload), next_header, 64)
    return head + ipaddress.ip_address(src).packed + ipaddress.ip_address(dst).packed + payload


def udp(sport, dport, payload=b""):
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def tcp(sport, dport, flags, payload=b"", options=b""):
    header = 20 + len(options)
    return struct.pack("!HHIIBBHHH", sport, dport, 1000, 2000, (header // 4) << 4, flags, 64240, 0, 0) + options + payload


def qname(name):
    return b"".join(bytes([len(part)]) + part.encode() for part in name.split(".")) + b"\0"


def dns_query(name="example.com", qtype=1, ident=0xBEEF):
    return struct.pack("!6H", ident, 0x0100, 1, 0, 0, 0) + qname(name) + struct.pack("!HH", qtype, 1)


def dns_answer_cname():
    """www.example.com → CNAME example.com → A 93.184.216.34 (со сжатием имён)."""
    return (struct.pack("!6H", 0xBEEF, 0x8180, 1, 2, 0, 0) + qname("www.example.com") + struct.pack("!HH", 1, 1)
            + b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 300, len(qname("example.com"))) + qname("example.com")
            + b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + bytes([93, 184, 216, 34]))


def tls_client_hello(server_name="github.com"):
    sni = server_name.encode()
    extension = struct.pack("!HHHBH", 0, len(sni) + 5, len(sni) + 3, 0, len(sni)) + sni
    hello = (b"\x03\x03" + b"\0" * 32 + b"\0" + b"\x00\x02\x13\x01" + b"\x01\x00"
             + struct.pack("!H", len(extension)) + extension)
    handshake = b"\x01" + len(hello).to_bytes(3, "big") + hello
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def arp_request():
    return (struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) + SRC_MAC + bytes([192, 168, 1, 5])
            + b"\0" * 6 + bytes([192, 168, 1, 1]))


SYN_OPTIONS = b"\x02\x04\x05\xb4\x01\x03\x03\x08\x04\x02\x00\x00"


def sample_frames():
    """Набор кадров для эталонных файлов: (имя, байты кадра, длина на линии)."""
    return [
        ("dns-query", eth(0x0800, ipv4(17, udp(50000, 53, dns_query()))), None),
        ("dns-answer", eth(0x0800, ipv4(17, udp(53, 50000, dns_answer_cname()), "8.8.8.8", "192.168.1.5")), None),
        ("tcp-syn", eth(0x0800, ipv4(6, tcp(50001, 443, 0x02, options=SYN_OPTIONS))), None),
        ("tls-hello", eth(0x0800, ipv4(6, tcp(50002, 443, 0x18, tls_client_hello()))), None),
        ("arp", eth(0x0806, arp_request()), None),
        ("icmpv6-echo", eth(0x86DD, ipv6(58, struct.pack("!BBHHH", 128, 0, 0, 7, 3) + b"ping")), None),
        ("tcp-rst-vlan", eth(0x0800, ipv4(6, tcp(443, 50003, 0x14), "8.8.8.8", "192.168.1.5"), vlan=10), None),
        ("udp-ipv6-hbh", eth(0x86DD, ipv6(17, udp(5353, 5353, b"x" * 12), hop_by_hop=True)), None),
        ("ip-fragment", eth(0x0800, ipv4(17, b"\0" * 16, flags_frag=0x0010)), None),
        ("truncated", eth(0x0800, ipv4(6, tcp(50001, 443, 0x10, b"z" * 100)))[:60], 154),
    ]


def pcap(frames, start=1_765_000_000.0, step=0.25, endian="<", nanoseconds=False, link=1):
    magic = 0xA1B23C4D if nanoseconds else 0xA1B2C3D4
    scale = 1_000_000_000 if nanoseconds else 1_000_000
    out = struct.pack(endian + "IHHiIII", magic, 2, 4, 0, 0, 65535, link)
    for number, (_, data, original) in enumerate(frames):
        stamp = start + number * step
        seconds = int(stamp)
        fraction = round((stamp - seconds) * scale)
        out += struct.pack(endian + "IIII", seconds, fraction, len(data), original or len(data)) + data
    return out


def pad4(data):
    return data + b"\0" * (-len(data) % 4)


def block(kind, body):
    body = pad4(body)
    length = 12 + len(body)
    return struct.pack("<II", kind, length) + body + struct.pack("<I", length)


def pcapng(frames, start=1_765_000_000.0, step=0.25):
    """PCAPNG: секция, интерфейс с if_tsresol = 9 (наносекунды), пакеты EPB и один простой пакет SPB."""
    shb = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    options = struct.pack("<HHB", 9, 1, 9) + b"\0\0\0" + struct.pack("<HH", 0, 0)
    idb = block(1, struct.pack("<HHI", 1, 0, 0) + options)
    out = shb + idb
    for number, (_, data, original) in enumerate(frames):
        stamp = round((start + number * step) * 1_000_000_000)
        out += block(6, struct.pack("<IIIII", 0, stamp >> 32, stamp & 0xFFFFFFFF, len(data), original or len(data))
                     + data)
    simple = frames[0][1]
    out += block(3, struct.pack("<I", len(simple)) + simple)
    return out
