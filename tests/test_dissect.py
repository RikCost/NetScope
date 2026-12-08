import unittest

import dissect
from tests import frames


def flatten(nodes):
    for node in nodes:
        yield node
        yield from flatten(node["children"])


def texts(link, data):
    return [node["text"] for node in flatten(dissect.dissect(link, data))]


def frame(name):
    return next(data for title, data, _ in frames.sample_frames() if title == name)


class DissectTest(unittest.TestCase):
    def test_every_range_is_inside_the_frame(self):
        for title, data, _ in frames.sample_frames():
            for node in flatten(dissect.dissect(1, data)):
                if node["range"]:
                    offset, length = node["range"]
                    with self.subTest(frame=title, field=node["text"]):
                        self.assertGreaterEqual(offset, 0)
                        self.assertLessEqual(offset + length, len(data) + 4)

    def test_ethernet_ipv4_tcp_syn_with_options(self):
        lines = texts(1, frame("tcp-syn"))
        self.assertIn("Получатель: aa:bb:cc:dd:ee:ff", lines)
        self.assertIn("Время жизни (TTL): 64", lines)
        self.assertIn("Флаги: DF — не фрагментировать", lines)
        self.assertIn("Порт назначения: 443 (HTTPS)", lines)
        self.assertIn("Флаги: SYN", lines)
        self.assertIn("MSS: 1460", lines)
        self.assertIn("Масштаб окна: 8 (×256)", lines)
        self.assertIn("SACK разрешён", lines)

    def test_field_range_points_at_the_bytes(self):
        data = frame("tcp-syn")
        node = next(node for node in flatten(dissect.dissect(1, data)) if node["text"].startswith("Порт назначения"))
        offset, length = node["range"]
        self.assertEqual(int.from_bytes(data[offset:offset + length], "big"), 443)

    def test_dns_answer_with_compression(self):
        lines = texts(1, frame("dns-answer"))
        self.assertIn("DNS ответ: www.example.com A, example.com, 93.184.216.34", lines)
        self.assertIn("Ответ: www.example.com CNAME example.com (TTL 300)", lines)
        self.assertIn("Ответ: www.example.com A 93.184.216.34 (TTL 60)", lines)

    def test_tls_client_hello_sni(self):
        self.assertIn("Имя сервера (SNI): github.com", texts(1, frame("tls-hello")))

    def test_arp_summary(self):
        self.assertIn("ARP, запрос: Кто имеет 192.168.1.1? Сообщить 192.168.1.5", texts(1, frame("arp")))

    def test_icmpv6_echo(self):
        self.assertIn("ICMPv6, Эхо-запрос, номер 3", texts(1, frame("icmpv6-echo")))

    def test_vlan_and_ipv6_extension(self):
        self.assertIn("VLAN 10, приоритет 0", texts(1, frame("tcp-rst-vlan")))
        self.assertIn("Заголовок расширения IPv6: Hop-by-Hop", texts(1, frame("udp-ipv6-hbh")))

    def test_truncated_frame_is_marked(self):
        data = frame("tcp-syn")[:40]
        self.assertTrue(texts(1, data)[-1].startswith("… данные обрезаны"))

    def test_garbage_never_raises(self):
        data = frame("dns-answer")
        for size in range(len(data)):
            dissect.dissect(1, data[:size])
        dissect.dissect(1, bytes(range(256)) * 2)

    def test_dns_compression_loop_is_reported(self):
        payload = (b"\0\1\x81\x80\0\1\0\0\0\0\0\0" + b"\xc0\x0c")
        data = frames.eth(0x0800, frames.ipv4(17, frames.udp(53, 5000, payload)))
        self.assertTrue(any("зацикленное" in line or "обрезаны" in line for line in texts(1, data)))


class FilterTest(unittest.TestCase):
    RECORD = {"proto": "TCP", "src": "192.168.1.5", "sport": 50000, "dst": "8.8.8.8", "dport": 443,
              "length": 60, "info": "SYN"}

    def check(self, expression, expected, **changes):
        record = {**self.RECORD, **changes}
        self.assertEqual(dissect.compile_filter(expression)(record), expected, expression)

    def test_protocols_ports_and_hosts(self):
        cases = [
            ("tcp", True), ("udp", False), ("port 443", True), ("src port 443", False), ("dst port 443", True),
            ("portrange 400-500", True), ("host 8.8.8.8", True), ("src 8.8.8.8", False),
            ("dst host 8.8.8.8", True), ("src ip 192.168.1.5", True), ("net 192.168.0.0/16", True),
            ("8.8.8.8", True), ("10.0.0.0/8", False), ("ip", True), ("ip6", False),
        ]
        for expression, expected in cases:
            with self.subTest(expression=expression):
                self.check(expression, expected)

    def test_logic_flags_and_length(self):
        for expression, expected in (("tcp and not port 80", True), ("syn && !rst", True), ("rst", False),
                                     ("len > 50", True), ("len <= 50", False), ("(udp or tcp) port 443", True),
                                     ("udp or (tcp and len != 60)", False)):
            with self.subTest(expression=expression):
                self.check(expression, expected)

    def test_dns_and_icmp(self):
        self.check("dns", True, proto="UDP", dport=53, info="DNS")
        self.check("icmp", True, proto="ICMPv6", sport=0, dport=0, info="")
        self.check("icmp6", False, proto="ICMP", sport=0, dport=0, info="")

    def test_errors(self):
        for bad in ("port", "port abc", "port 70000", "len > x", "(tcp", "foo", "tcp and", "src", "host 1.2.3"):
            with self.subTest(bad=bad), self.assertRaises(dissect.FilterError):
                dissect.compile_filter(bad)

    def test_filter_detection(self):
        for text, expected in (("tcp port 443", True), ("chrome", False), ("443", False), ("!dns", True),
                               ("8.8.8.8", True), ("SYN", True), ("", False)):
            with self.subTest(text=text):
                self.assertEqual(dissect.looks_like_filter(text), expected)


if __name__ == "__main__":
    unittest.main()
