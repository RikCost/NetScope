import struct
import time
import unittest

import tools
from tests.frames import qname


def response(records, rcode=0, question=("example.com", 1)):
    """Собирает ответ DNS: records — (имя, тип, ttl, rdata)."""
    body = struct.pack("!6H", 0x1234, 0x8180 | rcode, 1, len(records), 0, 0)
    body += qname(question[0]) + struct.pack("!HH", question[1], 1)
    for name, rtype, ttl, rdata in records:
        body += qname(name) + struct.pack("!HHIH", rtype, 1, ttl, len(rdata)) + rdata
    return body


class DnsParseTest(unittest.TestCase):
    def values(self, records, **kwargs):
        return [record[4] for record in tools.parse_response(response(records, **kwargs), 0x1234)["records"]]

    def test_common_record_types(self):
        cases = [
            (1, bytes([93, 184, 216, 34]), "93.184.216.34"),
            (28, bytes.fromhex("20010db8000000000000000000000001"), "2001:db8::1"),
            (5, qname("alias.example.com"), "alias.example.com"),
            (12, qname("dns.google"), "dns.google"),
            (15, struct.pack("!H", 10) + qname("mx.example.com"), "10 mx.example.com"),
            (16, b"\x05hello\x05world", '"hello" "world"'),
            (33, struct.pack("!3H", 1, 5, 5060) + qname("sip.example.com"), "приоритет 1, вес 5, порт 5060, sip.example.com"),
            (257, b"\x00\x05issue" + b"letsencrypt.org", '0 issue "letsencrypt.org"'),
        ]
        for rtype, rdata, expected in cases:
            with self.subTest(rtype=rtype):
                self.assertEqual(self.values([("example.com", rtype, 60, rdata)]), [expected])

    def test_soa(self):
        rdata = qname("ns.example.com") + qname("admin.example.com") + struct.pack("!5I", 2026120801, 7200, 900, 1209600, 300)
        value = self.values([("example.com", 6, 3600, rdata)])[0]
        self.assertTrue(value.startswith("ns.example.com admin.example.com серийный 2026120801"))

    def test_rcode_and_flags(self):
        parsed = tools.parse_response(response([], rcode=3), 0x1234)
        self.assertEqual(parsed["rcode"], 3)
        self.assertEqual(parsed["rcode_text"], "имя не существует")
        self.assertTrue(parsed["recursion"])

    def test_wrong_id_is_rejected(self):
        with self.assertRaises(ValueError):
            tools.parse_response(response([]), 0x9999)

    def test_query_has_edns(self):
        query = tools.build_query("example.com", 15, 7)
        self.assertEqual(struct.unpack_from("!6H", query), (7, 0x0100, 1, 0, 0, 1))
        self.assertIn(qname("example.com") + struct.pack("!HH", 15, 1), query)

    def test_names(self):
        self.assertEqual(tools.encode_name("пример.рф"), qname("xn--e1afmkfd.xn--p1ai"))
        self.assertEqual(tools.reverse_name("8.8.4.4"), "4.4.8.8.in-addr.arpa")
        for bad in ("a..b", "x" * 64 + ".com"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                tools.encode_name(bad)


class PortTest(unittest.TestCase):
    def test_port_lists(self):
        self.assertEqual(tools.parse_port_list("443"), [443])
        self.assertEqual(tools.parse_port_list("80, 443;8000-8002 80"), [80, 443, 8000, 8001, 8002])
        self.assertEqual(tools.parse_port_list("web"), [80, 443, 8080, 8443])

    def test_port_list_errors(self):
        for bad in ("", "0", "70000", "abc", "1-1000", "common,1000-1250"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                tools.parse_port_list(bad)

    def test_resolve_ip_literal_without_network(self):
        self.assertEqual(tools.resolve_host("[2001:db8::1]"), "2001:db8::1")
        with self.assertRaises(ValueError):
            tools.resolve_host("  ")

    def test_closed_local_port(self):
        import socket
        with socket.socket() as server:
            server.bind(("127.0.0.1", 0))
            port = server.getsockname()[1]
        status, _, _ = tools.check_port("127.0.0.1", port, 3)
        self.assertIn(status, ("closed", "timeout"))

    def test_open_local_port(self):
        import socket
        with socket.socket() as server:
            server.bind(("127.0.0.1", 0))
            server.listen()
            status, ms, _ = tools.check_port("127.0.0.1", server.getsockname()[1], 3)
        self.assertEqual(status, "open")
        self.assertGreaterEqual(ms, 0)


class CertificateTest(unittest.TestCase):
    def cert(self, days):
        end = time.gmtime(time.time() + days * 86400)
        return {"subject": ((("commonName", "example.com"),),), "issuer": ((("organizationName", "Test CA"),),),
                "subjectAltName": (("DNS", "example.com"), ("DNS", "*.example.com")),
                "notBefore": "Jan  1 00:00:00 2026 GMT", "notAfter": time.strftime("%b %d %H:%M:%S %Y GMT", end)}

    def test_valid_certificate(self):
        summary, lines = tools.describe_cert({"verified": True, "error": "", "version": "TLSv1.3",
                                              "cipher": "TLS_AES_128_GCM_SHA256", "cert": self.cert(30)})
        self.assertRegex(summary, r"^TLSv1\.3 · (29|30) дн\.$")
        self.assertIn("Проверка сертификата: ✓ доверенный, имя совпадает", lines)
        self.assertIn("Имена (SAN): example.com, *.example.com", lines)

    def test_expired_certificate(self):
        summary, lines = tools.describe_cert({"verified": False, "error": "certificate has expired",
                                              "version": "TLSv1.2", "cipher": "X", "cert": self.cert(-3)})
        self.assertEqual(summary, "TLSv1.2 · истёк · ✗")
        self.assertTrue(any("истёк" in line for line in lines))

    def test_handshake_problems(self):
        self.assertEqual(tools.describe_cert({"verified": False, "error": "x", "handshake_error": "wrong version"})[0], "не TLS")
        self.assertEqual(tools.describe_cert({"verified": False, "error": "The handshake operation timed out"})[0],
                         "TLS: нет ответа")
        self.assertEqual(tools.describe_cert({"verified": False, "error": "self-signed certificate", "tls": True,
                                              "handshake_error": "reset"})[0], "TLS · ✗")


class AdapterHelpersTest(unittest.TestCase):
    def test_format_speed_and_mask(self):
        self.assertEqual(tools.format_speed(1_000_000_000), "1 Гбит/с")
        self.assertEqual(tools.format_speed(2_500_000_000), "2.5 Гбит/с")
        self.assertEqual(tools.format_speed(None), "—")
        self.assertEqual(tools.prefix_mask(24), "255.255.255.0")

    def test_primary_adapter_and_system_dns(self):
        items = [
            {"up": True, "loopback": False, "gateways": ["10.0.0.1"], "metric": 50, "dns": ["10.0.0.1"]},
            {"up": True, "loopback": False, "gateways": ["0.0.0.0"], "metric": 5, "dns": ["1.1.1.1", "fec0:0:0:ffff::1"]},
            {"up": False, "loopback": False, "gateways": ["192.168.0.1"], "metric": 1, "dns": ["192.168.0.1"]},
        ]
        self.assertIs(tools.primary_adapter(items), items[1])
        self.assertEqual(tools.system_dns_servers(items), ["1.1.1.1", "10.0.0.1"])

    def test_real_adapters_are_readable(self):
        items = tools.adapters()
        self.assertTrue(items, "Windows всегда сообщает хотя бы loopback")
        self.assertTrue(any(item["loopback"] for item in items))
        for item in items:
            self.assertIsInstance(item["name"], str)
            for address, prefix in item["ipv4"]:
                self.assertLessEqual(prefix, 32)


if __name__ == "__main__":
    unittest.main()
