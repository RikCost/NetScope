import collections
from pathlib import Path
import struct
import tempfile
import unittest

import netdata
from tests import frames

DATA = Path(__file__).resolve().parent / "data"
Addr = collections.namedtuple("Addr", "ip port")
START = 1_765_000_000.0


class ReadFramesTest(unittest.TestCase):
    def test_pcap_little_endian_microseconds(self):
        items = list(netdata.read_frames(DATA / "sample.pcap"))
        self.assertEqual(len(items), 10)
        self.assertAlmostEqual(items[0][0], START)
        self.assertAlmostEqual(items[3][0], START + 0.75, places=6)
        self.assertTrue(all(link == 1 for _, _, link, _ in items))
        self.assertEqual(items[0][1], 71)
        # обрезанный кадр: сохранено 60 байт, на линии было 154
        self.assertEqual(items[-1][1], 154)
        self.assertEqual(len(items[-1][3]), 60)

    def test_pcap_big_endian_nanoseconds(self):
        items = list(netdata.read_frames(DATA / "sample-be-ns.pcap"))
        self.assertEqual(len(items), 3)
        self.assertAlmostEqual(items[2][0], START + 0.5, places=6)

    def test_pcapng_enhanced_and_simple_blocks(self):
        items = list(netdata.read_frames(DATA / "sample.pcapng"))
        self.assertEqual(len(items), 11)
        self.assertAlmostEqual(items[1][0], START + 0.25, places=6)
        self.assertIsNone(items[-1][0], "у простого пакета (SPB) нет метки времени")
        self.assertEqual(items[-1][3], items[0][3])

    def test_pcap_and_pcapng_agree(self):
        pcap = [(round(t, 6), size, data) for t, size, _, data in netdata.read_frames(DATA / "sample.pcap")]
        pcapng = [(round(t, 6), size, data) for t, size, _, data in list(netdata.read_frames(DATA / "sample.pcapng"))[:-1]]
        self.assertEqual(pcap, pcapng)

    def read_bytes(self, content):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "capture.pcap"
            path.write_bytes(content)
            return list(netdata.read_frames(path))

    def test_rejects_unknown_format(self):
        with self.assertRaisesRegex(ValueError, "PCAP"):
            self.read_bytes(b"not a capture file")

    def test_rejects_truncated_record(self):
        content = (DATA / "sample.pcap").read_bytes()[:-5]
        with self.assertRaisesRegex(ValueError, "Обрыв"):
            self.read_bytes(content)

    def test_rejects_huge_record(self):
        header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
        with self.assertRaisesRegex(ValueError, "большая"):
            self.read_bytes(header + struct.pack("<IIII", 0, 0, 20_000_000, 20_000_000))

    def test_rejects_broken_pcapng_block(self):
        content = bytearray((DATA / "sample.pcapng").read_bytes())
        content[-1] ^= 0xFF
        with self.assertRaises(ValueError):
            self.read_bytes(bytes(content))


class PacketTest(unittest.TestCase):
    def frame(self, name):
        return next(data for title, data, _ in frames.sample_frames() if title == name)

    def test_tcp_syn(self):
        self.assertEqual(netdata.packet(1, self.frame("tcp-syn")), ("TCP", "192.168.1.5", 50001, "8.8.8.8", 443, "SYN"))

    def test_dns_over_udp(self):
        self.assertEqual(netdata.packet(1, self.frame("dns-query"))[-1], "DNS")

    def test_vlan_tag_is_skipped(self):
        self.assertEqual(netdata.packet(1, self.frame("tcp-rst-vlan")),
                         ("TCP", "8.8.8.8", 443, "192.168.1.5", 50003, "RST ACK"))

    def test_arp(self):
        self.assertEqual(netdata.packet(1, self.frame("arp"))[0], "ARP")

    def test_ipv6_extension_header(self):
        self.assertEqual(netdata.packet(1, self.frame("udp-ipv6-hbh")),
                         ("UDP", "2001:db8::1", 5353, "2001:db8::2", 5353, ""))

    def test_non_initial_fragment_has_no_ports(self):
        self.assertEqual(netdata.packet(1, self.frame("ip-fragment")), ("UDP", "192.168.1.5", 0, "8.8.8.8", 0, "Фрагмент"))

    def test_raw_ip_link(self):
        raw = frames.ipv4(6, frames.tcp(1234, 80, 0x02))
        self.assertEqual(netdata.packet(101, raw)[:5], ("TCP", "192.168.1.5", 1234, "8.8.8.8", 80))

    def test_unknown_ether_type_and_link(self):
        self.assertEqual(netdata.packet(1, frames.eth(0x88CC, b"lldp"))[0], "EtherType 88cc")
        self.assertEqual(netdata.packet(147, b"\0" * 20)[0], "LINKTYPE 147")

    def test_short_frames_do_not_crash(self):
        for size in range(0, 40):
            netdata.packet(1, self.frame("tcp-syn")[:size])


class InspectCaptureTest(unittest.TestCase):
    def test_rows_keep_link_type_and_payload_prefix(self):
        rows, count, usage = netdata.inspect_capture(DATA / "sample.pcap")
        self.assertEqual(count, 10)
        self.assertEqual(len(rows[0]), 10)
        self.assertEqual(rows[0][9], 1)
        self.assertEqual(bytes.fromhex(rows[0][8].replace(" ", "")), self.first_frame())
        self.assertEqual(usage, [])

    @staticmethod
    def first_frame():
        return frames.sample_frames()[0][1]

    def test_usage_is_split_by_process_and_direction(self):
        owners = netdata.ProcessMap()
        owners.update([
            ("UDP", Addr("0.0.0.0", 50000), (), "NONE", 10, "resolver.exe"),
            ("TCP", Addr("192.168.1.5", 50001), Addr("8.8.8.8", 443), "SYN_SENT", 20, "browser.exe"),
        ])
        _, _, usage = netdata.inspect_capture(DATA / "sample.pcap", owners, {"192.168.1.5"})
        totals = dict(usage)
        self.assertEqual(totals[(10, "resolver.exe")], [116, 71])   # [получено, отправлено]
        self.assertEqual(totals[(20, "browser.exe")][1], 66 + 154)  # SYN + обрезанный ACK
        self.assertIn((None, "Не сопоставлено"), totals)


class ProcessMapTest(unittest.TestCase):
    def test_udp_wildcard_and_ambiguous_owner(self):
        owners = netdata.ProcessMap()
        owners.update([("UDP", Addr("0.0.0.0", 53), (), "NONE", 1, "dns.exe")])
        self.assertEqual(owners.lookup("UDP", "10.0.0.2", 53, "10.0.0.9", 999), (1, "dns.exe"))
        owners.update([("UDP", Addr("10.0.0.2", 53), (), "NONE", 2, "other.exe")])
        self.assertIsNone(owners.lookup("UDP", "10.0.0.2", 53, "10.0.0.9", 999))

    def test_rows_without_pid_are_ignored(self):
        owners = netdata.ProcessMap()
        owners.update([("TCP", Addr("10.0.0.2", 1), Addr("10.0.0.3", 2), "ESTABLISHED", None, "—")])
        self.assertIsNone(owners.lookup("TCP", "10.0.0.2", 1, "10.0.0.3", 2))
        self.assertIsNone(owners.lookup("ICMP", "10.0.0.2", 0, "10.0.0.3", 0))


class AddressTest(unittest.TestCase):
    def test_ip_normalization(self):
        self.assertEqual(netdata.ip("::ffff:10.0.0.1"), "10.0.0.1")
        self.assertEqual(netdata.ip("fe80::1%11"), "fe80::1")

    def test_route_host(self):
        self.assertEqual(netdata.route_host(" 8.8.8.8 "), "8.8.8.8")
        self.assertEqual(netdata.route_host("2001:0db8::0001"), "2001:db8::1")
        self.assertEqual(netdata.route_host("example.com."), "example.com.")
        self.assertEqual(netdata.route_host("пример.рф"), "xn--e1afmkfd.xn--p1ai")
        for bad in ("https://example.com", "example.com:80", "-bad.com", "a b", ""):
            with self.subTest(bad=bad), self.assertRaises((ValueError, UnicodeError)):
                netdata.route_host(bad)


if __name__ == "__main__":
    unittest.main()
