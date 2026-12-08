# NetScope

A network analyzer for Windows 10/11 with a Russian and English interface.
It shows who is talking to the network, how much, and why a connection fails —
without installing drivers: it uses Windows' own Pktmon, ping, tracert and APIs.

Подробное описание на русском — в [README.txt](README.txt).

## Features

| Tab | What it does |
| --- | --- |
| **Connections** | Live TCP/UDP table with process, PID, addresses and state. New connections are highlighted, closed ones linger in red. Optional reverse-DNS host names, filters, search, CSV export. |
| **Traffic** | Receive/send graph for an adapter over the last minute. Per-process live activity (connections, established, listening, remote addresses, new per minute) or per-process bytes from a finished capture. |
| **Packets** | Capture with Pktmon (needs administrator rights) or open PCAP/PCAPNG. Filter expressions (`tcp port 443 and not syn`, `host 1.1.1.1 or dns`, `len > 1000`…), a field tree (Ethernet, VLAN, ARP, IPv4/IPv6 with extension headers, TCP options, UDP, ICMP/ICMPv6, DNS, TLS SNI, HTTP) linked to a hex dump. |
| **Route** | Ping, continuous Ping with a latency/loss graph and jitter, Tracert, PathPing. |
| **HTTP** | GET/HEAD, recording every request a page makes in an isolated Microsoft Edge session, HAR import, request details and a timeline waterfall. |
| **Network** | Adapters with addresses, gateway, DNS, DHCP, speed and counters; the main adapter is marked. Copy a summary, flush the DNS cache. |
| **DNS** | Query A, AAAA, CNAME, MX, NS, TXT, SOA, SRV, PTR, CAA, HTTPS directly against the system or a public resolver, or compare several resolvers side by side. |
| **Port** | Check up to 256 TCP ports (lists, ranges, presets) and inspect TLS: version, cipher, certificate subject, issuer, SAN names, days left and verification result. |

Every table sorts by column, copies rows or cells, and exports to CSV.
Window size, filters, history and sort order are remembered in
`%APPDATA%\NetScope\settings.json`.

Shortcuts: `Ctrl+1…8` tabs, `Ctrl+F` search, `F5` refresh, `Esc` clear search,
`Ctrl+C` copy row, `Ctrl+Shift+C` copy all rows.

## Running

**Ready-made program:** build `dist\NetScope.exe` (see below); it is a single
file and needs no Python.

**From source:** Python 3.10+ with Tk, then

```powershell
py -3 -m pip install -r requirements.txt
.\NetScope.cmd
```

Packet capture asks to restart NetScope as administrator. Everything else works
with standard rights.

## Language

The interface follows the Windows display language: Russian on a Russian
system, English otherwise. Switch it with the selector in the top right corner;
NetScope offers to restart. The `NETSCOPE_LANG=ru|en` environment variable
overrides both.

Translations live in [`locale_en.py`](locale_en.py): keys are the Russian source
strings passed to `tr()`, values are the English text. `tests/test_i18n.py`
checks that every string has a translation with the same placeholders.

## Building the .exe

```powershell
py -3 -m pip install -r requirements.txt pyinstaller
.\build.cmd
```

`build.cmd` runs the tests, builds `dist\NetScope.exe` with PyInstaller and
checks that it starts. `make_icon.py` regenerates `netscope.ico` (needs Pillow).

## Tests

```powershell
py -3 -m unittest discover -s tests -t .
```

The tests need no network. They cover PCAP (both byte orders, micro- and
nanosecond timestamps) and PCAPNG reading, packet decoding, filter expressions,
DNS response parsing, port lists, certificate summaries, Ping parsing, HAR, CSV,
settings and the translation catalog. Reference capture files are in
`tests/data`; `py -3 tests\make_fixtures.py` recreates them.

## Project layout

| File | Purpose |
| --- | --- |
| `NetScope.pyw` | The Tkinter application |
| `netdata.py` | Connections, PCAP/PCAPNG reading, per-process traffic |
| `dissect.py` | Packet field tree and filter expressions |
| `tools.py` | Adapters (GetAdaptersAddresses), DNS client, port and TLS checks |
| `browser.py` | Recording page requests through Edge DevTools |
| `i18n.py`, `locale_en.py` | Interface language and English text |

## License

[MIT](LICENSE)
