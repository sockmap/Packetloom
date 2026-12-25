<p><img src="assets/logo.svg" width="72" alt="Packetloom logo"></p>

# Packetloom

**Untangle every thread on the wire.**

Packetloom reads a network capture that you already have and turns it into flows, DNS lookups, TLS server names and findings with their evidence. It works offline. It never captures traffic and never opens a network connection. The core is C++20 with no third-party libraries, and a React viewer opens the report in your browser without uploading it.

![Overview of a synthetic capture](docs/overview.png)

## What it reads

| Layer | Support |
|---|---|
| Files | pcap (both byte orders, microseconds and nanoseconds), pcapng (sections, several interfaces, enhanced, simple and legacy packet blocks, decimal and binary time resolutions) |
| Link | Ethernet, stacked VLAN tags, raw IP, BSD loopback, Linux cooked v1 and v2 |
| Network | IPv4 with options, IPv6 with extension headers |
| Transport | TCP, UDP, ICMP, ICMPv6 |
| Application | DNS over UDP and TCP, TLS ClientHello (server name, ALPN, highest version, cipher suite count) |

TCP streams are put back together from out-of-order, repeated and overlapping segments, across sequence number wraparound. When two copies of the same byte differ, the first one is kept and the conflict is reported.

## What it finds

Every finding lists the measured values, the limit each one was compared with, sample values and the flows behind it.

| Finding | Rule with the default limits |
|---|---|
| Port scan | 20 or more different ports on one host probed within 60 s, with no payload exchanged (SYN, connect, stealth or UDP) |
| Host sweep | the same TCP port probed on 20 or more hosts within 60 s |
| SYN flood | 200 or more SYNs to one service within 10 s, and at most 20% of the attempts finish a handshake |
| DNS tunnelling signs | 25 or more different names under one domain, averaging 25 characters or more, and either high entropy or many TXT and NULL queries |
| Beaconing | 8 or more contacts with one service, at least 5 s apart, with at most 15% jitter. Bursts inside one long connection count too |
| Conflicting TCP overlap | repeated TCP bytes that differ from the first copy |

## Build

You need CMake 3.25 or newer and the Visual Studio 2022 C++ build tools.

```
cmake --preset msvc
cmake --build --preset release
```

The programs are in `build\msvc\Release`.

## Use

Make some synthetic captures to try it on, then analyse one:

```
build\msvc\Release\packetloom-synth captures
build\msvc\Release\packetloom analyze captures\incident-day.pcapng --json report.json
```

Part of the real output:

```
incident-day.pcapng  pcapng  13820 packets  6559388 bytes on the wire  1304.785 s
from 2026-01-01 09:00:00.000 UTC to 2026-01-01 09:21:44.785 UTC
4066 hosts  5532 flows  342 dns lookups

Findings: 6
  [critical] SYN flood
      10.20.0.5:443 received 4000 SYN packets within 10 seconds and 0.0% of attempts finished a handshake
      syns_in_window             4000  (limit: at least 200)
      completed_share            0 ratio  (limit: at most 0.2)
  [medium] Beaconing
      10.20.0.33 contacted 203.0.113.200:8443 over tcp 19 times, about every 58.5 seconds with 1.2% jitter
```

Other commands:

```
packetloom packets capture.pcap
packetloom extract capture.pcap --flow 0 --side client --output stream.bin
packetloom help
```

`packets` prints one JSON object per packet. `extract` writes one reassembled TCP stream; flow ids are in the JSON report. `help` lists the detector limits you can change. `--json -` writes the report to standard output, and `--fail-on-findings` makes the exit code 3 when something was found.

## Viewer

You need Node 22 or newer.

```
cd viewer
npm ci
npm run build
npm run preview
```

Open http://127.0.0.1:41201 and drop `report.json` on the page. The built page has a content security policy that blocks all outgoing connections. A synthetic sample is included.

![A finding with its evidence](docs/finding.png)

## Test

```
ctest --preset release
```

The same tests under AddressSanitizer:

```
cmake --preset asan
cmake --build --preset asan
ctest --preset asan
```

There are 82 C++ tests. They cover truncation at every byte, corrupted lengths, DNS pointer loops, random TCP segmentation, detector limits with quiet counterexamples, and a mutation fuzz test with fixed seeds that feeds 27,000 damaged captures through the whole pipeline, plus 180,000 damaged DNS and TLS messages.

The decoder is also compared with scapy, dpkt and a ClientHello made by OpenSSL (24 tests):

```
python -m venv .venv
.venv\Scripts\python -m pip install -r tests\crosscheck\requirements.txt
.venv\Scripts\python -m pytest tests\crosscheck
```

Set `PACKETLOOM_BIN` to test the programs in another folder.

Viewer tests, the second one in a headless Microsoft Edge:

```
cd viewer
npm test
npm run test:browser
```

## Speed

A 292 MB pcap with 285,600 packets and 8,040 flows took 0.37 to 0.41 s over three runs, including the JSON report. This was a release build on a shared 24-core Windows 11 machine with the file already in the disk cache. The analysis uses one thread.

## Limits

- The whole capture file is loaded into memory.
- IP fragments are counted but not reassembled.
- QUIC and encrypted ClientHello contents are not decoded. The TLS name is what the client claims.
- The detectors are fixed rules. Slow scans, beacons with heavy jitter and small tunnels stay below the limits, and backup jobs or monitoring can look like beacons. No finding does not mean the traffic is harmless.
- The registered domain is guessed from the last two labels and a short list of shared suffixes such as `co.uk`, not from the full Public Suffix List.
- Data captured before the first seen segment of a connection cannot be placed and is dropped.
- Built and tested on Windows with MSVC only. CMake has flags for other compilers, but they are untested.
- The sample captures are generated. The detector limits have not been tuned on real networks.
