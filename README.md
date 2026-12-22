# 🌐 NetSentinel

Network intrusion detection: read packet captures and web server logs, build flows and flag patterns like port scans, sweeps and traffic spikes, with the evidence for each alert.

## Features

- **Reads captures with nothing to install:** classic `.pcap` (either byte order, micro- or nanosecond timestamps) and `.pcapng`, from Ethernet (with VLAN tags), raw IP, Linux "any" and loopback links; IPv4 and IPv6 (extension headers and fragments), with TCP, UDP and ICMP. It works offline on files, so tests are safe and repeatable. A capture that was cut off mid-packet keeps everything before the cut. Payloads are never kept, only addresses, ports, flags and sizes.
- **Flows:** packets become conversations, one per protocol and endpoint pair, in both directions, split after two idle minutes. Each one records who started it, packets, bytes each way, and how a TCP connection went: established, closed, half-open (answered, but the starter never finished, as in a SYN scan), rejected (reset), or unanswered.
- **Detection rules for traffic,** each alert stating the threshold it crossed and its evidence:

| Rule | Fires when | Severity |
|---|---|---|
| NS001 | One source tries 15 or more ports on one host within 60 seconds and almost none connect (port scan; the ports that answered are listed) | high |
| NS002 | One source reaches 10 or more hosts on the same port within 60 seconds (host sweep) | medium |
| NS003 | 10 or more refused or unanswered connections from one source to one host and port within 5 minutes | medium |
| NS004 | A minute's traffic is more than 4 standard deviations above the usual, and at least 5 MB (spike; the top talkers are named) | medium |
| NS005 | An inside machine connects out to Telnet, file sharing, Remote Desktop, VNC, a database, IRC or a port remote-access tools use (medium); or, once normal traffic is learned, sends 1 MB or more somewhere new (low) | medium / low |

- **Web server logs,** the part of intrusion detection a small public server can always do. It reads Caddy's JSON access log and the common/combined format (Apache, nginx), and only what's new since the last run, so it can run on a schedule. A rotated log is read from the start, and a half-written last line waits for the next run.

| Rule | Fires when | Severity |
|---|---|---|
| NS101 | One address asks for 3 or more paths only attack tools look for (`/.env`, `/.git/`, `/wp-login.php`, `/phpmyadmin`, path traversal and so on) within 10 minutes | medium, or high if any were answered |
| NS102 | 300 or more requests from one address within a minute | medium |
| NS103 | 20 or more refused sign-in attempts (POSTs to sign-in addresses answered 400, 401, 403 or 429) within 10 minutes | high |
| NS104 | 30 or more missing pages from one address within 10 minutes | low |

- **Learning normal traffic:** `learn` a capture from an ordinary day, and its destinations become known. Big uploads anywhere else are flagged.
- **No repeats:** reading the same capture twice doesn't raise the same alerts again. Alerts are only ever added, and each one is acknowledged by a person.
- **A React dashboard** on this computer only: the alerts with their evidence, traffic per minute with spikes marked, top talkers, what's been read, and every flow with its state.
- **A safe practice lab:** `lab capture` writes a capture with ordinary office traffic plus a port scan, a sweep for file sharing, refused remote-desktop attempts, a remote-access tool calling out and a big upload. `lab normal` writes the ordinary traffic alone, and `lab weblog` writes a web log with four attackers. Every address in them is from private or documentation ranges.

## Run it

Works on Windows, macOS and Linux with Python 3.10 or newer; nothing to install. To make your own captures, use Wireshark or `pktmon` on Windows (convert with `pktmon etl2pcap`), or `tcpdump` elsewhere.

```
python -m netsentinel lab normal normal.pcap
python -m netsentinel learn normal.pcap                 # what ordinary traffic looks like
python -m netsentinel lab capture lab.pcap
python -m netsentinel analyze lab.pcap                  # flows, then the rules
python -m netsentinel flows lab.pcap --state rejected
python -m netsentinel lab weblog access.log
python -m netsentinel weblog access.log                 # again later: only the new lines
python -m netsentinel alerts --open
python -m netsentinel serve                             # http://127.0.0.1:8768
```

Every command takes `--db FILE` (default `netsentinel.db`). `analyze` and `weblog` exit 2 when there are new alerts, so they can run from a scheduled task. Tests: `python -m unittest discover tests`. To rebuild the dashboard: `npm install` then `npm run build`.

## Built with

Python (standard library: `struct`, `ipaddress`, `sqlite3`, `http.server`), SQLite, React, esbuild

## Responsible use

Built for learning and defense. Capture and read traffic only on networks and servers you own or are authorized to monitor, and keep captures private: they show who talked to whom.

## Credits

Built with help from AI coding tools; every feature is reviewed and tested before it ships.

## License

MIT. See [LICENSE](LICENSE).
