# 🌐 NetSentinel

Network intrusion detection: read packet captures, build flows and flag patterns like port scans and traffic spikes, with the evidence for each alert.

**Status:** in planning. Code is on the way.

## Planned features

- Offline PCAP ingestion so it can be tested safely and repeatably
- Flows with endpoints, ports, protocols, timestamps and byte counts
- Detection of port scans, repeated failed connections, traffic spikes and unusual destinations
- Every alert explained with the evidence and threshold behind it
- A lightweight dashboard

## Built with

Python, Scapy or PyShark, FastAPI, SQLite or PostgreSQL

## Responsible use

Built for learning and defense. Run it only on systems, networks and accounts you own or are authorized to test.

## Credits

Built with help from AI coding tools; every feature is reviewed and tested before it ships.

## License

MIT. See [LICENSE](LICENSE).
