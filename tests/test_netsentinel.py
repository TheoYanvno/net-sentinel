"""NetSentinel: reading captures (pcap and pcapng, IPv4 and IPv6, VLANs), building flows, each detection rule on
the lab files, staying quiet on ordinary traffic, web log rules, reading logs incrementally, and the CLI."""
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from netsentinel import detect, lab, pcap, weblog  # noqa: E402
from netsentinel.__main__ import main  # noqa: E402
from netsentinel.flows import build, is_internal  # noqa: E402
from netsentinel.monitor import Monitor  # noqa: E402
from netsentinel.pcap import Packet  # noqa: E402
from netsentinel.store import Store  # noqa: E402


def pcapng(frames: list[tuple[float, bytes]]) -> bytes:
    def block(kind, body):
        body += b"\0" * (-len(body) % 4)
        n = 12 + len(body)
        return struct.pack("<II", kind, n) + body + struct.pack("<I", n)
    out = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    out += block(1, struct.pack("<HHI", 1, 0, 65535) + struct.pack("<HHB3x", 9, 1, 9) + struct.pack("<HH", 0, 0))  # nanosecond timestamps
    for ts, frame in frames:
        t = int(ts * 1e9)
        out += block(6, struct.pack("<IIIII", 0, t >> 32, t & 0xFFFFFFFF, len(frame), len(frame)) + frame)
    return out


class CaptureTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_pcap_round_trip_v4_and_v6(self):
        pk = [(Packet(100.25, "10.0.0.1", "198.51.100.7", "tcp", 50000, 443, "S"), 0), (Packet(100.5, "2001:db8::1", "2001:db8::2", "udp", 5353, 53), 30),
              (Packet(101.0, "10.0.0.1", "10.0.0.2", "icmp"), 0)]
        pcap.write(self.dir / "a.pcap", pk)
        got = list(pcap.read(self.dir / "a.pcap"))
        self.assertEqual([(p.src, p.dst, p.proto, p.sport, p.dport, p.flags) for p in got],
                         [("10.0.0.1", "198.51.100.7", "tcp", 50000, 443, "S"), ("2001:db8::1", "2001:db8::2", "udp", 5353, 53, ""), ("10.0.0.1", "10.0.0.2", "icmp", 0, 0, "")])
        self.assertAlmostEqual(got[0].ts, 100.25)
        self.assertEqual(got[1].length, 14 + 40 + 8 + 30)

    def test_pcapng_vlan_and_nanoseconds(self):
        frame = pcap.build(Packet(0, "10.1.1.1", "10.1.1.2", "tcp", 1234, 22, "SA"))
        tagged = frame[:12] + b"\x81\x00\x00\x0a" + frame[12:]
        (self.dir / "b.pcapng").write_bytes(pcapng([(1797757200.123456789, tagged)]))
        p = list(pcap.read(self.dir / "b.pcapng"))[0]
        self.assertEqual((p.src, p.dport, p.flags), ("10.1.1.1", 22, "SA"))
        self.assertAlmostEqual(p.ts, 1797757200.123456789, places=5)

    def test_bad_and_cut_off_files(self):
        (self.dir / "x.pcap").write_bytes(b"not a capture at all")
        with self.assertRaises(pcap.CaptureError):
            list(pcap.read(self.dir / "x.pcap"))
        pcap.write(self.dir / "c.pcap", [(Packet(1, "10.0.0.1", "10.0.0.2", "udp", 1, 2), 10)] * 3)
        data = (self.dir / "c.pcap").read_bytes()
        (self.dir / "c.pcap").write_bytes(data[:-5])  # the last packet is cut off
        self.assertEqual(len(list(pcap.read(self.dir / "c.pcap"))), 2)

    def test_flow_states(self):
        P = Packet
        fl = build([P(1, "10.0.0.1", "10.0.0.2", "tcp", 1, 80, "S"), P(1.1, "10.0.0.2", "10.0.0.1", "tcp", 80, 1, "SA"), P(1.2, "10.0.0.1", "10.0.0.2", "tcp", 1, 80, "A"),
                    P(2, "10.0.0.1", "10.0.0.2", "tcp", 2, 81, "S"), P(2.1, "10.0.0.2", "10.0.0.1", "tcp", 81, 2, "RA"),
                    P(3, "10.0.0.1", "10.0.0.2", "tcp", 3, 82, "S"),
                    P(4, "10.0.0.2", "10.0.0.1", "tcp", 83, 4, "SA"),  # only the reply was captured: the other side started it
                    P(500, "10.0.0.1", "10.0.0.2", "tcp", 1, 80, "A")])  # after two idle minutes: a new flow
        self.assertEqual([f.state for f in fl], ["established", "rejected", "unanswered", "half-open", "partial"])
        self.assertEqual((fl[3].src, fl[3].dport), ("10.0.0.1", 83))
        self.assertTrue(is_internal("10.2.3.4") and not is_internal("198.51.100.1"))


class RulesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        d = Path(cls.tmp.name)
        lab.make_capture(d / "lab.pcap")
        lab.make_capture(d / "normal.pcap", with_attacks=False)
        lab.make_weblog(d / "web.log")
        cls.dir = d
        cls.flows = build(pcap.read(d / "lab.pcap"))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_each_rule_fires_on_the_lab_attacks(self):
        alerts = {a.rule: a for a in detect.check(self.flows)}
        self.assertEqual(set(alerts), {"NS001", "NS002", "NS003", "NS004", "NS005"})
        scan = alerts["NS001"]
        self.assertEqual((scan.src, scan.target, scan.evidence["ports tried"]), ("203.0.113.50", "10.0.0.5", 100))
        self.assertEqual(scan.evidence["open (answered)"], [21, 22, 80])
        self.assertEqual(alerts["NS002"].evidence["hosts"], 31)
        self.assertEqual(alerts["NS003"].evidence["refused"], 15)
        self.assertEqual(alerts["NS004"].src, "10.0.0.12")
        self.assertEqual(alerts["NS005"].target, "198.51.100.99:4444")
        self.assertIn("the limit is 15", scan.detail)

    def test_quiet_on_ordinary_traffic(self):
        self.assertEqual(detect.check(build(pcap.read(self.dir / "normal.pcap"))), [])

    def test_limits_can_be_changed(self):
        rules = {a.rule for a in detect.check(self.flows, limits={"scan_ports": 200, "spike_min_bytes": 50_000_000})}
        self.assertNotIn("NS001", rules)
        self.assertNotIn("NS004", rules)

    def test_learned_baseline_flags_a_big_upload_somewhere_new(self):
        m = Monitor(Store(":memory:"))
        self.assertGreater(m.learn(self.dir / "normal.pcap"), 0)
        new = [a for a in detect.check(self.flows, m.known()) if a.severity == "low"]
        self.assertEqual(new[0].target, "192.0.2.200:443")
        m.s.close()

    def test_web_rules(self):
        reqs = weblog.parse((self.dir / "web.log").read_text(encoding="utf-8").splitlines())
        alerts = {a.rule: a for a in weblog.check(reqs)}
        self.assertEqual(set(alerts), {"NS101", "NS102", "NS103", "NS104"})
        self.assertEqual(alerts["NS101"].src, "203.0.113.60")
        self.assertEqual(alerts["NS101"].severity, "medium")  # none of the probes found anything
        self.assertEqual(alerts["NS103"].evidence["attempts"], 25)
        self.assertEqual(alerts["NS102"].src, "203.0.113.62")

    def test_combined_log_format_and_probe_paths(self):
        r = weblog.parse_line('198.51.100.9 - - [20/Dec/2026:09:00:01 +0000] "GET /wp-login.php?x=1 HTTP/1.1" 404 153 "-" "Mozilla/5.0"')
        self.assertEqual((r.ip, r.method, r.path, r.status), ("198.51.100.9", "GET", "/wp-login.php", 404))
        self.assertTrue(weblog.is_probe("/%2e%2e/%2e%2e/etc/passwd"))
        self.assertFalse(weblog.is_probe("/schedule"))
        self.assertIsNone(weblog.parse_line("garbage"))


class MonitorTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.store = Store(str(self.dir / "ns.db"))
        self.m = Monitor(self.store)

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def test_alerts_are_not_repeated_when_a_capture_is_read_again(self):
        lab.make_capture(self.dir / "lab.pcap")
        first = self.m.analyze_capture(self.dir / "lab.pcap")
        self.assertEqual(len(first["alerts"]), 5)
        self.assertEqual(self.m.analyze_capture(self.dir / "lab.pcap")["alerts"], [])
        st = self.m.status()
        self.assertEqual(st["open"], 5)
        self.m.acknowledge(st["alerts"][0]["id"])
        self.assertEqual(self.m.status()["open"], 4)

    def test_logs_are_read_incrementally(self):
        log = self.dir / "access.log"
        lab.make_weblog(log)
        first = self.m.analyze_log(log)
        self.assertEqual(len(first["alerts"]), 4)
        again = self.m.analyze_log(log)
        self.assertEqual((again["requests"], again["alerts"]), (0, []))
        with open(log, "a", encoding="utf-8") as f:
            f.write('{"ts": 1797760800, "request": {"client_ip": "198.51.100.30", "method": "GET", "uri": "/"}, "status": 200}\n{"ts": 17977')  # half a line
        self.assertEqual(self.m.analyze_log(log)["requests"], 1)
        log.write_text('{"ts": 1797760900, "request": {"client_ip": "198.51.100.31", "method": "GET", "uri": "/"}, "status": 200}\n', encoding="utf-8")
        self.assertEqual(self.m.analyze_log(log)["requests"], 1)  # rotated: read from the start

    def test_cli(self):
        db = ["--db", str(self.dir / "cli.db")]
        self.assertEqual(main(db + ["lab", "capture", str(self.dir / "c.pcap")]), 0)
        self.assertEqual(main(db + ["analyze", str(self.dir / "c.pcap")]), 2)
        self.assertEqual(main(db + ["analyze", str(self.dir / "missing.pcap")]), 1)


if __name__ == "__main__":
    unittest.main()
