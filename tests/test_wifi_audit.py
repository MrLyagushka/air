import struct
import sys
import tempfile
import unittest
from argparse import Namespace
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import wifi_audit
from wifi_audit import (DISCOVERY, CapWatcher, WeightedScheduler, apply_filters,
                        build_hashcat_args, channel_weights, check_cap, crack_cap,
                        detect_wireless, essid_from_hashline, handshake_alerts,
                        kill_iface_supplicant, mask_len, merge_aps, merge_clients,
                        parse_aircrack_handshakes, parse_ap_csv, parse_clients_csv,
                        sanitize, with_discovery)

BSSID = bytes.fromhex("aabbccddeeff")
CLIENT = bytes.fromhex("112233445566")
BSSID_STR = "aa:bb:cc:dd:ee:ff"

CSV_SAMPLE = """BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key
AA:BB:CC:DD:EE:FF, 2026-12-09 10:00:00, 2026-12-09 10:00:05, 6, 130, WPA2, CCMP, PSK, -45, 10, 0, 0.0.0.0, 8, MyHome,
11:22:33:44:55:66, 2026-12-09 10:00:00, 2026-12-09 10:00:05, 36, 360, WPA2, CCMP, PSK, -70, 5, 0, 0.0.0.0, 5, Office,
00:00:00:00:00:01, 2026-12-09 10:00:00, 2026-12-09 10:00:05, 11, 54, OPN, , , -1, 2, 0, 0.0.0.0, 0, ,

Station MAC, First time seen, Last time seen, Power, # packets, BSSID, Probed ESSIDs
DE:AD:BE:EF:00:01, 2026-12-09 10:00:00, 2026-12-09 10:00:05, -50, 3, AA:BB:CC:DD:EE:FF, MyHome
"""


def radiotap():
    return b"\x00\x00\x08\x00\x00\x00\x00\x00"


def data_frame(fc1, addr1, addr2, addr3, eapol=True):
    hdr = bytes([0x08, fc1]) + b"\x00\x00" + addr1 + addr2 + addr3 + b"\x00\x00"
    payload = b"\xaa\xaa\x03\x00\x00\x00\x88\x8e\x01\x00\x00\x05" if eapol else b"\x08\x00" + b"\x00" * 20
    return hdr + payload


def pcap_global():
    return struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 127)


def pcap_record(pkt):
    return struct.pack("<IIII", 0, 0, len(pkt), len(pkt)) + pkt


def filters(**kw):
    base = dict(bssid=None, channel=None, essid=None, min_power=None, band="both")
    base.update(kw)
    return Namespace(**base)


class TestCsv(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "scan-01.csv"
        self.path.write_text(CSV_SAMPLE)

    def tearDown(self):
        self.tmp.cleanup()

    def test_parse(self):
        aps = parse_ap_csv(self.path)
        self.assertEqual(len(aps), 3)
        self.assertEqual(aps[0]["bssid"], "AA:BB:CC:DD:EE:FF")
        self.assertEqual(aps[0]["essid"], "MyHome")
        self.assertEqual(aps[0]["channel"], 6)
        self.assertEqual(aps[0]["power"], -45)
        self.assertEqual(aps[2]["power"], -1)

    def test_missing_file(self):
        self.assertEqual(parse_ap_csv(Path(self.tmp.name) / "nope.csv"), [])

    def test_filters(self):
        aps = parse_ap_csv(self.path)
        self.assertEqual(len(apply_filters(aps, filters(bssid="aa:bb"))), 1)
        self.assertEqual(len(apply_filters(aps, filters(essid="off"))), 1)
        self.assertEqual(len(apply_filters(aps, filters(channel=36))), 1)
        self.assertEqual(len(apply_filters(aps, filters(min_power=-60))), 1)
        self.assertEqual(len(apply_filters(aps, filters(band="2.4"))), 2)
        self.assertEqual(len(apply_filters(aps, filters(band="5"))), 1)
        self.assertEqual(apply_filters(aps, filters())[0]["bssid"], "AA:BB:CC:DD:EE:FF")


class TestCapWatcher(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "x-01.cap"

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, data):
        with open(self.path, "ab") as f:
            f.write(data)

    def test_from_ds(self):
        pkt = radiotap() + data_frame(0x02, CLIENT, BSSID, CLIENT)
        self.write(pcap_global() + pcap_record(pkt))
        w = CapWatcher(self.path)
        self.assertEqual(w.poll(), {BSSID_STR: 1})
        self.assertEqual(w.poll(), {})

    def test_to_ds(self):
        pkt = radiotap() + data_frame(0x01, BSSID, CLIENT, BSSID)
        self.write(pcap_global() + pcap_record(pkt) * 1)
        w = CapWatcher(self.path)
        self.assertEqual(w.poll(), {BSSID_STR: 1})

    def test_non_eapol_ignored(self):
        pkt = radiotap() + data_frame(0x02, CLIENT, BSSID, CLIENT, eapol=False)
        self.write(pcap_global() + pcap_record(pkt))
        w = CapWatcher(self.path)
        self.assertEqual(w.poll(), {})
        self.assertEqual(w.counts, {})

    def test_incremental(self):
        pkt = radiotap() + data_frame(0x02, CLIENT, BSSID, CLIENT)
        blob = pcap_global() + pcap_record(pkt)
        self.write(blob[:30])
        w = CapWatcher(self.path)
        self.assertEqual(w.poll(), {})
        self.write(blob[30:])
        self.assertEqual(w.poll(), {BSSID_STR: 1})

    def test_two_frames(self):
        pkt = radiotap() + data_frame(0x02, CLIENT, BSSID, CLIENT)
        self.write(pcap_global())
        w = CapWatcher(self.path)
        w.poll()
        self.write(pcap_record(pkt))
        w.poll()
        self.write(pcap_record(pkt))
        self.assertEqual(w.poll(), {BSSID_STR: 2})
        self.assertEqual(w.counts[BSSID_STR], 2)

    def test_plain_80211_linktype(self):
        # драйверы без radiotap: airodump пишет linktype 105 (чистый 802.11)
        pkt = data_frame(0x02, CLIENT, BSSID, CLIENT)
        self.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 105)
                   + pcap_record(pkt))
        w = CapWatcher(self.path)
        self.assertEqual(w.poll(), {BSSID_STR: 1})

    def test_plain_80211_qos(self):
        hdr = (bytes([0x88, 0x0A]) + b"\x3a\x01" + CLIENT + BSSID + BSSID
               + b"\x00\x00" + b"\x00\x00")
        pkt = hdr + b"\xaa\xaa\x03\x00\x00\x00\x88\x8e\x01\x03\x00\x5f"
        self.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 105)
                   + pcap_record(pkt))
        w = CapWatcher(self.path)
        self.assertEqual(w.poll(), {BSSID_STR: 1})


class TestSanitize(unittest.TestCase):
    def test_sanitize(self):
        self.assertEqual(sanitize("My Home/5G"), "My_Home_5G")
        self.assertEqual(sanitize(""), "net")


class TestCaptureAllSmoke(unittest.TestCase):
    def run_mode(self, **extra):
        with tempfile.TemporaryDirectory() as d:
            ctx = wifi_audit.Ctx("fake0", d)
            ctx.mon = "fake0mon"
            args = Namespace(band="both", dwell=0.5, uniform=False)
            for k, v in extra.items():
                setattr(args, k, v)
            with patch.object(wifi_audit, "spawn",
                              return_value=MagicMock(**{"poll.return_value": 0})), \
                 patch.object(wifi_audit, "stop_proc"), \
                 patch.object(wifi_audit, "run", return_value=MagicMock(returncode=0)), \
                 patch.object(wifi_audit, "getkey", return_value="q"), \
                 patch.object(wifi_audit, "RawKeys"), \
                 patch.object(wifi_audit.time, "sleep"):
                wifi_audit.capture_all_mode([ctx], args)

    def test_weighted_loop(self):
        self.run_mode()

    def test_uniform_loop(self):
        self.run_mode(uniform=True)


class TestClients(unittest.TestCase):
    def test_parse_clients(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "x-01.csv"
            path.write_text(CSV_SAMPLE)
            self.assertEqual(parse_clients_csv(path), {"AA:BB:CC:DD:EE:FF": 1})

    def test_unassociated_ignored(self):
        text = CSV_SAMPLE.replace(
            "DE:AD:BE:EF:00:01, 2026-12-09 10:00:00, 2026-12-09 10:00:05, -50, 3, AA:BB:CC:DD:EE:FF, MyHome",
            "DE:AD:BE:EF:00:01, 2026-12-09 10:00:00, 2026-12-09 10:00:05, -50, 3, AA:BB:CC:DD:EE:FF, MyHome\n"
            "DE:AD:BE:EF:00:02, 2026-12-09 10:00:00, 2026-12-09 10:00:05, -55, 2, (not associated), Probe\n"
            "DE:AD:BE:EF:00:03, 2026-12-09 10:00:00, 2026-12-09 10:00:05, -55, 2, AA:BB:CC:DD:EE:FF, MyHome")
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "x-01.csv"
            path.write_text(text)
            self.assertEqual(parse_clients_csv(path), {"AA:BB:CC:DD:EE:FF": 2})

    def test_missing_file(self):
        self.assertEqual(parse_clients_csv(Path("/nonexistent/x.csv")), {})


class TestScheduler(unittest.TestCase):
    def test_proportional_visits(self):
        s = WeightedScheduler()
        s.set_weights({1: 10, 6: 3, 11: 1})
        for _ in range(140):
            s.next_channel()
        self.assertEqual(s.visits, {1: 100, 6: 30, 11: 10})

    def test_empty(self):
        s = WeightedScheduler()
        self.assertIsNone(s.next_channel())

    def test_drop_and_update(self):
        s = WeightedScheduler()
        s.set_weights({1: 5, 6: 1})
        s.drop(6)
        self.assertEqual(s.next_channel(), 1)
        s.set_weights({6: 2})
        self.assertEqual(s.next_channel(), 6)

    def test_channel_weights(self):
        aps = [
            {"bssid": "AA:BB:CC:DD:EE:FF", "channel": 6},
            {"bssid": "11:22:33:44:55:66", "channel": 6},
            {"bssid": "00:00:00:00:00:01", "channel": 36},
        ]
        clients = {"AA:BB:CC:DD:EE:FF": 4, "11:22:33:44:55:66": 2}
        self.assertEqual(channel_weights(aps, clients), {6: 8, 36: 1})


class TestDiscovery(unittest.TestCase):
    def test_ten_percent(self):
        w = with_discovery({6: 80, 36: 10})
        self.assertEqual(w[DISCOVERY], 10)
        self.assertEqual(w[DISCOVERY] * 100 // sum(w.values()), 10)

    def test_empty(self):
        self.assertEqual(with_discovery({}), {})

    def test_min_weight(self):
        self.assertEqual(with_discovery({6: 1})[DISCOVERY], 1)

    def test_scheduler_proportion(self):
        s = WeightedScheduler()
        s.set_weights({6: 9, DISCOVERY: 1})
        for _ in range(100):
            s.next_channel()
        self.assertEqual(s.visits, {6: 90, DISCOVERY: 10})

    def test_discovery_hop_in_loop(self):
        t = [0.0]

        def fake_time():
            t[0] += 0.25
            return t[0]

        aps = [{"bssid": "AA:BB:CC:DD:EE:FF", "essid": "X", "channel": 6, "power": -50}]
        with tempfile.TemporaryDirectory() as d:
            ctx = wifi_audit.Ctx("fake0", d)
            ctx.mon = "fake0mon"
            args = Namespace(band="both", dwell=0.5, uniform=False)
            with patch.object(wifi_audit, "spawn",
                              return_value=MagicMock(**{"poll.return_value": 0})) as fake_spawn, \
                 patch.object(wifi_audit, "stop_proc"), \
                 patch.object(wifi_audit, "run", return_value=MagicMock(returncode=0)), \
                 patch.object(wifi_audit, "parse_ap_csv", return_value=aps), \
                 patch.object(wifi_audit, "parse_station_pairs",
                              return_value={"DE:AD:BE:EF:00:01": "AA:BB:CC:DD:EE:FF"}), \
                 patch.object(wifi_audit, "getkey", side_effect=[None] * 200 + ["q"] * 5), \
                 patch.object(wifi_audit, "RawKeys"), \
                 patch.object(wifi_audit.time, "time", side_effect=fake_time), \
                 patch.object(wifi_audit.time, "sleep"):
                wifi_audit.capture_all_mode([ctx], args)
            channels = [c.args[0][-1] for c in fake_spawn.call_args_list
                        if c.args[0][:2] == ["iw", "dev"]]
            self.assertIn("2", channels)


class TestAlerts(unittest.TestCase):
    def test_thresholds_and_once(self):
        alerted = {}
        names = {BSSID_STR: "MyHome"}
        self.assertEqual(handshake_alerts({BSSID_STR: 1}, alerted, names), [])
        fresh = handshake_alerts({BSSID_STR: 2}, alerted, names)
        self.assertEqual(fresh, [("MyHome", BSSID_STR, "вероятное рукопожатие", 2)])
        self.assertEqual(handshake_alerts({BSSID_STR: 3}, alerted, names), [])
        fresh = handshake_alerts({BSSID_STR: 4}, alerted, names)
        self.assertEqual(fresh, [("MyHome", BSSID_STR, "ПОЛНОЕ рукопожатие", 4)])
        self.assertEqual(handshake_alerts({BSSID_STR: 8}, alerted, names), [])

    def test_hidden_name(self):
        fresh = handshake_alerts({BSSID_STR: 2}, {}, {})
        self.assertEqual(fresh[0][0], "<hidden>")


AIRCRACK_OUT = """Reading packets, please wait...

   #  BSSID              ESSID                     Encryption

   1  AA:BB:CC:DD:EE:FF  MyHome                    WPA (1 handshake)
   2  11:22:33:44:55:66  Office                    WPA (0 handshake, PMKID)

Index number of target network ?
"""


class TestCheckCap(unittest.TestCase):
    def test_parse_aircrack(self):
        nets = parse_aircrack_handshakes(AIRCRACK_OUT)
        self.assertEqual(len(nets), 2)
        self.assertEqual(nets[0]["bssid"], "AA:BB:CC:DD:EE:FF")
        self.assertEqual(nets[0]["essid"], "MyHome")
        self.assertEqual(nets[0]["handshakes"], 1)
        self.assertFalse(nets[0]["pmkid"])
        self.assertEqual(nets[1]["handshakes"], 0)
        self.assertTrue(nets[1]["pmkid"])

    def make_cap(self, d, frames=2):
        path = Path(d) / "x-01.cap"
        pkt = radiotap() + data_frame(0x02, CLIENT, BSSID, CLIENT)
        path.write_bytes(pcap_global() + pcap_record(pkt) * frames)
        return path

    def test_handshake_found(self):
        with tempfile.TemporaryDirectory() as d:
            path = self.make_cap(d)
            fake = MagicMock(stdout=AIRCRACK_OUT, stderr="")
            with patch.object(wifi_audit.subprocess, "run", return_value=fake):
                self.assertEqual(check_cap(path), 0)

    def test_no_handshake(self):
        with tempfile.TemporaryDirectory() as d:
            path = self.make_cap(d, frames=1)
            out = AIRCRACK_OUT.replace("WPA (1 handshake)", "WPA (0 handshake)")
            out = out.replace("WPA (0 handshake, PMKID)", "WPA (0 handshake)")
            fake = MagicMock(stdout=out, stderr="")
            with patch.object(wifi_audit.subprocess, "run", return_value=fake):
                self.assertEqual(check_cap(path), 1)

    def test_fallback_eapol(self):
        with tempfile.TemporaryDirectory() as d:
            path = self.make_cap(d, frames=2)
            fake = MagicMock(stdout="No networks found", stderr="")
            with patch.object(wifi_audit.subprocess, "run", return_value=fake):
                self.assertEqual(check_cap(path), 0)

    def test_missing_file(self):
        self.assertEqual(check_cap(Path("/nonexistent/x.cap")), 2)


class TestGetkey(unittest.TestCase):
    def read_key(self, raw):
        with patch.object(wifi_audit.sys.stdin, "fileno", return_value=0), \
             patch.object(wifi_audit.select, "select", return_value=([0], [], [])), \
             patch.object(wifi_audit.os, "read", return_value=raw):
            return wifi_audit.getkey(0)

    def test_invalid_byte_no_crash(self):
        self.assertEqual(self.read_key(b"\xb9"), "\ufffd")

    def test_ascii(self):
        self.assertEqual(self.read_key(b"q"), "q")

    def test_cyrillic(self):
        self.assertEqual(self.read_key("й".encode()), "й")


class TestSchedulerExclusion(unittest.TestCase):
    def test_exclude_keeps_proportions(self):
        s = WeightedScheduler()
        s.set_weights({1: 10, 6: 3, 11: 1})
        for _ in range(100):
            self.assertNotEqual(s.next_channel(exclude={1}), 1)
        self.assertEqual(s.visits, {6: 75, 11: 25})

    def test_allowed_band(self):
        s = WeightedScheduler()
        s.set_weights({6: 5, 36: 5})
        for _ in range(20):
            self.assertEqual(s.next_channel(allowed={6}), 6)

    def test_all_occupied(self):
        s = WeightedScheduler()
        s.set_weights({6: 1})
        self.assertIsNone(s.next_channel(exclude={6}))

    def test_discovery_not_filtered_by_allowed(self):
        s = WeightedScheduler()
        s.set_weights({6: 9, DISCOVERY: 1})
        picks = [s.next_channel(allowed={6}) for _ in range(100)]
        self.assertEqual(picks.count(DISCOVERY), 10)


class TestMerge(unittest.TestCase):
    def test_merge_aps_best_power(self):
        with tempfile.TemporaryDirectory() as d:
            p1, p2 = Path(d) / "a.csv", Path(d) / "b.csv"
            p1.write_text(CSV_SAMPLE)
            p2.write_text(CSV_SAMPLE.replace("-45", "-30"))
            aps = merge_aps([p1, p2])
            self.assertEqual(len(aps), 3)
            home = next(a for a in aps if a["bssid"] == "AA:BB:CC:DD:EE:FF")
            self.assertEqual(home["power"], -30)

    def test_merge_clients_dedup_station(self):
        with tempfile.TemporaryDirectory() as d:
            p1, p2 = Path(d) / "a.csv", Path(d) / "b.csv"
            p1.write_text(CSV_SAMPLE)
            p2.write_text(CSV_SAMPLE)
            self.assertEqual(merge_clients([p1, p2]), {"AA:BB:CC:DD:EE:FF": 1})


class TestDetect(unittest.TestCase):
    def make_iface(self, base, name, kind, phy):
        d = base / name
        d.mkdir()
        if kind == "wireless":
            (d / "wireless").mkdir()
        (d / "type").write_text("803" if kind == "monitor" else "1")
        (base / Path(phy).name).mkdir(exist_ok=True)
        (d / "phy80211").symlink_to(phy)

    def test_dedup_same_phy(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            self.make_iface(base, "wlp1s0", "wireless", "../phy0")
            self.make_iface(base, "wlp1s0mon", "monitor", "../phy0")
            self.assertEqual(detect_wireless(base), ["wlp1s0"])

    def test_leftover_monitor_detected(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            self.make_iface(base, "wlp1s0mon", "monitor", "../phy0")
            self.assertEqual(detect_wireless(base), ["wlp1s0mon"])

    def test_two_adapters_wired_ignored(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            self.make_iface(base, "wlp1s0", "wireless", "../phy0")
            self.make_iface(base, "wlan1", "wireless", "../phy1")
            wired = base / "enp3s0"
            wired.mkdir()
            (wired / "type").write_text("1")
            self.assertEqual(detect_wireless(base), ["wlan1", "wlp1s0"])


class TestRawKeys(unittest.TestCase):
    def test_cbreak_set_and_restored(self):
        with patch.object(wifi_audit.sys.stdin, "fileno", return_value=0), \
             patch.object(wifi_audit.termios, "tcgetattr", return_value=[0, 0, 0, 0]), \
             patch.object(wifi_audit.termios, "tcsetattr") as sa, \
             patch.object(wifi_audit.tty, "setcbreak") as cb:
            with wifi_audit.RawKeys():
                cb.assert_called_once_with(0)
                sa.assert_not_called()
            sa.assert_called_once_with(0, wifi_audit.termios.TCSANOW, [0, 0, 0, 0])

    def test_ask_enables_canonical_and_restores(self):
        with patch.object(wifi_audit.sys.stdin, "fileno", return_value=0), \
             patch.object(wifi_audit.termios, "tcgetattr", return_value=[0, 0, 0, 0]), \
             patch.object(wifi_audit.termios, "tcsetattr") as sa, \
             patch("builtins.input", return_value="5"):
            self.assertEqual(wifi_audit.ask("Номер", "0"), "5")
        self.assertEqual(sa.call_count, 2)
        mode = sa.call_args_list[0].args[2]
        self.assertTrue(mode[3] & wifi_audit.termios.ICANON)
        self.assertEqual(sa.call_args_list[1].args[2], [0, 0, 0, 0])


class TestMultiCapture(unittest.TestCase):
    def run_multi(self, **extra):
        t = [0.0]

        def fake_time():
            t[0] += 0.25
            return t[0]

        aps = [{"bssid": "AA:BB:CC:DD:EE:FF", "essid": "X", "channel": 6, "power": -50},
               {"bssid": "11:22:33:44:55:66", "essid": "Y", "channel": 11, "power": -60}]
        with tempfile.TemporaryDirectory() as d:
            ctxs = []
            for iface in ("fake0", "fake1"):
                c = wifi_audit.Ctx(iface, d)
                c.mon = iface + "mon"
                ctxs.append(c)
            args = Namespace(band="2.4", dwell=0.5, uniform=False)
            for k, v in extra.items():
                setattr(args, k, v)
            with patch.object(wifi_audit, "spawn",
                              return_value=MagicMock(**{"poll.return_value": 0})) as fake_spawn, \
                 patch.object(wifi_audit, "stop_proc"), \
                 patch.object(wifi_audit, "run", return_value=MagicMock(returncode=0)) as fake_run, \
                 patch.object(wifi_audit, "parse_ap_csv", return_value=aps), \
                 patch.object(wifi_audit, "parse_station_pairs",
                              return_value={"DE:AD:BE:EF:00:01": "AA:BB:CC:DD:EE:FF"}), \
                 patch.object(wifi_audit, "getkey", side_effect=[None] * 300 + ["q"] * 5), \
                 patch.object(wifi_audit, "RawKeys"), \
                 patch.object(wifi_audit.time, "time", side_effect=fake_time), \
                 patch.object(wifi_audit.time, "sleep"):
                wifi_audit.capture_all_mode(ctxs, args)
            return fake_spawn.call_args_list, fake_run.call_args_list

    def test_no_channel_collision(self):
        spawn_calls, _ = self.run_multi()
        state = {}
        for c in spawn_calls:
            cmd = c.args[0]
            if cmd[0] == "airodump-ng" and "--channel" in cmd:
                state[cmd[-1]] = cmd[cmd.index("--channel") + 1]
        self.assertEqual(len(state), 2)
        for c in spawn_calls:
            cmd = c.args[0]
            if cmd[:2] != ["iw", "dev"]:
                continue
            mon, ch = cmd[2], cmd[-1]
            self.assertNotIn(ch, [v for k, v in state.items() if k != mon])
            state[mon] = ch

    def test_uniform_multi_uses_weighted(self):
        spawn_calls, _ = self.run_multi(uniform=True)
        self.assertTrue(any(c.args[0][:2] == ["iw", "dev"] for c in spawn_calls))


HASHLINE = "WPA*02*mic*504f3b63bfbc*aabbccddeeff*4d79486f6d65*anonce*eapol"


class TestHashcat(unittest.TestCase):
    def args(self, **kw):
        base = dict(attack="digits", min_len=8, max_len=8, mask=None,
                    charset1=None, charset2=None, charset3=None, charset4=None,
                    wordlist=None, rules=None, workload=4, out="captures")
        base.update(kw)
        return Namespace(**base)

    def test_essid_from_hashline(self):
        self.assertEqual(essid_from_hashline(HASHLINE), "MyHome")
        self.assertEqual(essid_from_hashline("garbage"), "")

    def test_mask_len(self):
        self.assertEqual(mask_len("?d" * 8), 8)
        self.assertEqual(mask_len("abc?d?d?d?d?d"), 8)
        self.assertEqual(mask_len("?1?1?d?d"), 4)

    def test_wpa_length_validation(self):
        with tempfile.TemporaryDirectory() as d:
            cap = self.make_cap(d)
            self.assertEqual(crack_cap([str(cap)], self.args(min_len=4, max_len=4)), 2)
            self.assertEqual(crack_cap([str(cap)], self.args(attack="mask", mask="?d?d?d")), 2)

    def test_digits_default(self):
        hc = build_hashcat_args(self.args(), "h.22000", "out.txt")
        self.assertIn("?d" * 8, hc)
        self.assertEqual(hc[hc.index("-a") + 1], "3")
        self.assertEqual(hc[hc.index("-w") + 1], "4")
        self.assertNotIn("--increment", hc)

    def test_digits_increment(self):
        hc = build_hashcat_args(self.args(min_len=4, max_len=10), "h", "o")
        self.assertIn("?d" * 10, hc)
        self.assertEqual(hc[hc.index("--increment-min") + 1], "4")
        self.assertEqual(hc[hc.index("--increment-max") + 1], "10")

    def test_mask_charsets(self):
        hc = build_hashcat_args(self.args(attack="mask", mask="?1?1?d?d", charset1="abc"), "h", "o")
        self.assertIn("?1?1?d?d", hc)
        self.assertEqual(hc[hc.index("-1") + 1], "abc")

    def test_dict_rules(self):
        hc = build_hashcat_args(self.args(attack="dict", wordlist="w.txt", rules="r.rule"), "h", "o")
        self.assertEqual(hc[hc.index("-a") + 1], "0")
        self.assertIn("w.txt", hc)
        self.assertEqual(hc[hc.index("-r") + 1], "r.rule")

    def make_cap(self, d):
        path = Path(d) / "x-01.cap"
        pkt = radiotap() + data_frame(0x02, CLIENT, BSSID, CLIENT)
        path.write_bytes(pcap_global() + pcap_record(pkt) * 4)
        return path

    def run_crack(self, d, rc=0, outfile_content=None):
        cap = self.make_cap(d)
        args = self.args(out=str(Path(d) / "out"))

        def fake_run(cmd, timeout=30):
            if cmd[0] == "hcxpcapngtool":
                Path(cmd[cmd.index("-o") + 1]).write_text(HASHLINE + "\n")
            return MagicMock(returncode=0)

        def fake_hc(cmd, env=None):
            if outfile_content is not None:
                Path(cmd[cmd.index("-o") + 1]).write_text(outfile_content)
            return MagicMock(returncode=rc)

        with patch.object(wifi_audit, "run", side_effect=fake_run), \
             patch.object(wifi_audit.subprocess, "run", side_effect=fake_hc):
            return crack_cap([str(cap)], args)

    def test_cracked(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(self.run_crack(d, rc=0, outfile_content=HASHLINE + ":12345678\n"), 0)

    def test_exhausted(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(self.run_crack(d, rc=1), 1)

    def test_missing_file(self):
        self.assertEqual(crack_cap(["/nonexistent/x.cap"], self.args()), 2)

    def test_no_hashes(self):
        with tempfile.TemporaryDirectory() as d:
            cap = self.make_cap(d)
            args = self.args(out=str(Path(d) / "out"))
            with patch.object(wifi_audit, "run", return_value=MagicMock(returncode=0)):
                self.assertEqual(crack_cap([str(cap)], args), 1)

    def test_unwritable_outdir_fallback(self):
        with tempfile.TemporaryDirectory() as d:
            cap = self.make_cap(d)
            args = self.args(out=str(Path(d) / "out"))

            def fake_run(cmd, timeout=30):
                if cmd[0] == "hcxpcapngtool":
                    Path(cmd[cmd.index("-o") + 1]).write_text(HASHLINE + "\n")
                return MagicMock(returncode=0)

            with patch.object(wifi_audit, "run", side_effect=fake_run), \
                 patch.object(wifi_audit.subprocess, "run", return_value=MagicMock(returncode=1)), \
                 patch.object(wifi_audit.os, "access", return_value=False):
                self.assertEqual(crack_cap([str(cap)], args), 1)


class TestKillSupplicant(unittest.TestCase):
    def test_only_iface_supplicant_killed(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            cases = {
                "100": b"/usr/sbin/wpa_supplicant\0-i\0wlp1s0\0",
                "101": b"/usr/sbin/wpa_supplicant\0-u\0-s\0",
                "102": b"/usr/sbin/wpa_supplicant\0-i\0eth0\0",
                "103": b"/usr/sbin/NetworkManager\0",
                "104": b"/usr/sbin/wpa_supplicant\0-iwlp1s0\0",
                "notpid": b"x\0",
            }
            for pid, cmd in cases.items():
                (base / pid).mkdir()
                (base / pid / "cmdline").write_bytes(cmd)
            with patch.object(wifi_audit.os, "kill") as fake_kill:
                kill_iface_supplicant("wlp1s0", base)
            self.assertEqual(sorted(c.args[0] for c in fake_kill.call_args_list), [100, 104])


class TestSetupMonitor(unittest.TestCase):
    def test_retry_then_success(self):
        ctx = wifi_audit.Ctx("wlp1s0", ".")
        with patch.object(wifi_audit, "run",
                          return_value=MagicMock(returncode=0, stdout="", stderr="")) as fr, \
             patch.object(wifi_audit, "find_monitor", side_effect=[None, None, "wlp1s0mon"]), \
             patch.object(wifi_audit, "kill_iface_supplicant") as ks, \
             patch.object(wifi_audit.shutil, "which", return_value="/usr/bin/nmcli"), \
             patch.object(wifi_audit.time, "sleep"):
            wifi_audit.setup_monitor(ctx)
        self.assertEqual(ctx.mon, "wlp1s0mon")
        ks.assert_called_once_with("wlp1s0")
        cmds = [c.args[0] for c in fr.call_args_list]
        self.assertEqual(cmds[0], ["nmcli", "device", "disconnect", "wlp1s0"])
        self.assertEqual(cmds[1], ["nmcli", "device", "set", "wlp1s0", "managed", "no"])
        self.assertEqual(len([c for c in cmds if c[:2] == ["airmon-ng", "start"]]), 2)

    def test_failure_raises(self):
        ctx = wifi_audit.Ctx("wlp1s0", ".")
        with patch.object(wifi_audit, "run",
                          return_value=MagicMock(returncode=0, stdout="out", stderr="")), \
             patch.object(wifi_audit, "find_monitor", return_value=None), \
             patch.object(wifi_audit, "kill_iface_supplicant"), \
             patch.object(wifi_audit.shutil, "which", return_value=None), \
             patch.object(wifi_audit.time, "sleep"):
            with self.assertRaises(RuntimeError):
                wifi_audit.setup_monitor(ctx)


class TestSetupMonitors(unittest.TestCase):
    def test_partial_failure_continues(self):
        c1, c2 = wifi_audit.Ctx("a", "."), wifi_audit.Ctx("b", ".")
        with patch.object(wifi_audit, "setup_monitor", side_effect=[RuntimeError("fail"), None]):
            self.assertEqual(wifi_audit.setup_monitors([c1, c2]), [c2])

    def test_all_fail_raises(self):
        with patch.object(wifi_audit, "setup_monitor", side_effect=RuntimeError("fail")):
            with self.assertRaises(RuntimeError):
                wifi_audit.setup_monitors([wifi_audit.Ctx("a", ".")])


if __name__ == "__main__":
    unittest.main()
