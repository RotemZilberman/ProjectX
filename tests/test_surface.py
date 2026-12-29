"""Test how the parts of one surface are found and checked. Link tables stand in for real binaries."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from tools.px_training import campaign, elf, surface

# name: (needed libraries, imports, text inside the file)
FILES = {
    "usr/sbin/sipd": (["libpjsip.so", "libcfg.so", "libc.so.6"], {"recvfrom", "bind"}, "SIP/2.0 200 OK\0/var/run/call.sock\0/usr/bin/ringer\0"),
    "usr/lib/libpjsip.so": ([], set(), "sip:"), "usr/lib/libcfg.so": ([], set(), ""), "usr/lib/libc.so.6": ([], set(), ""),
    "usr/bin/callctl": ([], {"recvmsg"}, "/var/run/call.sock\0"), "usr/bin/ringer": ([], set(), ""),
    "usr/sbin/httpd": ([], {"accept"}, "HTTP/1.1 200 OK\0"), "usr/bin/gossip": ([], set(), "gossip")}


class SurfaceTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.target = Path(folder.name).resolve()
        self.base = self.target / "work/rootfs"
        for name, (_, _, text) in FILES.items():
            self.write(name, f"\x7fELF{name}\0{text}")
        self.write("etc/init.d/rcS", "#!/bin/sh\n/usr/sbin/sipd\n/usr/bin/callctl\n/usr/sbin/httpd\n")
        self.write("etc/voice.conf", "# 5060\nport = 5060\n")

    def write(self, name, text):
        (self.base / name).parent.mkdir(parents=True, exist_ok=True)
        (self.base / name).write_text(text)

    def scan(self, wanted):
        def links(raw):
            needed, imports, _ = FILES[raw[4:].split(b"\0")[0].decode()]
            return {"needed": needed, "imports": imports, "exports": set(), "loads_plugins": False, "shared": b".so" in raw.split(b"\0")[0]}
        with mock.patch.object(elf, "links", links), mock.patch.object(elf, "load_address", return_value=0):
            return surface.scan(self.base, wanted)

    def test_finds_every_part_of_sip(self):
        found = self.scan("SIP")
        self.assertEqual({n for n, r in found.items() if r["direct"]}, {"usr/sbin/sipd", "usr/lib/libpjsip.so"})
        # The settings library, the program behind the shared socket, the helper, the settings file and the start script.
        self.assertEqual({n for n, r in found.items() if not r["direct"]},
                         {"usr/lib/libcfg.so", "usr/bin/callctl", "usr/bin/ringer", "etc/voice.conf", "etc/init.d/rcS"})
        self.assertIn("shares /var/run/call.sock with usr/sbin/sipd", found["usr/bin/callctl"]["why"])

    def test_without_a_surface_every_started_service_counts(self):
        self.assertEqual({n for n, r in self.scan(None).items() if r["direct"]}, {"usr/sbin/sipd", "usr/sbin/httpd", "usr/bin/callctl"})

    def test_the_map_is_checked(self):
        found, row = self.scan("sip"), {"file": "usr/sbin/sipd", "role": "handler", "kind": "shipped", "why": "Listens on 5060"}

        def read(components, left_out=(), name="sip"):
            surface.path(self.target).write_text(json.dumps({"surface": name, "components": components, "left_out": dict(left_out)}))
            return surface.read(self.target, self.base, "sip", found)

        with self.assertRaisesRegex(ValueError, "usr/lib/libpjsip.so"):
            read([row])
        library = {**row, "file": "usr/lib/libpjsip.so"}
        self.assertEqual(len(read([row, library])["components"]), 2)
        self.assertTrue(read([row], {"usr/lib/libpjsip.so": "Not used"}))
        for change, text in (({"kind": "mock"}, "must run as shipped"), ({"file": "../../x"}, "not a file"), ({"file": "/etc/passwd"}, "not a file"), ({"role": "x"}, "Each component")):
            with self.assertRaisesRegex(ValueError, text):
                read([{**row, **change}, library])
        with self.assertRaisesRegex(ValueError, "at least one handler"):
            read([{**row, "role": "support"}, {**library, "role": "support"}])
        with self.assertRaisesRegex(ValueError, "surface must be sip"):
            read([row, library], name="http")

    def test_the_lab_must_cover_the_whole_surface(self):
        parts = [{"file": "usr/sbin/sipd", "role": "handler", "kind": "shipped", "why": "x"}, {"file": "usr/bin/callctl", "role": "support", "kind": "mock", "why": "x"},
                 {"file": "etc/voice.conf", "role": "support", "kind": "shipped", "why": "x"}]
        data, stand_in = {"surface": "sip", "components": parts}, {"file": "mocks/call.py", "kind": "mock", "why": "Replaces usr/bin/callctl, which needs a DSP"}
        self.assertIn("usr/sbin/sipd", surface.gap(data, {"components": []}, []))
        self.assertIn("usr/bin/callctl", surface.gap(data, {"components": []}, ["usr/sbin/sipd"]))
        self.assertIsNone(surface.gap(data, {"components": [stand_in]}, ["usr/sbin/sipd"]))
        self.assertIsNotNone(surface.gap(data, {"components": [{**stand_in, "why": "Replaces usr/bin/callctl2"}]}, ["usr/sbin/sipd"]))
        # A stand-in never counts for the code under study.
        self.assertIsNotNone(surface.gap(data, {"components": [{**stand_in, "why": "Replaces usr/sbin/sipd"}, stand_in]}, []))
        self.assertIsNone(surface.gap(None, {"components": []}, []))

    def test_an_agent_cannot_shorten_the_checked_list(self):
        run = campaign.Campaign.__new__(campaign.Campaign)
        run.target, run.state = self.target, {"surface": "sip", "surface_map": {"surface": "sip", "components": [1]}}
        surface.path(self.target).write_text('{"surface": "sip", "components": [], "left_out": {}}')
        self.assertEqual(run.surface_map()["components"], [1])
        run.state["surface"] = "http"
        self.assertIsNone(run.surface_map())

    def test_odd_names_are_refused(self):
        for wanted in ("", "!", "x" * 100):
            with self.assertRaises(ValueError):
                surface.words(wanted)


if __name__ == "__main__":
    unittest.main()
