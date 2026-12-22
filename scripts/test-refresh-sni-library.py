#!/usr/bin/env python3
"""Offline fixtures for scripts/refresh-sni-library.py.

Run: python3 scripts/test-refresh-sni-library.py
No network: every probe result is injected, so these fixtures prove
the keep/drop classification and the fail-closed write gate only.
The live DoH+TLS sweep is exercised by the refresh run itself.
"""
import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location(
    "refresh_sni_library", ROOT / "scripts" / "refresh-sni-library.py"
)
mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mod)

GOOD_TLS = {"ok": True, "version": "TLSv1.3", "alpn": "h2", "error": ""}


class ParseCandidates(unittest.TestCase):
    def test_comments_blanks_dupes_and_case(self):
        text = "# header\n\nWWW.Example.COM\nwww.example.com\napi.example.com # trailing\n"
        self.assertEqual(
            mod.parse_candidates(text),
            ["api.example.com", "www.example.com"],
        )

    def test_invalid_shapes_dropped(self):
        text = "localhost\n-bad.example.com\nok.example.com\nbad..example.com\n"
        self.assertEqual(mod.parse_candidates(text), ["ok.example.com"])


class Classify(unittest.TestCase):
    def test_keep_only_full_pass(self):
        keep, reason = mod.classify(0, ["93.184.216.34"], dict(GOOD_TLS))
        self.assertTrue(keep, reason)
        self.assertEqual(reason, "keep")

    def test_dead_name_nxdomain_dropped(self):
        # The 2026-11-29 library defect: synthetic api./www. variants
        # that never existed. NXDOMAIN must never reach the library.
        keep, reason = mod.classify(3, [], None)
        self.assertFalse(keep)
        self.assertEqual(reason, "nxdomain")

    def test_no_address_dropped(self):
        keep, reason = mod.classify(0, [], None)
        self.assertFalse(keep)
        self.assertEqual(reason, "no-address")

    def test_doh_error_is_not_a_keep_and_not_dead(self):
        keep, reason = mod.classify(None, [], None)
        self.assertFalse(keep)
        self.assertEqual(reason, "doh-error")

    def test_private_answer_poisons_whole_name(self):
        # Mirror src/probe.rs sni_choose_public_ip: one non-public
        # answer refuses the name even beside a public one.
        keep, reason = mod.classify(
            0, ["93.184.216.34", "192.168.1.1"], dict(GOOD_TLS)
        )
        self.assertFalse(keep)
        self.assertEqual(reason, "non-public-answer")

    def test_cert_failure_dropped(self):
        tls = {"ok": False, "version": "", "alpn": "", "error": "cert"}
        keep, reason = mod.classify(0, ["93.184.216.34"], tls)
        self.assertFalse(keep)
        self.assertEqual(reason, "tls-failed")

    def test_tls12_only_dropped(self):
        tls = dict(GOOD_TLS, version="TLSv1.2")
        keep, reason = mod.classify(0, ["93.184.216.34"], tls)
        self.assertFalse(keep)
        self.assertEqual(reason, "not-tls13")

    def test_http11_only_dropped(self):
        # health.rs sni_fit_tier: ALPN != h2 is tier D, never safe.
        tls = dict(GOOD_TLS, alpn="http/1.1")
        keep, reason = mod.classify(0, ["93.184.216.34"], tls)
        self.assertFalse(keep)
        self.assertEqual(reason, "not-h2")


class WriteGate(unittest.TestCase):
    def test_network_outage_must_not_wipe_library(self):
        # Mostly doh-error (outage/rate-limit) => refuse to write.
        counts = {"keep": 10, "doh-error": 4000, "nxdomain": 78}
        self.assertIsNotNone(mod.write_gate_error(4088, counts))

    def test_implausibly_small_keep_set_refused(self):
        counts = {"keep": 20, "nxdomain": 4068}
        self.assertIsNotNone(mod.write_gate_error(4088, counts))

    def test_healthy_sweep_passes_gate(self):
        counts = {"keep": 900, "nxdomain": 2500, "no-address": 688}
        self.assertIsNone(mod.write_gate_error(4088, counts))


class Render(unittest.TestCase):
    def test_render_header_records_provenance(self):
        out = mod.render_candidates(
            ["www.example.com"], "2026-12-21", 4088,
            {"keep": 1, "nxdomain": 4087},
        )
        self.assertIn("2026-12-21", out)
        self.assertIn("scripts/refresh-sni-library.py", out)
        self.assertTrue(out.rstrip().endswith("www.example.com"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
