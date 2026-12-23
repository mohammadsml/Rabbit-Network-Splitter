"""Unit tests for core Linux edition logic (cross-platform, no root or GUI required)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from rabbit_linux.geoip import parse_valid_cidrs
from rabbit_linux.models import (
    BypassProfile,
    DNSServer,
    GeoBypassRule,
    IPValidator,
    RabbitBackup,
    RouteRule,
    RuleStore,
)
from rabbit_linux.network import (
    HOSTS_BEGIN,
    HOSTS_END,
    build_hosts_content,
    compare_versions,
    strip_managed_hosts_block,
)


class TestIPValidator(unittest.TestCase):
    def test_ipv4_and_cidr(self) -> None:
        self.assertTrue(IPValidator.is_valid_ipv4("8.8.8.8"))
        self.assertFalse(IPValidator.is_valid_ipv4("999.1.1.1"))
        self.assertTrue(IPValidator.is_valid_target("192.168.1.0/24"))
        self.assertEqual(IPValidator.normalize_target("192.168.1.55/24"), "192.168.1.0/24")
        self.assertFalse(IPValidator.is_valid_target("10.0.0.0/0"))
        self.assertEqual(IPValidator.classify("10.0.0.1"), ("ip", "10.0.0.1"))

    def test_domains_and_wildcards(self) -> None:
        self.assertTrue(IPValidator.is_valid_domain("https://app.example.com:8443/path"))
        self.assertEqual(IPValidator.extract_host("https://APP.Example.COM:443/test"), "app.example.com")
        self.assertEqual(IPValidator.classify("https://app.example.com/login"), ("domain", "app.example.com"))

        self.assertTrue(IPValidator.is_valid_wildcard_domain("*.ir"))
        self.assertEqual(IPValidator.extract_wildcard_suffix("*.example.com."), "example.com")
        self.assertEqual(IPValidator.extract_wildcard_suffix(".ir"), "ir")
        self.assertEqual(IPValidator.classify("*.ir"), ("wildcard", "*.ir"))
        self.assertFalse(IPValidator.is_valid_wildcard_domain("*.123"))

    def test_country_codes(self) -> None:
        self.assertTrue(IPValidator.is_valid_country_code("IR"))
        self.assertTrue(IPValidator.is_valid_country_code("cn"))
        self.assertFalse(IPValidator.is_valid_country_code("iran"))
        self.assertFalse(IPValidator.is_valid_country_code("12"))


class TestGeoIP(unittest.TestCase):
    def test_parse_valid_cidrs_filters_and_deduplicates(self) -> None:
        sample = """
        # comment line
        192.0.2.0/24
        192.0.2.10/24
        not-a-cidr
        203.0.113.0/24
        198.51.100.1
        """
        self.assertEqual(parse_valid_cidrs(sample), ["192.0.2.0/24", "203.0.113.0/24"])


class TestHostsAndVersions(unittest.TestCase):
    def test_hosts_block_replace_and_strip(self) -> None:
        original = "127.0.0.1 localhost\n::1 localhost\n"
        updated = build_hosts_content(original, ["192.0.2.10 app.example.com"])
        self.assertIn(HOSTS_BEGIN, updated)
        self.assertIn("192.0.2.10 app.example.com", updated)
        self.assertIn(HOSTS_END, updated)

        replaced = build_hosts_content(updated, ["203.0.113.20 api.example.com"])
        self.assertNotIn("app.example.com", replaced)
        self.assertIn("api.example.com", replaced)
        self.assertEqual(replaced.count(HOSTS_BEGIN), 1)

        stripped = strip_managed_hosts_block(replaced)
        self.assertEqual(stripped, original)

    def test_compare_versions(self) -> None:
        self.assertTrue(compare_versions("v1.8.0", "1.7.0"))
        self.assertTrue(compare_versions("1.7.1", "1.7.0"))
        self.assertFalse(compare_versions("v1.7.0", "1.7.0"))
        self.assertFalse(compare_versions("1.6.9", "1.7.0"))
        self.assertTrue(compare_versions("2.0", "1.9.9"))


class TestBackupSchemaRoundTrip(unittest.TestCase):
    def test_macos_compatible_json_schema(self) -> None:
        dns = DNSServer(id="dns-1", name="Google", ip="8.8.8.8", is_auto=False)
        rule = RouteRule(
            id="rule-1",
            target="app.example.com",
            note="Example",
            is_enabled=True,
            use_vpn=False,
            route_via="wifi",
            dns_server_id=dns.id,
            sync_hosts=True,
            resolved_ips=["192.0.2.10"],
        )
        geo = GeoBypassRule(
            id="geo-1",
            country_code="ir",
            name="Iran",
            is_enabled=True,
            route_via="lan",
            cidr_count=1234,
            last_updated="2026-12-23T08:00:00Z",
        )
        profile = BypassProfile(
            id="prof-1",
            name="Office",
            rules=[rule],
            dns_servers=[dns],
            geo_rules=[geo],
        )
        backup = RabbitBackup(version=1, active_profile_id=profile.id, profiles=[profile])

        raw = json.loads(json.dumps(backup.to_dict()))
        # Verify exact macOS camelCase keys
        self.assertIn("activeProfileID", raw)
        self.assertIn("exportedAt", raw)
        p_raw = raw["profiles"][0]
        self.assertIn("dnsServers", p_raw)
        self.assertIn("geoRules", p_raw)
        self.assertEqual(p_raw["rules"][0]["routeVia"], "wifi")
        self.assertEqual(p_raw["rules"][0]["dnsServerID"], "dns-1")
        self.assertEqual(p_raw["rules"][0]["syncHosts"], True)
        self.assertEqual(p_raw["geoRules"][0]["countryCode"], "ir")

        restored = RabbitBackup.from_dict(raw)
        self.assertEqual(restored.active_profile_id, "prof-1")
        self.assertEqual(restored.profiles[0].rules[0].target, "app.example.com")
        self.assertEqual(restored.profiles[0].geo_rules[0].route_via, "lan")

        with tempfile.TemporaryDirectory() as tmp:
            store = RuleStore(base_dir=Path(tmp))
            store.save_profiles(backup)
            loaded = store.load_profiles()
            self.assertIsNotNone(loaded)
            assert loaded is not None
            self.assertEqual(loaded.profiles[0].name, "Office")


class TestLeakCheckAndTraffic(unittest.TestCase):
    def test_format_rate(self) -> None:
        from rabbit_linux.leak_check import format_rate

        self.assertEqual(format_rate(0), "0 bytes/s")
        self.assertEqual(format_rate(976), "976 bytes/s")
        self.assertEqual(format_rate(3072), "3 KB/s")
        self.assertEqual(format_rate(2 * 1024 * 1024), "2.00 MB/s")

    def test_parse_stun_xor_mapped_address(self) -> None:
        import struct
        from rabbit_linux.leak_check import STUN_MAGIC_COOKIE, parse_stun_binding_response

        # Encode 203.0.113.42:54321 as XOR-MAPPED-ADDRESS (0x0020)
        xport = 54321 ^ ((STUN_MAGIC_COOKIE >> 16) & 0xFFFF)
        xip = bytes(
            b ^ ((STUN_MAGIC_COOKIE >> shift) & 0xFF)
            for b, shift in zip((203, 0, 113, 42), (24, 16, 8, 0))
        )
        attr = struct.pack("!HHHH", 0x0020, 8, 0x0001, xport) + xip
        header = struct.pack("!HHI", 0x0101, len(attr), STUN_MAGIC_COOKIE) + (b"\x01" * 12)
        self.assertEqual(parse_stun_binding_response(header + attr), ("203.0.113.42", 54321))

    def test_parse_proc_net_dev(self) -> None:
        from rabbit_linux.leak_check import parse_proc_net_dev

        sample = (
            "Inter-|   Receive                                                |  Transmit\n"
            " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n"
            "    lo: 1000 10 0 0 0 0 0 0 1000 10 0 0 0 0 0 0\n"
            "  wlan0: 50000 50 0 0 0 0 0 0 12000 20 0 0 0 0 0 0\n"
        )
        parsed = parse_proc_net_dev(sample)
        self.assertNotIn("lo", parsed)
        self.assertEqual(parsed["wlan0"], (50000, 12000))


if __name__ == "__main__":
    unittest.main()
