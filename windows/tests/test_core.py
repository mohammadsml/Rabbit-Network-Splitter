import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from rabbit_windows import network as net  # noqa: E402
from rabbit_windows.models import IPValidator, RouteRule  # noqa: E402


class TestWindowsCore(unittest.TestCase):
    def test_cidr_to_network_mask(self):
        self.assertEqual(net.cidr_to_network_mask("192.168.10.5/24"), ("192.168.10.0", "255.255.255.0"))
        self.assertEqual(net.cidr_to_network_mask("1.1.1.1"), ("1.1.1.1", "255.255.255.255"))

    def test_build_route_command_args(self):
        replace_cmd = "route replace 192.168.10.0/24 via 192.168.1.1 dev Wi-Fi"
        args = net.build_route_command_args(replace_cmd, if_map={"Wi-Fi": 12})
        self.assertEqual(args, ["route", "ADD", "192.168.10.0", "MASK", "255.255.255.0", "192.168.1.1", "IF", "12"])
        del_cmd = "route del 1.1.1.1"
        self.assertEqual(net.build_route_command_args(del_cmd), ["route", "DELETE", "1.1.1.1"])
        del_cidr = "route del 192.168.10.0/24"
        self.assertEqual(net.build_route_command_args(del_cidr), ["route", "DELETE", "192.168.10.0", "MASK", "255.255.255.0"])

    def test_is_vpn_interface_with_meta(self):
        meta = {
            "Local Area Connection 2": {
                "ifIndex": 2,
                "desc": "TAP-Windows Adapter V9 for OpenVPN Connect",
                "media": "Unspecified",
                "virtual": True,
            },
            "Wi-Fi": {
                "ifIndex": 21,
                "desc": "Intel(R) Wi-Fi 6E AX210 160MHz",
                "media": "Native 802.11",
                "virtual": False,
            },
        }
        self.assertTrue(net.is_vpn_interface("Local Area Connection 2", meta))
        self.assertFalse(net.is_vpn_interface("Wi-Fi", meta))

    def test_parse_endpoints_json(self):
        sample = """[
            {"Name": "Wi-Fi", "ifIndex": 11, "InterfaceDescription": "Intel(R) Wi-Fi 6 AX201", "PhysicalMediaType": "Native 802.11", "Gateway": "192.168.1.1", "DNS": ["192.168.1.1"]},
            {"Name": "Ethernet", "ifIndex": 7, "InterfaceDescription": "Realtek PCIe GbE", "PhysicalMediaType": "802.3", "Gateway": "10.0.0.1", "DNS": ["10.0.0.1"]},
            {"Name": "ExpressVPN TUN Driver", "ifIndex": 22, "InterfaceDescription": "ExpressVPN Wintun", "PhysicalMediaType": "Unspecified", "Gateway": "10.255.0.1", "DNS": ["10.255.0.1"]}
        ]"""
        wifi, lan = net.parse_endpoints_json(sample)
        self.assertIsNotNone(wifi)
        self.assertEqual(wifi.device, "Wi-Fi")
        self.assertEqual(wifi.gateway, "192.168.1.1")
        self.assertIsNotNone(lan)
        self.assertEqual(lan.device, "Ethernet")
        self.assertEqual(lan.gateway, "10.0.0.1")

    def test_render_managed_hosts_mixed_formats(self):
        existing = "127.0.0.1 localhost\r\n# BEGIN WiFiBypass\r\n1.2.3.4 old.ir\r\n# END WiFiBypass\r\n"
        rendered = net.render_managed_hosts(existing, ["5.6.7.8 new.ir", ("9.10.11.12", "tuple.ir")])
        self.assertIn("127.0.0.1 localhost", rendered)
        self.assertNotIn("old.ir", rendered)
        self.assertIn("5.6.7.8 new.ir", rendered)
        self.assertIn("9.10.11.12 tuple.ir", rendered)

    def test_parse_tasklist_and_netstat(self):
        task_csv = '"chrome.exe","1234","Console","1","120,000 K"\n"figma.exe","5678","Console","1","80,000 K"\n'
        pid_map = net.parse_tasklist_csv(task_csv)
        self.assertEqual(pid_map[1234], "chrome.exe")
        self.assertEqual(pid_map[5678], "figma.exe")

        netstat = """
Active Connections
  Proto  Local Address          Foreign Address        State           PID
  TCP    192.168.1.5:51234      104.16.132.229:443     ESTABLISHED     1234
  TCP    127.0.0.1:8080         127.0.0.1:50000        ESTABLISHED     1234
  TCP    192.168.1.5:51235      13.224.230.34:443      TIME_WAIT       0
"""
        conns = net.parse_netstat_tcp(netstat)
        self.assertEqual(conns, [(1234, "104.16.132.229", "443")])

    def test_compare_versions_with_prerelease(self):
        self.assertTrue(net.compare_versions("v1.9.3", "1.9.2-win-beta.1"))
        self.assertFalse(net.compare_versions("v1.9.2", "1.9.2-win-beta.1"))

    def test_wildcard_and_domain_model(self):
        wc = RouteRule(target="*.ir")
        self.assertTrue(wc.is_wildcard_domain)
        self.assertEqual(wc.wildcard_suffix, "ir")
        self.assertTrue(IPValidator.is_valid_target("192.168.0.0/16"))


if __name__ == "__main__":
    unittest.main()
