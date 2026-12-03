from pathlib import Path
import tempfile
import unittest
from parser import NmapParseError, parse_nmap_xml

SAMPLE = Path(__file__).parents[1] / "samples" / "sample_scan.xml"


class ParserTests(unittest.TestCase):
    def test_valid_xml_with_one_host(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "one-host.xml"
            path.write_text('<nmaprun><host><status state="up"/><address addr="192.168.56.3" addrtype="ipv4"/><ports><port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port></ports></host></nmaprun>')
            result = parse_nmap_xml(path)
        self.assertEqual(len(result.hosts), 1)
        self.assertEqual(result.hosts[0].ports[0].number, "80")

    def test_multiple_hosts_and_open_ports(self):
        result = parse_nmap_xml(SAMPLE)
        self.assertEqual(len(result.hosts), 2)
        self.assertEqual(result.open_port_count, 4)
        self.assertEqual(result.hosts[0].ports[0].service_detail, "OpenSSH 9.2")

    def test_no_open_ports(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "empty.xml"
            path.write_text('<nmaprun><host><status state="up"/><address addr="192.168.56.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="9"><state state="closed"/></port></ports></host></nmaprun>')
            result = parse_nmap_xml(path)
        self.assertEqual(result.open_port_count, 0)
        self.assertEqual(result.hosts[0].closed_count, 1)

    def test_missing_service_and_all_ports(self):
        result = parse_nmap_xml(SAMPLE, include_all_ports=True)
        self.assertEqual(len(result.hosts[1].ports), 3)
        self.assertEqual(result.hosts[1].ports[-1].service, "Unknown")

    def test_invalid_xml(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bad.xml"
            path.write_text("<nmaprun>")
            with self.assertRaises(NmapParseError): parse_nmap_xml(path)
