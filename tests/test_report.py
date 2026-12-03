from pathlib import Path
import tempfile
import unittest
from parser import Host, Port, ScanResult, parse_nmap_xml
from pdf_report import generate_pdf_report
from report import generate_html_report


class ReportTests(unittest.TestCase):
    def test_report_contains_host_port_risk_and_escapes_html(self):
        scan = ScanResult([Host("192.168.56.10", "up", "a<b", [Port("tcp", "23", "open", "telnet")])])
        with tempfile.TemporaryDirectory() as directory:
            output = generate_html_report(scan, Path(directory) / "report.html", "A < B")
            content = output.read_text(encoding="utf-8")
        self.assertIn("192.168.56.10", content)
        self.assertIn("High attention", content)
        self.assertIn("A &lt; B", content)
        self.assertIn("a&lt;b", content)

    def test_empty_result_is_rendered(self):
        with tempfile.TemporaryDirectory() as directory:
            output = generate_html_report(ScanResult([]), Path(directory) / "report.html")
            content = output.read_text(encoding="utf-8")
        self.assertIn("No hosts were present", content)

    def test_pdf_report_is_generated(self):
        scan = ScanResult([Host("192.168.56.10", "up", ports=[Port("tcp", "21", "open", "ftp")])])
        with tempfile.TemporaryDirectory() as directory:
            output = generate_pdf_report(scan, Path(directory) / "report.pdf", "PDF test")
            content = output.read_bytes()
        self.assertTrue(content.startswith(b"%PDF-1.4"))
        self.assertIn(b"Review recommended", content)
