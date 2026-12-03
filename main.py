"""Command-line entry point for the Nmap Report Generator."""
from __future__ import annotations

import argparse
from pathlib import Path
import sys

from parser import NmapParseError, parse_nmap_xml
from pdf_report import generate_pdf_report
from report import generate_html_report
from scanner import ScanError, run_authorized_scan


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Convert Nmap XML scan results into an offline HTML report."
    )
    parser.add_argument("--input", type=Path, help="Path to Nmap XML input file")
    parser.add_argument(
        "--output", type=Path, default=Path("reports/report.html"),
        help="HTML report path (default: reports/report.html)",
    )
    parser.add_argument("--title", default="Nmap Scan Report", help="Report title")
    parser.add_argument(
        "--pdf-output", type=Path, default=Path("output/nmap-report.pdf"),
        help="PDF report path (default: output/nmap-report.pdf)",
    )
    parser.add_argument(
        "--show-all-ports", action="store_true",
        help="Include closed and filtered ports as well as open ports",
    )
    parser.add_argument(
        "--scan-target", metavar="IP",
        help="Optionally scan one authorised lab IP and save XML before reporting",
    )
    parser.add_argument(
        "--scan-output", type=Path, default=Path("scan.xml"),
        help="XML output path used with --scan-target (default: scan.xml)",
    )
    return parser


def main() -> int:
    args = build_parser().parse_args()
    input_path = args.input
    if args.scan_target:
        try:
            run_authorized_scan(args.scan_target, args.scan_output)
        except ScanError as exc:
            print(f"Scan not run: {exc}", file=sys.stderr)
            return 2
        input_path = args.scan_output
    if input_path is None:
        print("Error: provide --input FILE.xml (or explicitly use --scan-target IP).", file=sys.stderr)
        return 2
    if not input_path.is_file():
        print(f"Error: input XML file was not found: {input_path}", file=sys.stderr)
        return 2
    try:
        scan = parse_nmap_xml(input_path, include_all_ports=args.show_all_ports)
    except NmapParseError as exc:
        print(f"Error: could not read Nmap XML: {exc}", file=sys.stderr)
        return 2
    try:
        output_path = generate_html_report(scan, args.output, args.title)
        pdf_path = generate_pdf_report(scan, args.pdf_output, args.title)
    except OSError as exc:
        print(f"Error: could not write report: {exc}", file=sys.stderr)
        return 1
    print(f"HTML report generated successfully: {output_path.resolve()}")
    print(f"PDF report generated successfully: {pdf_path.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
