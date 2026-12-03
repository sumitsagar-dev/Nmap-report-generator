"""Dependency-free PDF export for the Nmap report summary."""
from __future__ import annotations

from datetime import datetime
from pathlib import Path
import textwrap

from parser import ScanResult
from report import classify_risk


def _pdf_text(value: object) -> str:
    """Make a literal string safe for the built-in Helvetica PDF font."""
    text = str(value).replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    return text.encode("latin-1", "replace").decode("latin-1")


def _stream(lines: list[str]) -> bytes:
    commands = ["BT", "/F1 10 Tf", "50 760 Td", "14 TL"]
    for line in lines:
        commands.append(f"({_pdf_text(line)}) Tj")
        commands.append("T*")
    commands.append("ET")
    return "\n".join(commands).encode("latin-1")


def generate_pdf_report(scan: ScanResult, output_path: str | Path, title: str = "Nmap Scan Report") -> Path:
    """Create a readable, multi-page PDF without third-party packages."""
    generated = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")
    pages: list[list[str]] = [[title, "", f"Generated: {generated}", f"Source scan: {scan.scan_time}", "", f"Hosts discovered: {len(scan.hosts)}", f"Open ports: {scan.open_port_count}", f"Services detected: {scan.service_count}", "", "Risk indicators are preliminary review prompts, not vulnerability proof.", ""]]
    current = pages[0]

    def add(line: str = "") -> None:
        nonlocal current
        wrapped = textwrap.wrap(line, width=94, break_long_words=False, break_on_hyphens=False) or [""]
        for item in wrapped:
            if len(current) >= 48:
                current = [f"{title} (continued)", ""]
                pages.append(current)
            current.append(item)

    for host in scan.hosts:
        add(f"Host: {host.address}" + (f" ({host.hostname})" if host.hostname else ""))
        add(f"Status: {host.status}; closed: {host.closed_count}; filtered: {host.filtered_count}")
        if not host.ports:
            add("No matching ports were reported for this host.")
        for port in host.ports:
            label, reason = classify_risk(port) if port.state == "open" else ("Not assessed", "Port is not open.")
            detail = port.service_detail or "No product/version supplied"
            add(f"  {port.number}/{port.protocol}  {port.state}  {port.service}  -  {detail}")
            add(f"    {label}: {reason}")
        add("")
    if not scan.hosts:
        add("No hosts were present in the scan result.")

    objects: list[bytes] = []
    # Catalog and page tree; page object numbers are assigned after content streams.
    page_count = len(pages)
    page_numbers = [4 + page_count + index for index in range(page_count)]
    objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    objects.append(("<< /Type /Pages /Kids [" + " ".join(f"{number} 0 R" for number in page_numbers) + f"] /Count {page_count} >>").encode())
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    streams = [_stream(lines) for lines in pages]
    for stream in streams:
        objects.append(b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream")
    for index, _ in enumerate(pages):
        content_number = 4 + index
        objects.append((f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >> /Contents {content_number} 0 R >>").encode())

    pdf = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = [0]
    for number, obj in enumerate(objects, start=1):
        offsets.append(len(pdf))
        pdf.extend(f"{number} 0 obj\n".encode())
        pdf.extend(obj)
        pdf.extend(b"\nendobj\n")
    xref = len(pdf)
    pdf.extend(f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode())
    for offset in offsets[1:]:
        pdf.extend(f"{offset:010d} 00000 n \n".encode())
    pdf.extend(f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode())
    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(pdf)
    return output
