"""Create a standalone, offline HTML report from parsed Nmap data."""
from __future__ import annotations

from datetime import datetime
from html import escape
from pathlib import Path

from parser import Port, ScanResult

RISK_RULES = {
    "23": ("High attention", "Telnet transmits data without modern encryption."),
    "21": ("Review recommended", "FTP should be reviewed because it may expose credentials or data."),
    "445": ("Review recommended", "SMB exposure should be reviewed and restricted as appropriate."),
    "3389": ("Review recommended", "Remote Desktop exposure should be reviewed and access-controlled."),
    "22": ("Informational", "SSH is commonly used for remote administration; confirm it is expected."),
}


def classify_risk(port: Port) -> tuple[str, str]:
    return RISK_RULES.get(port.number, ("No automatic flag", "No rule is configured for this port."))


def _cell(value: object) -> str:
    return escape(str(value))


def generate_html_report(scan: ScanResult, output_path: str | Path, title: str = "Nmap Scan Report") -> Path:
    """Write a complete HTML file and return its path."""
    generated = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")
    sections: list[str] = []
    for host in scan.hosts:
        name = f" ({_cell(host.hostname)})" if host.hostname else ""
        rows = []
        for port in host.ports:
            label, reason = classify_risk(port) if port.state == "open" else ("Not assessed", "Port is not open.")
            rows.append(f"<tr><td>{_cell(port.number)}</td><td>{_cell(port.protocol)}</td><td>{_cell(port.state)}</td><td>{_cell(port.service)}</td><td>{_cell(port.service_detail or '—')}</td><td><span class='risk'>{_cell(label)}</span><br><small>{_cell(reason)}</small></td></tr>")
        table = "".join(rows) or "<tr><td colspan='6'>No matching ports were reported for this host.</td></tr>"
        sections.append(f"<section><h2>{_cell(host.address)}{name}</h2><p>Status: <strong>{_cell(host.status)}</strong> · Closed: {_cell(host.closed_count)} · Filtered: {_cell(host.filtered_count)}</p><table><thead><tr><th>Port</th><th>Protocol</th><th>State</th><th>Service</th><th>Product / version</th><th>Review indicator</th></tr></thead><tbody>{table}</tbody></table></section>")
    body = "\n".join(sections) or "<p>No hosts were present in the scan result.</p>"
    document = f"""<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>{_cell(title)}</title><style>body{{font-family:Arial,sans-serif;margin:2rem;color:#172033;background:#f6f8fb}}main{{max-width:1100px;margin:auto}}header,section{{background:#fff;padding:1.5rem 2rem;margin-bottom:1.25rem;border-radius:8px;box-shadow:0 1px 4px #ccd3dd}}h1{{margin-top:0;color:#12355b}}.summary{{display:flex;gap:1rem;flex-wrap:wrap}}.metric{{background:#eaf2fb;padding:1rem;border-radius:6px;min-width:150px}}table{{width:100%;border-collapse:collapse}}th,td{{padding:.75rem;text-align:left;vertical-align:top;border-bottom:1px solid #dce3eb}}th{{background:#12355b;color:#fff}}small{{color:#4a5563;line-height:1.4}}.risk{{font-weight:bold}}footer{{font-size:.9rem;color:#4a5563}}</style></head><body><main><header><h1>{_cell(title)}</h1><p>Generated: {_cell(generated)} · Source scan time: {_cell(scan.scan_time)} · Scanner: {_cell(scan.scanner)}</p><div class='summary'><div class='metric'><strong>{len(scan.hosts)}</strong><br>Hosts discovered</div><div class='metric'><strong>{scan.open_port_count}</strong><br>Open ports</div><div class='metric'><strong>{scan.service_count}</strong><br>Services detected</div></div></header>{body}<footer>Risk indicators are preliminary review prompts, not proof of vulnerabilities. Confirm findings in an authorised environment.</footer></main></body></html>"""
    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(document, encoding="utf-8")
    return output
