# Nmap Report Generator

A beginner-friendly Python 3 tool that turns Nmap XML into an offline, readable HTML report. It is designed for authorised lab work and supports parsing and reporting even when Nmap is not installed.

## Problem and features

Raw Nmap XML is useful for tools but inconvenient to present. This project lists discovered hosts, open ports, protocols, services, product/version details, host status, and transparent preliminary review indicators. It handles missing fields and malformed XML cleanly, and can optionally show closed/filtered ports.

Risk rules live in `report.py` (`RISK_RULES`): Telnet/23 is **High attention**; FTP/21, SMB/445, and RDP/3389 are **Review recommended**; SSH/22 is **Informational**. These are prompts to review, not vulnerability findings.

## Stack and layout

Python 3 standard library only: `xml.etree.ElementTree`, `argparse`, `pathlib`, `datetime`, `html`, `ipaddress`, and `subprocess`. No packages need installing.

```
main.py       CLI                 parser.py       XML parsing
report.py     offline HTML        safety.py       lab allowlist
scanner.py    optional Nmap run   samples/        synthetic input
tests/        unit tests          reports/        generated reports
evidence/     submission notes
```

## Prerequisites and installation

Install Python 3. Nmap is required only to run an authorised scan; ensure `nmap` is on PATH.

Windows PowerShell:

```powershell
python --version
nmap --version
python -m unittest discover -s tests -v
python main.py --input samples/sample_scan.xml --output reports/report.html
```

Linux:

```bash
python3 --version
nmap --version
python3 -m unittest discover -s tests -v
python3 main.py --input samples/sample_scan.xml --output reports/report.html
```

Each run generates both the HTML report and `output/nmap-report.pdf`. Use `--pdf-output output/custom-report.pdf` to change the PDF path. Use `--title "Network Security Assessment"` to set a heading, and `--show-all-ports` to include non-open ports in tables.

## Generating genuine lab XML safely

Only scan systems you own or have explicit permission to test. For an approved local lab target, run Nmap directly:

```powershell
nmap -sV -oX scan.xml 192.168.56.10
python main.py --input scan.xml --output reports/lab-report.html
```

The optional `--scan-target 192.168.56.10 --scan-output scan.xml` uses the same Nmap command, but will accept only individual IPs inside the explicitly configured `192.168.56.0/24` lab subnet. It never runs automatically and refuses every outside target. Change `AUTHORIZED_LAB_SUBNET` only for an explicitly authorised lab.

## Evidence and limitations

`samples/sample_scan.xml` is clearly marked synthetic demonstration data. The generated sample report is also demonstration evidence, not a real scan. See `evidence/README.md` for the submission checklist and a named placeholder for a genuine authorised-lab screenshot. No screenshots or results have been fabricated.

The tool reports Nmap observations; it does not validate vulnerabilities, perform remediation, replace Nmap, or scan hostnames/ranges. Future improvements could add user-configured rules, PDF export, and richer Nmap script-output summaries.

## Example report screenshot

Placeholder: add a screenshot of `reports/report.html` after generating it locally, or use an authorised real-lab report only with permission.

## Learning outcomes

This project demonstrates XML parsing, modular command-line Python, safe subprocess invocation, HTML escaping, offline report generation, and unit testing.
