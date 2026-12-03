"""Parse Nmap XML files into small, report-friendly data structures."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import xml.etree.ElementTree as ET


class NmapParseError(ValueError):
    """Raised when an input is not readable Nmap XML."""


@dataclass
class Port:
    protocol: str
    number: str
    state: str
    service: str = "Unknown"
    product: str = ""
    version: str = ""
    extrainfo: str = ""

    @property
    def service_detail(self) -> str:
        return " ".join(part for part in (self.product, self.version, self.extrainfo) if part)


@dataclass
class Host:
    address: str
    status: str
    hostname: str = ""
    ports: list[Port] = field(default_factory=list)
    closed_count: int = 0
    filtered_count: int = 0


@dataclass
class ScanResult:
    hosts: list[Host]
    scan_time: str = ""
    scanner: str = "Nmap"

    @property
    def open_port_count(self) -> int:
        return sum(1 for host in self.hosts for port in host.ports if port.state == "open")

    @property
    def service_count(self) -> int:
        return sum(1 for host in self.hosts for port in host.ports if port.service != "Unknown")


def _address(host: ET.Element) -> str:
    for address in host.findall("address"):
        if address.get("addrtype") in {"ipv4", "ipv6"}:
            return address.get("addr", "Unknown")
    first = host.find("address")
    return first.get("addr", "Unknown") if first is not None else "Unknown"


def parse_nmap_xml(path: str | Path, include_all_ports: bool = False) -> ScanResult:
    """Read an Nmap XML file. By default only open ports are retained."""
    try:
        root = ET.parse(path).getroot()
    except (ET.ParseError, OSError) as exc:
        raise NmapParseError(str(exc)) from exc
    if root.tag != "nmaprun":
        raise NmapParseError("root element is not nmaprun")
    hosts: list[Host] = []
    for node in root.findall("host"):
        status_node = node.find("status")
        status = status_node.get("state", "unknown") if status_node is not None else "unknown"
        hostname_node = node.find("hostnames/hostname")
        hostname = hostname_node.get("name", "") if hostname_node is not None else ""
        host = Host(address=_address(node), status=status, hostname=hostname)
        for port_node in node.findall("ports/port"):
            state_node = port_node.find("state")
            state = state_node.get("state", "unknown") if state_node is not None else "unknown"
            if state == "closed":
                host.closed_count += 1
            elif state == "filtered":
                host.filtered_count += 1
            if not include_all_ports and state != "open":
                continue
            service_node = port_node.find("service")
            service = service_node.get("name", "Unknown") if service_node is not None else "Unknown"
            host.ports.append(Port(
                protocol=port_node.get("protocol", "unknown"), number=port_node.get("portid", "?"),
                state=state, service=service,
                product=service_node.get("product", "") if service_node is not None else "",
                version=service_node.get("version", "") if service_node is not None else "",
                extrainfo=service_node.get("extrainfo", "") if service_node is not None else "",
            ))
        hosts.append(host)
    return ScanResult(hosts=hosts, scan_time=root.get("startstr", "Not supplied"), scanner=root.get("scanner", "Nmap"))
