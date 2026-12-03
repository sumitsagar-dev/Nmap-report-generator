"""Optional Nmap runner, deliberately constrained to the configured lab subnet."""
from __future__ import annotations

from pathlib import Path
import subprocess

from safety import validate_lab_target


class ScanError(RuntimeError):
    pass


def run_authorized_scan(target: str, output_path: str | Path) -> Path:
    """Run Nmap only after allowlist validation; scanning is never automatic."""
    try:
        address = validate_lab_target(target)
    except ValueError as exc:
        raise ScanError(str(exc)) from exc
    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    try:
        subprocess.run(["nmap", "-oX", str(output), str(address)], check=True)
    except FileNotFoundError as exc:
        raise ScanError("Nmap was not found. Install Nmap and add it to PATH.") from exc
    except subprocess.CalledProcessError as exc:
        raise ScanError(f"Nmap exited with status {exc.returncode}.") from exc
    return output
