import subprocess
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

def run_scan(target):
    with tempfile.TemporaryDirectory(prefix="sentinel-") as tmp:
        xml_path = str(Path(tmp) / "scan.xml")
        command = ["nmap", "-sV", "-F", "-oX", xml_path, target]
        result = subprocess.run(command, capture_output=True, text=True, timeout=120)
        if result.returncode != 0:
            message = result.stderr.strip() or result.stdout.strip() or "Nmap scan failed."
            raise RuntimeError(message)
        return parse_nmap_xml(xml_path)

def parse_nmap_xml(xml_path):
    root = ET.parse(xml_path).getroot()
    ports = []
    for host_port in root.findall(".//port"):
        state_el = host_port.find("state")
        service_el = host_port.find("service")
        ports.append({
            "protocol": host_port.get("protocol", "unknown"),
            "port": int(host_port.get("portid", "0")),
            "state": state_el.get("state", "unknown") if state_el is not None else "unknown",
            "service": service_el.get("name", "unknown") if service_el is not None else "unknown",
            "product": service_el.get("product", "unknown") if service_el is not None else "unknown",
            "version": service_el.get("version", "unknown") if service_el is not None else "unknown",
        })
    # OS fingerprinting is intentionally not enabled by default because it
    # commonly requires elevated privileges. Do not infer an exact OS.
    return {"ports": ports, "os_info": {}, "scan_note": "OS fingerprinting was not run (requires additional privileges on many systems)."}
