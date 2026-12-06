def assess_port(port, service):
    rules = {
        23: ("Critical", "Telnet is unencrypted; avoid exposing it to untrusted networks."),
        3389: ("High", "Remote Desktop exposure should be tightly restricted."),
        21: ("High", "FTP may transmit credentials and data without encryption."),
        445: ("High", "SMB exposure increases attack surface; restrict access."),
        3306: ("High", "Database service exposure should be restricted."),
        5432: ("High", "Database service exposure should be restricted."),
        1433: ("High", "Database service exposure should be restricted."),
        22: ("Medium", "SSH should use strong authentication and secure configuration."),
        23: ("Critical", "Telnet is unencrypted; avoid exposing it to untrusted networks."),
        8080: ("Medium", "Alternative HTTP service should be reviewed."),
        80: ("Low", "HTTP is unencrypted; use HTTPS where appropriate."),
    }
    risk, reason = rules.get(int(port), ("Low", "No predefined high-risk port rule matched. This does not prove the service is safe."))
    return {"risk": risk, "reason": reason}

def assess_ports(ports):
    output = []
    for item in ports:
        row = dict(item)
        if row.get("state") == "open":
            result = assess_port(row.get("port", 0), row.get("service", ""))
            row.update(result)
        else:
            row.update({"risk": "N/A", "reason": "Port is not open."})
        output.append(row)
    return output
