from scanner.risk_analyzer import assess_port, assess_ports

def test_telnet_is_critical():
    assert assess_port(23, "telnet")["risk"] == "Critical"

def test_unknown_port_is_low_heuristic():
    result = assess_port(45678, "unknown")
    assert result["risk"] == "Low"
    assert "does not prove" in result["reason"]

def test_closed_port_is_not_assessed_as_open():
    result = assess_ports([{"port": 22, "state": "closed", "service": "ssh"}])[0]
    assert result["risk"] == "N/A"
