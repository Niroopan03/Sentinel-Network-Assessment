from scanner.scanner import parse_nmap_xml

def test_parse_nmap_xml(tmp_path):
    xml = """<?xml version="1.0"?>
    <nmaprun><host><ports><port protocol="tcp" portid="80">
    <state state="open"/><service name="http" product="Example" version="1.0"/>
    </port></ports></host></nmaprun>"""
    path = tmp_path / "sample.xml"
    path.write_text(xml)
    parsed = parse_nmap_xml(str(path))
    assert parsed["ports"][0]["port"] == 80
    assert parsed["ports"][0]["product"] == "Example"
