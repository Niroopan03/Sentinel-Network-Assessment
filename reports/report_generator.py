from io import BytesIO
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle

def generate_pdf_report(scan, ports):
    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, rightMargin=36, leftMargin=36, topMargin=36, bottomMargin=36)
    styles = getSampleStyleSheet()
    story = [
        Paragraph("Sentinel Network Assessment Report", styles["Title"]),
        Spacer(1, 12),
        Paragraph(f"<b>Target:</b> {scan['target']}", styles["BodyText"]),
        Paragraph(f"<b>Scan time:</b> {scan['scan_time']}", styles["BodyText"]),
        Paragraph(f"<b>Status:</b> {scan['status']}", styles["BodyText"]),
        Paragraph(f"<b>OS estimate:</b> {scan['os_name']} ({scan['os_accuracy']})", styles["BodyText"]),
        Paragraph(f"<b>OS note:</b> {scan['scan_note'] or 'No additional notes'}", styles["BodyText"]),
        Spacer(1, 14),
        Paragraph("Detected ports", styles["Heading2"]),
    ]
    data = [["Port", "Protocol", "State", "Service", "Product / Version", "Risk"]]
    for p in ports:
        data.append([str(p["port_number"]), p["protocol"] or "", p["state"] or "",
                     p["service"] or "", f"{p['product'] or ''} {p['version'] or ''}".strip(),
                     p["risk"] or ""])
    if len(data) == 1:
        data.append(["—", "", "No ports returned", "", "", ""])
    table = Table(data, repeatRows=1, colWidths=[42, 52, 58, 72, 170, 55])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,0), colors.HexColor("#172554")),
        ("TEXTCOLOR", (0,0), (-1,0), colors.white),
        ("GRID", (0,0), (-1,-1), 0.4, colors.HexColor("#CBD5E1")),
        ("FONTSIZE", (0,0), (-1,-1), 7),
        ("VALIGN", (0,0), (-1,-1), "TOP"),
        ("ROWBACKGROUNDS", (0,1), (-1,-1), [colors.white, colors.HexColor("#F1F5F9")]),
    ]))
    story.append(table)
    story += [Spacer(1, 14), Paragraph(
        "Disclaimer: Port-based risk labels are preliminary heuristics, not confirmed vulnerabilities. "
        "An open port alone does not establish that a system is vulnerable. Scan only systems you own "
        "or have explicit permission to assess.", styles["Italic"])]
    doc.build(story)
    return buffer.getvalue()
