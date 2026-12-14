"""PDF and JSON security report export utilities for the Flask application."""

from __future__ import annotations

import io
import json
from typing import Any, Dict, Tuple


def generate_json_report(report: Dict[str, Any]) -> bytes:
    """Serialize a scan report into formatted UTF-8 JSON bytes."""
    return json.dumps(report, indent=2).encode("utf-8")


def generate_pdf_report(report: Dict[str, Any]) -> Tuple[bytes, str]:
    """Generate a PDF report using ReportLab when installed.

    Returns (pdf_bytes, error_message).
    """
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import letter
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    except ImportError:
        return (
            b"",
            "ReportLab is not installed. Install it locally using: pip install reportlab",
        )

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter, topMargin=42, bottomMargin=42)
    styles = getSampleStyleSheet()
    heading = ParagraphStyle(
        "SCHeading",
        parent=styles["Heading1"],
        fontSize=16,
        textColor=colors.HexColor("#0F172A"),
        spaceAfter=10,
    )
    subheading = ParagraphStyle(
        "SCSubheading",
        parent=styles["Heading2"],
        fontSize=12,
        textColor=colors.HexColor("#1E3A8A"),
        spaceBefore=12,
        spaceAfter=6,
    )
    body = styles["BodyText"]

    summary = report.get("summary", {})
    counts = summary.get("severity_counts", {})
    meta = report.get("report_metadata", {})

    story = [
        Paragraph("SecureCode – Automated Secure Coding Review Report", heading),
        Paragraph(f"Generated: {meta.get('generated_at', 'N/A')}", body),
        Spacer(1, 8),
        Paragraph(
            f"<b>Notice:</b> {summary.get('disclaimer', 'Findings require manual verification.')}",
            body,
        ),
        Spacer(1, 12),
        Paragraph("Executive Summary", subheading),
    ]

    summary_table = Table(
        [
            ["Metric", "Value"],
            ["Files Scanned", str(summary.get("total_files_scanned", 0))],
            ["Total Findings", str(summary.get("total_vulnerabilities", 0))],
            ["Critical", str(counts.get("critical", 0))],
            ["High", str(counts.get("high", 0))],
            ["Medium", str(counts.get("medium", 0))],
            ["Low", str(counts.get("low", 0))],
            ["Approximate Security Score", f"{summary.get('score', 0)} / 100"],
        ],
        colWidths=[220, 260],
    )
    summary_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("PADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(summary_table)
    story.append(Spacer(1, 14))
    story.append(Paragraph("Detailed Findings", subheading))

    findings = report.get("findings", [])
    if not findings:
        story.append(Paragraph("No static analysis findings were detected in the scanned files.", body))
    else:
        for finding in findings:
            title = (
                f"[{finding.get('severity')}] {finding.get('id')} — "
                f"{finding.get('vulnerability_name')} "
                f"({finding.get('file_name')}:L{finding.get('line_number')})"
            )
            story.append(Paragraph(f"<b>{title}</b>", body))
            story.append(Paragraph(f"<b>Explanation:</b> {finding.get('explanation', '')}", body))
            story.append(Paragraph(f"<b>Security Impact:</b> {finding.get('security_impact', '')}", body))
            story.append(Paragraph(f"<b>Recommended Fix:</b> {finding.get('recommended_solution', '')}", body))
            story.append(Spacer(1, 10))

    doc.build(story)
    return buffer.getvalue(), ""
