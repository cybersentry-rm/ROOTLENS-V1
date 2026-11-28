import io
import textwrap
from typing import Any


def _report_lines(analysis: dict[str, Any]) -> list[str]:
    summary = analysis["summary"]
    lines = [
        "ROOTLENS V1 - INVESTIGATION REPORT",
        f"Investigation: {analysis['investigation_id']}",
        f"Analysis date: {analysis['analyzed_at']}",
        f"Files: {', '.join(file['filename'] for file in analysis['files'])}",
        f"Processed events: {summary['total_events']}",
        f"Findings: {summary['total_findings']}",
        "Severity: "
        + ", ".join(
            f"{severity.title()} {count}" for severity, count in summary["severity_counts"].items()
        ),
        "",
        "CONCLUSION",
        analysis["conclusion"],
        "",
        "FINDINGS",
    ]
    for finding in analysis["findings"]:
        lines.extend(
            [
                "",
                f"{finding['severity'].upper()} - {finding['title']} ({finding['finding_id']})",
                f"Component: {finding['affected_component']}",
                f"Occurrences: {finding['first_occurrence'] or 'unknown'} to {finding['last_occurrence'] or 'unknown'}",
                f"Observed: {finding['description']}",
                f"Probable cause (hypothesis): {finding['probable_root_cause']}",
                f"Evidence strength: {finding['evidence_strength']}",
                "Unknown information:",
                *[f"- {unknown}" for unknown in finding["unknown_information"]],
                "Candidates:",
            ]
        )
        for candidate in finding["root_cause_candidates"]:
            lines.append(f"- score {candidate['score']:.2f}: {candidate['candidate']}")
            lines.extend(f"  {reason}" for reason in candidate["reasoning"])
        lines.append("Supporting evidence:")
        for evidence in finding["supporting_evidence"]:
            lines.append(
                f"- {evidence['timestamp'] or 'unknown time'} | {evidence['source']}:{evidence['line_number']} "
                f"| {evidence['original_line']}"
            )
        if finding["related_events"]:
            lines.append("Related events (correlation is not causal proof):")
            for event in finding["related_events"]:
                lines.append(
                    f"- {event['timestamp'] or 'unknown time'} | {event['source']}:{event['line_number']} "
                    f"| {event['original_line']}"
                )
        lines.append("Recommended actions:")
        lines.extend(
            f"- {recommendation['title']}" for recommendation in finding["recommendations"]
        )
        if finding["contradictory_evidence"]:
            lines.append("Potential recovery/healthy-state context:")
            lines.extend(f"- {event['message']}" for event in finding["contradictory_evidence"])
    lines.extend(["", "CORRELATIONS"])
    for correlation in analysis["correlations"]:
        lines.append(
            f"- {correlation['correlation_id']}: categories {', '.join(correlation['categories'])}; "
            f"events {', '.join(correlation['event_ids'])}"
        )
        lines.extend(f"  {reason}" for reason in correlation["reasoning"])
    lines.extend(
        [
            "",
            "Evidence is based only on the uploaded logs. Root cause candidates are hypotheses, not confirmed causes.",
        ]
    )
    return lines


def json_report(analysis: dict[str, Any]) -> bytes:
    import json

    return json.dumps(analysis, ensure_ascii=False, indent=2).encode("utf-8")


def pdf_report(analysis: dict[str, Any]) -> bytes:
    wrapped: list[str] = []
    for line in _report_lines(analysis):
        wrapped.extend(textwrap.wrap(line, width=105, replace_whitespace=False) or [""])
    pages = [wrapped[index : index + 54] for index in range(0, len(wrapped), 54)] or [
        ["RootLens report"]
    ]

    objects: list[bytes] = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    page_ids: list[int] = []
    for page in pages:
        page_id = len(objects) + 1
        content_id = page_id + 1
        page_ids.append(page_id)
        commands = ["BT", "/F1 9 Tf", "50 790 Td", "12 TL"]
        for line in page:
            safe_line = line.encode("latin-1", errors="replace").decode("latin-1")
            escaped = safe_line.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
            commands.append(f"({escaped}) Tj")
            commands.append("T*")
        commands.append("ET")
        stream = "\n".join(commands).encode("latin-1")
        objects.extend(
            [
                (
                    f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 842] "
                    f"/Resources << /Font << /F1 3 0 R >> >> /Contents {content_id} 0 R >>"
                ).encode("ascii"),
                b"<< /Length "
                + str(len(stream)).encode("ascii")
                + b" >>\nstream\n"
                + stream
                + b"\nendstream",
            ]
        )
    objects[1] = (
        f"<< /Type /Pages /Kids [{' '.join(f'{page_id} 0 R' for page_id in page_ids)}] "
        f"/Count {len(page_ids)} >>"
    ).encode("ascii")

    output = io.BytesIO()
    output.write(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = [0]
    for object_id, body in enumerate(objects, start=1):
        offsets.append(output.tell())
        output.write(f"{object_id} 0 obj\n".encode("ascii"))
        output.write(body)
        output.write(b"\nendobj\n")
    xref_offset = output.tell()
    output.write(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    output.write(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        output.write(f"{offset:010d} 00000 n \n".encode("ascii"))
    output.write(
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
        f"startxref\n{xref_offset}\n%%EOF\n".encode("ascii")
    )
    return output.getvalue()
