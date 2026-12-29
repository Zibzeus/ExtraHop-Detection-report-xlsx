"""Zero-dependency OpenXML (.xlsx) exporter for ExtraHop Detection Report."""

from __future__ import annotations

import io
import re
import zipfile
from xml.sax.saxutils import escape

COLUMNS: list[tuple[str, str, int, int]] = [
    # (header_label, field_key, col_width, body_style_index)
    # style 2 = centered body, style 3 = left-aligned body
    ("Description/Category", "description_category", 28, 3),
    ("Severity", "severity", 12, 2),
    ("IP Scope", "ip_scope", 20, 2),
    ("Offender", "offender_display", 28, 3),
    ("Victim", "victim_display", 28, 3),
    ("IP/Hostname", "ip_hostname", 18, 3),
    ("Subnet", "subnet", 18, 2),
    ("Device Type", "device_type", 15, 2),
    ("Check Status", "check_status", 52, 3),
    ("Status AV", "status_av", 15, 2),
    ("Response Action", "response_action", 18, 2),
    ("Ack Status", "ack_status", 14, 2),
    ("Checker", "checker", 14, 2),
    ("Notes", "notes", 34, 3),
]

# XML 1.0 illegal control characters (preserve \t=0x09, \n=0x0A, \r=0x0D)
_ILLEGAL_XML_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


def _sanitize_xml_text(value: object) -> str:
    if value is None:
        return ""
    text = str(value).replace("\r\n", "\n").replace("\r", "\n")
    return _ILLEGAL_XML_RE.sub("", text)


def _col_letter(index_zero_based: int) -> str:
    result = ""
    n = index_zero_based + 1
    while n > 0:
        n, rem = divmod(n - 1, 26)
        result = chr(65 + rem) + result
    return result


def _estimate_row_height(row_values: list[str]) -> float:
    max_lines = 1
    for idx, val in enumerate(row_values):
        col_width = COLUMNS[idx][2]
        chars_per_line = max(10, int(col_width * 1.15))
        lines = 0
        for part in val.split("\n"):
            lines += max(1, (len(part) + chars_per_line - 1) // chars_per_line)
        if lines > max_lines:
            max_lines = lines
    return min(409.0, max(22.0, max_lines * 15.0 + 6.0))


def _inline_string_cell(ref: str, value: str, style_idx: int) -> str:
    escaped = escape(value)
    preserve = ' xml:space="preserve"' if (
        value.startswith(" ") or value.endswith(" ") or "\n" in value or "\t" in value
    ) else ""
    return (
        f'<c r="{ref}" s="{style_idx}" t="inlineStr">'
        f"<is><t{preserve}>{escaped}</t></is>"
        f"</c>"
    )


def _build_content_types() -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/xl/workbook.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        '<Override PartName="/xl/worksheets/sheet1.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        '<Override PartName="/xl/styles.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
        "</Types>"
    )


def _build_root_rels() -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
        'Target="xl/workbook.xml"/>'
        "</Relationships>"
    )


def _build_workbook_rels() -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
        'Target="worksheets/sheet1.xml"/>'
        '<Relationship Id="rId2" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" '
        'Target="styles.xml"/>'
        "</Relationships>"
    )


def _build_workbook() -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        "<sheets>"
        '<sheet name="Detections" sheetId="1" r:id="rId1"/>'
        "</sheets>"
        "</workbook>"
    )


def _build_styles() -> str:
    # Style 0: default
    # Style 1: header (#00B0F0 fill, bold black, centered, wrapped, thin borders)
    # Style 2: body centered (wrapped, thin borders)
    # Style 3: body left-aligned (wrapped, thin borders)
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        '<fonts count="2">'
        '<font><sz val="10"/><color rgb="FF000000"/><name val="Calibri"/></font>'
        '<font><b/><sz val="10"/><color rgb="FF000000"/><name val="Calibri"/></font>'
        "</fonts>"
        '<fills count="3">'
        '<fill><patternFill patternType="none"/></fill>'
        '<fill><patternFill patternType="gray125"/></fill>'
        '<fill><patternFill patternType="solid">'
        '<fgColor rgb="FF00B0F0"/><bgColor indexed="64"/>'
        "</patternFill></fill>"
        "</fills>"
        '<borders count="2">'
        "<border><left/><right/><top/><bottom/><diagonal/></border>"
        "<border>"
        '<left style="thin"><color rgb="FF000000"/></left>'
        '<right style="thin"><color rgb="FF000000"/></right>'
        '<top style="thin"><color rgb="FF000000"/></top>'
        '<bottom style="thin"><color rgb="FF000000"/></bottom>'
        "<diagonal/>"
        "</border>"
        "</borders>"
        '<cellStyleXfs count="1">'
        '<xf numFmtId="0" fontId="0" fillId="0" borderId="0"/>'
        "</cellStyleXfs>"
        '<cellXfs count="4">'
        '<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>'
        '<xf numFmtId="0" fontId="1" fillId="2" borderId="1" xfId="0" '
        'applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1">'
        '<alignment horizontal="center" vertical="center" wrapText="1"/>'
        "</xf>"
        '<xf numFmtId="0" fontId="0" fillId="0" borderId="1" xfId="0" '
        'applyFont="1" applyBorder="1" applyAlignment="1">'
        '<alignment horizontal="center" vertical="center" wrapText="1"/>'
        "</xf>"
        '<xf numFmtId="0" fontId="0" fillId="0" borderId="1" xfId="0" '
        'applyFont="1" applyBorder="1" applyAlignment="1">'
        '<alignment horizontal="left" vertical="center" wrapText="1"/>'
        "</xf>"
        "</cellXfs>"
        '<cellStyles count="1">'
        '<cellStyle name="Normal" xfId="0" builtinId="0"/>'
        "</cellStyles>"
        "</styleSheet>"
    )


def _build_sheet(rows: list[dict]) -> str:
    last_col = _col_letter(len(COLUMNS) - 1)
    last_row = max(1, len(rows) + 1)

    cols_xml = "".join(
        f'<col min="{i + 1}" max="{i + 1}" width="{width}" customWidth="1"/>'
        for i, (_, _, width, _) in enumerate(COLUMNS)
    )

    sheet_rows: list[str] = []

    header_cells = "".join(
        _inline_string_cell(f"{_col_letter(i)}1", label, 1)
        for i, (label, _, _, _) in enumerate(COLUMNS)
    )
    sheet_rows.append(f'<row r="1" ht="30" customHeight="1">{header_cells}</row>')

    for r_idx, row in enumerate(rows, start=2):
        values = [_sanitize_xml_text(row.get(key, "")) for _, key, _, _ in COLUMNS]
        ht = _estimate_row_height(values)
        cells = "".join(
            _inline_string_cell(f"{_col_letter(c_idx)}{r_idx}", val, COLUMNS[c_idx][3])
            for c_idx, val in enumerate(values)
        )
        sheet_rows.append(f'<row r="{r_idx}" ht="{ht:.1f}" customHeight="1">{cells}</row>')

    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        "<sheetViews>"
        '<sheetView workbookViewId="0">'
        '<pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/>'
        "</sheetView>"
        "</sheetViews>"
        f"<cols>{cols_xml}</cols>"
        f'<sheetData>{"".join(sheet_rows)}</sheetData>'
        f'<autoFilter ref="A1:{last_col}{last_row}"/>'
        "</worksheet>"
    )


def build_xlsx(rows: list[dict]) -> bytes:
    """Build an in-memory .xlsx workbook styled to match the SOC detection table."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", _build_content_types().encode("utf-8"))
        zf.writestr("_rels/.rels", _build_root_rels().encode("utf-8"))
        zf.writestr("xl/workbook.xml", _build_workbook().encode("utf-8"))
        zf.writestr("xl/_rels/workbook.xml.rels", _build_workbook_rels().encode("utf-8"))
        zf.writestr("xl/styles.xml", _build_styles().encode("utf-8"))
        zf.writestr("xl/worksheets/sheet1.xml", _build_sheet(rows).encode("utf-8"))
    return buf.getvalue()
